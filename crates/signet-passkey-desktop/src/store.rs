//! What this computer keeps on disk: its machine key and its settings.
//!
//! Two files in one folder. `machine-key.json` holds the machine's private
//! keys and is created readable by the owner only. `state.json` holds the
//! paired phones, the relay address and which sites go to the phone; nothing
//! in it is secret.
//!
//! Several processes may run at once, one per passkey call in the browser, so
//! every change to `state.json` is made under a file lock and written by
//! rename.
//!
//! Setup can be cut off at any point, and can then be run again. Both files are
//! first written in full in a folder of their own, `setup.unfinished`. The
//! settings are put in place from there, then the key, and last the folder is
//! removed. So a key that is in place belongs to a setup that finished, and is
//! never replaced. Without a key in place, the folder shows which files an
//! unfinished setup left.
use crate::DesktopError;
use signet_passkey::{IdentityKeys, Pairing, PublicIdentity, SoftwareIdentity};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The folder's name, in the folder for per-user configuration.
const FOLDER: &str = "signet-passkey";
const KEY_FILE: &str = "machine-key.json";
const STATE_FILE: &str = "state.json";
const LOCK_FILE: &str = "state.lock";
const SETUP_DIR: &str = "setup.unfinished";
const STATE_VERSION: u8 = 1;

/// Settings and pairings.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub v: u8,
    /// The name this computer gives itself when pairing. Shown on the phone.
    pub device_name: String,
    /// The relay, in normal form.
    pub relay: String,
    pub pairings: Vec<Pairing>,
    /// Sites, by relying-party identifier, whose sign-ins go to the phone.
    /// A site is added when a passkey is created for it through this computer.
    pub sites: BTreeSet<String>,
    /// Whether new passkeys are created on the phone. When off, creation stays
    /// with the browser.
    pub new_passkeys: bool,
    /// Recent requests sent to the phone, as `(origin, time)`, kept only long
    /// enough to stop one page from flooding it.
    #[serde(default)]
    pub recent: Vec<(String, i64)>,
}

impl State {
    /// The phone requests are sent to: the first pairing that is still active.
    pub fn active_pairing(&self) -> Option<&Pairing> {
        self.pairings.iter().find(|pairing| !pairing.revoked)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    v: u8,
    kind: String,
    /// The machine's private keys, base64url.
    secret: String,
}

fn encode_state(state: &State) -> Result<Vec<u8>, DesktopError> {
    let mut bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| DesktopError::storage("encode settings", e))?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// The folder this computer's files live in.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.secret);
    }
}

fn variable(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// The folder the environment names: `SIGNET_PASSKEY_DIR`, or on Linux one in
/// `XDG_CONFIG_HOME`. A program started without that variable uses another.
pub fn environment_dir() -> Option<PathBuf> {
    variable("SIGNET_PASSKEY_DIR").or_else(|| {
        if cfg!(any(target_os = "windows", target_os = "macos")) {
            return None;
        }
        // The specification says to ignore a relative path, which would name
        // another folder in every working directory.
        variable("XDG_CONFIG_HOME")
            .filter(|folder| folder.is_absolute())
            .map(|folder| folder.join(FOLDER))
    })
}

/// The folder used when none is given: the one the environment names, otherwise
/// the per-user configuration folder for this operating system.
pub fn default_dir() -> Result<PathBuf, DesktopError> {
    let usual = || {
        let base = if cfg!(target_os = "windows") {
            variable("APPDATA")
        } else if cfg!(target_os = "macos") {
            variable("HOME").map(|home| home.join("Library/Application Support"))
        } else {
            variable("HOME").map(|home| home.join(".config"))
        };
        base.map(|base| base.join(FOLDER))
    };
    environment_dir()
        .or_else(usual)
        .ok_or_else(|| DesktopError::Storage("no home folder; pass --dir".into()))
}

fn create_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Write a new private file and wait until it is on disk.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = create_private(path)?;
    step("private file created")?;
    file.write_all(bytes)?;
    step("private file written")?;
    file.sync_all()?;
    step("private file on disk")
}

/// Wait until the names in `folder` are on disk.
#[cfg(unix)]
fn sync_folder(folder: &Path) -> std::io::Result<()> {
    step("folder to be synced")?;
    use std::io::ErrorKind::{InvalidInput, Unsupported};
    match std::fs::File::open(folder)?.sync_all() {
        // Some file systems can't do this for a folder.
        Err(error) if matches!(error.kind(), InvalidInput | Unsupported) => Ok(()),
        result => result,
    }
}

#[cfg(not(unix))]
fn sync_folder(_folder: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Whether anything has this name, a dangling link included.
fn is_taken(path: &Path) -> std::io::Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Whether both are ordinary files with the same content.
fn same_file(one: &Path, other: &Path) -> std::io::Result<bool> {
    for path in [one, other] {
        if !is_taken(path)? || !path.symlink_metadata()?.is_file() {
            return Ok(false);
        }
    }
    Ok(std::fs::read(one)? == std::fs::read(other)?)
}

/// Refuse a folder that is a link or that another account owns or can enter.
/// Its permissions are left as they are: the folder may hold other files.
#[cfg(unix)]
fn check_private_folder(folder: &Path, account: u32) -> Result<(), DesktopError> {
    use std::os::unix::fs::MetadataExt;
    let found = folder
        .symlink_metadata()
        .map_err(|e| DesktopError::storage("inspect folder", e))?;
    let problem = if found.is_symlink() {
        "is a symbolic link; give the folder itself"
    } else if !found.is_dir() {
        "is not a folder"
    } else if found.uid() != account {
        "belongs to another account"
    } else if found.mode() & 0o077 != 0 {
        "is open to other accounts; restrict it with chmod 700, or use another folder"
    } else {
        return Ok(());
    };
    Err(DesktopError::Storage(format!(
        "{} {problem}",
        folder.display()
    )))
}

#[cfg(unix)]
fn check_own_folder(folder: &Path) -> Result<(), DesktopError> {
    check_private_folder(folder, rustix::process::geteuid().as_raw())
}

#[cfg(not(unix))]
fn check_own_folder(folder: &Path) -> Result<(), DesktopError> {
    match folder.symlink_metadata() {
        Ok(found) if found.is_dir() => Ok(()),
        Ok(_) => Err(DesktopError::Storage(format!(
            "{} is not a folder",
            folder.display()
        ))),
        Err(error) => Err(DesktopError::storage("inspect folder", error)),
    }
}

/// A point at which the tests cut a setup off.
#[cfg(not(all(test, unix)))]
fn step(_reached: &str) -> std::io::Result<()> {
    Ok(())
}

#[cfg(all(test, unix))]
use interrupted::step;

fn rollback_file(path: &Path, action: &str, error: DesktopError) -> DesktopError {
    match std::fs::remove_file(path) {
        Err(cleanup) if cleanup.kind() != std::io::ErrorKind::NotFound => {
            DesktopError::storage(action, format!("{cleanup} (after {error})"))
        }
        _ => error,
    }
}

impl Store {
    pub fn open(dir: impl Into<PathBuf>) -> Self {
        // Without a trailing slash, which would hide that the folder is a link.
        Self {
            dir: dir.into().components().collect(),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn is_initialized(&self) -> bool {
        self.dir.join(KEY_FILE).exists() && self.dir.join(STATE_FILE).exists()
    }

    /// Create the machine key and empty settings. Refuses to replace an
    /// existing key: that would silently orphan every pairing. What a setup
    /// that was cut off left behind is cleared first.
    pub fn init(&self, device_name: &str, relay: &str) -> Result<PublicIdentity, DesktopError> {
        let relay = signet_passkey::relay::normalize_relay_url(relay)?;
        if !signet_passkey::pairing::valid_name(device_name) {
            return Err(DesktopError::Other(
                "the device name must be 1 to 60 printable characters".into(),
            ));
        }
        // Before anything is written, and again once no other setup can run.
        self.refuse_if_set_up()?;
        self.create_folder()
            .map_err(|e| DesktopError::storage("create folder", e))?;
        check_own_folder(&self.dir)?;
        let _lock = self.lock()?;
        step("lock held").map_err(|e| DesktopError::storage("lock settings", e))?;
        self.refuse_if_set_up()?;
        self.clear_unfinished_setup()?;

        let identity = SoftwareIdentity::generate();
        let key = KeyFile {
            v: STATE_VERSION,
            kind: "signet-passkey-machine-key".into(),
            secret: signet_passkey::relay::encode(&identity.to_secret_bytes()),
        };
        let mut key = zeroize::Zeroizing::new(
            serde_json::to_vec_pretty(&key)
                .map_err(|e| DesktopError::storage("encode machine key", e))?,
        );
        key.push(b'\n');
        let settings = encode_state(&State {
            v: STATE_VERSION,
            device_name: device_name.trim().to_owned(),
            relay,
            pairings: Vec::new(),
            sites: BTreeSet::new(),
            new_passkeys: true,
            recent: Vec::new(),
        })?;
        self.set_up(&key, &settings)
            .map_err(|e| DesktopError::storage("set up", e))
            .map_err(|error| match self.clear_unfinished_setup() {
                Ok(()) => error,
                Err(cleanup) => {
                    DesktopError::storage("clear unfinished setup", format!("{cleanup} ({error})"))
                }
            })?;
        // Setup is finished. If this fails, the next change to the settings
        // does it.
        let _ = self.remove_setup_folder();
        Ok(identity.public())
    }

    /// Refuse when there is a key, or settings that no unfinished setup can
    /// have left. The order matters: a setup that finishes while this looks
    /// has put its key in place before it removes its folder.
    fn refuse_if_set_up(&self) -> Result<(), DesktopError> {
        let taken = |name: &str| {
            is_taken(&self.dir.join(name)).map_err(|e| DesktopError::storage("inspect folder", e))
        };
        let settings_only = taken(STATE_FILE)? && !taken(SETUP_DIR)?;
        if taken(KEY_FILE)? {
            return Err(DesktopError::AlreadyInitialized(
                self.dir.display().to_string(),
            ));
        }
        if settings_only {
            return Err(self.settings_without_key());
        }
        Ok(())
    }

    fn settings_without_key(&self) -> DesktopError {
        DesktopError::Storage(format!(
            "settings already exist in {} without their machine key; restore the key, or move \
             {STATE_FILE} away to set up again",
            self.dir.display()
        ))
    }

    /// Create the folder, open to its owner only from the start.
    fn create_folder(&self) -> std::io::Result<()> {
        let mut missing = Vec::new();
        for folder in self.dir.ancestors() {
            if folder.as_os_str().is_empty() || is_taken(folder)? {
                break;
            }
            missing.push(folder);
        }
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&self.dir)?;
        step("folder created")?;
        let sync_parent = |folder: &Path| match folder.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => sync_folder(parent),
            _ => sync_folder(Path::new(".")),
        };
        if missing.is_empty() {
            // A setup that was cut off may have made it. This account may not
            // be able to read the folder it is in, which is no reason to stop.
            let _ = sync_parent(&self.dir);
        }
        for folder in missing {
            sync_parent(folder)?;
        }
        step("folder on disk")
    }

    /// Write both files in the setup folder, then put them in place, the key
    /// last. Each stage is on disk before the next one starts. Putting the key
    /// in place finishes the setup; a link, unlike a rename, can't replace a
    /// file that is already there.
    fn set_up(&self, key: &[u8], settings: &[u8]) -> std::io::Result<()> {
        let unfinished = self.dir.join(SETUP_DIR);
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&unfinished)?;
        step("setup folder created")?;
        write_private(&unfinished.join(STATE_FILE), settings)?;
        write_private(&unfinished.join(KEY_FILE), key)?;
        sync_folder(&unfinished)?;
        sync_folder(&self.dir)?;
        step("setup folder on disk")?;
        for name in [STATE_FILE, KEY_FILE] {
            std::fs::hard_link(unfinished.join(name), self.dir.join(name))?;
            step("file put in place")?;
            sync_folder(&self.dir)?;
            step("file in place on disk")?;
        }
        Ok(())
    }

    /// Remove what a setup that didn't finish left behind. Does nothing once
    /// there is a key. Settings in place are removed only when they are exactly
    /// what that setup wrote. Call with the lock held.
    fn clear_unfinished_setup(&self) -> Result<(), DesktopError> {
        let inspect = |e| DesktopError::storage("inspect unfinished setup", e);
        let unfinished = self.dir.join(SETUP_DIR);
        let remove = |e| DesktopError::storage(&format!("remove {}", unfinished.display()), e);
        if is_taken(&self.dir.join(KEY_FILE)).map_err(inspect)?
            || !is_taken(&unfinished).map_err(inspect)?
        {
            return Ok(());
        }
        check_own_folder(&unfinished)?;
        let settings = self.dir.join(STATE_FILE);
        if is_taken(&settings).map_err(inspect)? {
            if !same_file(&settings, &unfinished.join(STATE_FILE)).map_err(inspect)? {
                return Err(self.settings_without_key());
            }
            // Gone for good before the folder that shows whose they were.
            std::fs::remove_file(&settings)
                .and_then(|()| step("settings taken back"))
                .and_then(|()| sync_folder(&self.dir))
                .and_then(|()| step("settings taken back on disk"))
                .map_err(remove)?;
        }
        self.remove_setup_folder().map_err(remove)
    }

    /// Remove the setup folder and the two files setup writes there. Fails if
    /// it holds anything else.
    fn remove_setup_folder(&self) -> std::io::Result<()> {
        let unfinished = self.dir.join(SETUP_DIR);
        for name in [KEY_FILE, STATE_FILE] {
            match std::fs::remove_file(unfinished.join(name)) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
                _ => step("setup file removed")?,
            }
        }
        std::fs::remove_dir(&unfinished)?;
        step("setup folder removed")?;
        sync_folder(&self.dir)
    }

    /// The machine key.
    pub fn identity(&self) -> Result<SoftwareIdentity, DesktopError> {
        let path = self.dir.join(KEY_FILE);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => zeroize::Zeroizing::new(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(DesktopError::NotInitialized)
            }
            Err(error) => return Err(DesktopError::storage("read machine key", error)),
        };
        let key: KeyFile = serde_json::from_slice(&bytes)
            .map_err(|_| DesktopError::Storage("machine key file is damaged".into()))?;
        let secret = zeroize::Zeroizing::new(
            signet_passkey::relay::decode(&key.secret)
                .map_err(|_| DesktopError::Storage("machine key file is damaged".into()))?,
        );
        if key.v != STATE_VERSION {
            return Err(DesktopError::Storage(
                "machine key file is from another version".into(),
            ));
        }
        SoftwareIdentity::from_secret_bytes(&secret)
            .map_err(|_| DesktopError::Storage("machine key file is damaged".into()))
    }

    pub fn load(&self) -> Result<State, DesktopError> {
        let bytes = match std::fs::read(self.dir.join(STATE_FILE)) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(DesktopError::NotInitialized)
            }
            Err(error) => return Err(DesktopError::storage("read settings", error)),
        };
        let state: State = serde_json::from_slice(&bytes)
            .map_err(|e| DesktopError::storage("settings file is damaged", e))?;
        if state.v != STATE_VERSION {
            return Err(DesktopError::Storage(
                "settings file is from another version".into(),
            ));
        }
        Ok(state)
    }

    fn write_state(&self, state: &State) -> Result<(), DesktopError> {
        let bytes = encode_state(state)?;
        let temporary = self
            .dir
            .join(format!("{STATE_FILE}.{}.tmp", std::process::id()));
        // A file already there was left by a killed process that had this id.
        let mut file = std::fs::File::create(&temporary)
            .map_err(|e| DesktopError::storage("write settings", e))?;
        let written = file.write_all(&bytes).and_then(|()| file.sync_all());
        drop(file);
        written
            .map_err(|e| DesktopError::storage("write settings", e))
            .and_then(|()| {
                std::fs::rename(&temporary, self.dir.join(STATE_FILE))
                    .map_err(|e| DesktopError::storage("replace settings", e))
            })
            .map_err(|e| rollback_file(&temporary, "remove temporary settings", e))?;
        // Until the folder is on disk too, a power loss can bring back the old
        // settings.
        sync_folder(&self.dir)
            .map_err(|e| DesktopError::storage("settings replaced, but perhaps not for good", e))
    }

    /// Hold the lock until the returned file is dropped. The operating system
    /// releases it if this process dies, which happens in ordinary use: the
    /// browser kills the program when a page closes.
    fn lock(&self) -> Result<std::fs::File, DesktopError> {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.dir.join(LOCK_FILE))
            .map_err(|e| DesktopError::storage("lock settings", e))?;
        let started = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if started.elapsed() > Duration::from_secs(5) {
                        return Err(DesktopError::Storage(
                            "settings are locked by another process".into(),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(std::fs::TryLockError::Error(error)) => {
                    return Err(DesktopError::storage("lock settings", error))
                }
            }
        }
    }

    /// Change the settings. The closure sees the latest saved state, and what
    /// it returns is passed back after the change is saved.
    pub fn update<T>(&self, change: impl FnOnce(&mut State) -> T) -> Result<T, DesktopError> {
        // Before the lock, so that a computer that is not set up says so.
        self.load()?;
        let _lock = self.lock()?;
        let mut state = self.load()?;
        // Settings a setup has put in place are not in use until its key is.
        if !self.is_initialized() {
            return Err(DesktopError::NotInitialized);
        }
        // Left by a setup that was cut off after it had finished.
        let unfinished = self.dir.join(SETUP_DIR);
        if is_taken(&unfinished).unwrap_or(false) && check_own_folder(&unfinished).is_ok() {
            let _ = self.remove_setup_folder();
        }
        let result = change(&mut state);
        self.write_state(&state)?;
        Ok(result)
    }
}

#[cfg(all(test, unix))]
mod interrupted;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_store_keeps_one_identity_and_refuses_to_replace_it() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("signet"));
        assert!(matches!(store.load(), Err(DesktopError::NotInitialized)));
        assert!(matches!(
            store.identity(),
            Err(DesktopError::NotInitialized)
        ));

        let public = store.init("Work laptop", "http://127.0.0.1:8787/").unwrap();
        assert_eq!(store.identity().unwrap().public(), public);
        let state = store.load().unwrap();
        assert_eq!(state.relay, "http://127.0.0.1:8787");
        assert_eq!(state.device_name, "Work laptop");
        assert!(state.new_passkeys);

        assert!(matches!(
            store.init("Again", "http://127.0.0.1:8787"),
            Err(DesktopError::AlreadyInitialized(_))
        ));
        assert_eq!(store.identity().unwrap().public(), public);
    }

    #[cfg(unix)]
    #[test]
    fn the_machine_key_is_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("signet"));
        store.init("Work laptop", "http://127.0.0.1:8787").unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&store.dir().join(KEY_FILE)), 0o600);
        assert_eq!(mode(store.dir()), 0o700);
    }

    #[test]
    fn bad_names_and_relays_are_refused_before_anything_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("signet"));
        assert!(store.init("", "http://127.0.0.1:8787").is_err());
        assert!(store.init("Laptop", "http://relay.example").is_err());
        assert!(!store.dir().exists());
    }

    #[test]
    fn a_lock_left_by_a_killed_process_does_not_block_the_next_one() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("signet"));
        store.init("Work laptop", "http://127.0.0.1:8787").unwrap();
        std::fs::write(store.dir().join(LOCK_FILE), b"").unwrap();
        store.update(|state| state.new_passkeys = false).unwrap();

        // A process that is alive and holds it does.
        let held = store.lock().unwrap();
        let (sent, done) = std::sync::mpsc::channel();
        let other = store.clone();
        let thread = std::thread::spawn(move || {
            other.update(|state| state.new_passkeys = true).unwrap();
            sent.send(()).unwrap();
        });
        assert!(done.recv_timeout(Duration::from_millis(200)).is_err());
        drop(held);
        thread.join().unwrap();
        assert!(store.load().unwrap().new_passkeys);
    }

    #[test]
    fn settings_staged_by_a_killed_process_do_not_block_a_later_one() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("signet"));
        store.init("Work laptop", "http://127.0.0.1:8787").unwrap();
        // Longer than the settings, so that what is left of it would show.
        let staged = format!("{STATE_FILE}.{}.tmp", std::process::id());
        std::fs::write(store.dir().join(&staged), [b'x'; 4096]).unwrap();
        store.update(|state| state.new_passkeys = false).unwrap();
        assert!(!store.load().unwrap().new_passkeys);
        assert!(!store.dir().join(&staged).exists());
    }

    #[test]
    fn concurrent_changes_are_all_kept() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("signet"));
        store.init("Work laptop", "http://127.0.0.1:8787").unwrap();
        let threads: Vec<_> = (0..8)
            .map(|n| {
                let store = store.clone();
                std::thread::spawn(move || {
                    for m in 0..5 {
                        store
                            .update(|state| state.sites.insert(format!("site-{n}-{m}.example")))
                            .unwrap();
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(store.load().unwrap().sites.len(), 40);
    }
}
