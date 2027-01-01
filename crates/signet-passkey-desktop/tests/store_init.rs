use std::fs;
use std::path::Path;

use signet_passkey::IdentityKeys;
use signet_passkey_desktop::{DesktopError, Store};

// Keep storage errors, which may describe key material, out of panic output.
#[track_caller]
fn success<T>(result: Result<T, DesktopError>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => panic!("unexpected store error"),
    }
}

// Setup takes a folder that is there already only if nobody else can enter it.
fn private_folder() -> tempfile::TempDir {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    builder.tempdir().unwrap()
}

#[track_caller]
fn assert_entries(dir: &Path, expected: &[&str]) {
    let mut paths: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    paths.sort();
    let expected: Vec<_> = expected.iter().map(|name| dir.join(name)).collect();
    assert_eq!(paths, expected);
}

// #7 D1–D2 regression. A stranded key or staging file fails the first
// inventory even if a later init would silently clean up the failed attempt.
#[test]
fn settings_failure_allows_clean_retry_and_preserves_the_successful_setup() {
    let temp = private_folder();
    let dir = temp.path();
    let store = Store::open(dir);
    let settings = dir.join("state.json");
    fs::create_dir(&settings).unwrap();

    assert!(matches!(
        store.init("First", "http://127.0.0.1:8101"),
        Err(DesktopError::Storage(_))
    ));
    assert_entries(dir, &["state.json"]);
    fs::remove_dir(&settings).unwrap();

    let public = success(store.init("  Retry  ", "http://127.0.0.1:8102/"));
    let reopened = Store::open(dir);
    let state = success(reopened.load());
    assert_eq!(state.device_name, "Retry");
    assert_eq!(state.relay, "http://127.0.0.1:8102");
    assert_eq!(success(reopened.identity()).public(), public);
    assert_entries(dir, &["machine-key.json", "state.json", "state.lock"]);

    assert!(matches!(
        reopened.init("Replacement", "http://127.0.0.1:8103"),
        Err(DesktopError::AlreadyInitialized(_))
    ));
    let after = Store::open(dir);
    assert_eq!(success(after.load()), state);
    assert_eq!(success(after.identity()).public(), public);
    assert_entries(dir, &["machine-key.json", "state.json", "state.lock"]);
}

// #7 C1–C2. Losing settings must never authorize replacing or rolling back
// a prior owner's key. Let init create the folder so its mode is observable.
#[test]
fn missing_settings_do_not_make_an_existing_key_replaceable() {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(temp.path().join("store"));
    let dir = store.dir();
    let public = success(store.init("Original", "http://127.0.0.1:8201"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let folder = fs::metadata(dir).unwrap();
        let key = fs::metadata(dir.join("machine-key.json")).unwrap();
        assert_eq!(folder.permissions().mode() & 0o777, 0o700);
        assert_eq!(key.permissions().mode() & 0o777, 0o600);
    }

    fs::remove_file(dir.join("state.json")).unwrap();
    let reopened = Store::open(dir);
    assert!(reopened.init("New", "http://127.0.0.1:8202").is_err());

    let after = Store::open(dir);
    assert_eq!(success(after.identity()).public(), public);
    assert!(matches!(after.load(), Err(DesktopError::NotInitialized)));
    assert_entries(dir, &["machine-key.json", "state.lock"]);
}

// #7 C1. A missing key does not give a new setup ownership of state.json.
// Compare the prior owner's bytes so even a partial rewrite is visible.
#[test]
fn missing_key_does_not_make_existing_settings_replaceable() {
    let temp = private_folder();
    let dir = temp.path();
    let store = Store::open(dir);
    success(store.init("Original", "http://127.0.0.1:8401"));
    let settings = dir.join("state.json");
    let original = fs::read(&settings).unwrap();
    fs::remove_file(dir.join("machine-key.json")).unwrap();

    let reopened = Store::open(dir);
    assert!(reopened.init("New", "http://127.0.0.1:8402").is_err());
    assert!(
        fs::read(&settings).unwrap() == original,
        "existing settings changed"
    );
    assert_entries(dir, &["state.json", "state.lock"]);
}

// #7 C1. Release both callers at the public init boundary. Either may win,
// but the loser must not remove the winner's key or publish its own settings.
#[test]
fn competing_initializers_leave_one_complete_setup() {
    use std::sync::Barrier;
    use std::thread;

    let temp = private_folder();
    let dir = temp.path();
    let first = ("First", "http://127.0.0.1:8301");
    let second = ("Second", "http://127.0.0.1:8302");
    let ready = Barrier::new(2);
    let attempt = |(name, relay): (&str, &str)| {
        let store = Store::open(dir);
        ready.wait();
        store.init(name, relay)
    };
    let results = thread::scope(|scope| {
        let worker = scope.spawn(|| attempt(first));
        let other = attempt(second);
        (worker.join().unwrap(), other)
    });

    let (public, (name, relay)) = match results {
        (Ok(public), Err(_)) => (public, first),
        (Err(_), Ok(public)) => (public, second),
        _ => panic!("expected exactly one successful initialization"),
    };
    let store = Store::open(dir);
    let state = success(store.load());
    assert_eq!(state.device_name, name);
    assert_eq!(state.relay, relay);
    assert_eq!(success(store.identity()).public(), public);
    assert_entries(dir, &["machine-key.json", "state.json", "state.lock"]);
}

// Pairing refuses these names, and setup doesn't run twice, so accepting one
// here would leave a computer that can never be paired.
#[test]
fn setup_refuses_a_name_that_pairing_would_refuse() {
    let temp = private_folder();
    let store = Store::open(temp.path());
    for name in ["Lap\u{202e}top", "Lap\ntop", "  ", &"a".repeat(61)] {
        assert!(matches!(
            store.init(name, "http://127.0.0.1:8101"),
            Err(DesktopError::Other(_))
        ));
        assert_entries(temp.path(), &[]);
    }
    success(store.init("Caf\u{e9} laptop", "http://127.0.0.1:8101"));
}

// What is in a folder, with permissions, without following links.
#[cfg(unix)]
fn snapshot(dir: &Path) -> Vec<(std::path::PathBuf, u32, Vec<u8>)> {
    use std::os::unix::fs::PermissionsExt;
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let metadata = path.symlink_metadata().unwrap();
        let bytes = if metadata.is_file() {
            fs::read(&path).unwrap()
        } else if metadata.is_dir() {
            found.extend(snapshot(&path));
            Vec::new()
        } else {
            let target = fs::read_link(&path).unwrap();
            target.into_os_string().into_encoded_bytes()
        };
        found.push((path, metadata.permissions().mode(), bytes));
    }
    found.sort();
    found
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A folder as a setup leaves it that is cut off between its two files: the
/// settings are in place, and the setup folder shows that they are its own.
#[cfg(unix)]
fn unfinished(dir: &Path) {
    success(Store::open(dir).init("Unfinished", "http://127.0.0.1:8501"));
    add_setup_folder(dir);
    fs::remove_file(dir.join("machine-key.json")).unwrap();
}

#[cfg(unix)]
fn add_setup_folder(dir: &Path) {
    let setup = dir.join("setup.unfinished");
    fs::create_dir(&setup).unwrap();
    set_mode(&setup, 0o700);
    for name in ["machine-key.json", "state.json"] {
        fs::hard_link(dir.join(name), setup.join(name)).unwrap();
    }
}

// Whatever happened to the rest of the folder, a key in place is never
// replaced, and a refused setup changes nothing.
#[cfg(unix)]
#[test]
fn a_key_in_place_is_refused_whatever_surrounds_it() {
    use std::os::unix::fs::symlink;

    type Change = fn(&Path);
    let key = |dir: &Path| dir.join("machine-key.json");
    let changes: [(&str, Change); 15] = [
        ("nothing", |_| {}),
        ("settings in use", |dir| {
            success(Store::open(dir).update(|state| state.sites.insert("example.com".into())));
        }),
        ("settings gone", |dir| {
            fs::remove_file(dir.join("state.json")).unwrap()
        }),
        ("settings damaged", |dir| {
            fs::write(dir.join("state.json"), "{").unwrap()
        }),
        ("settings a link", |dir| {
            fs::rename(dir.join("state.json"), dir.join("elsewhere")).unwrap();
            symlink("elsewhere", dir.join("state.json")).unwrap();
        }),
        ("key damaged", |dir| {
            fs::write(dir.join("machine-key.json"), "").unwrap()
        }),
        ("key a link", |dir| {
            fs::rename(dir.join("machine-key.json"), dir.join("elsewhere")).unwrap();
            symlink("elsewhere", dir.join("machine-key.json")).unwrap();
        }),
        ("key a dangling link", |dir| {
            fs::remove_file(dir.join("machine-key.json")).unwrap();
            symlink("nowhere", dir.join("machine-key.json")).unwrap();
        }),
        ("key a folder", |dir| {
            fs::remove_file(dir.join("machine-key.json")).unwrap();
            fs::create_dir(dir.join("machine-key.json")).unwrap();
        }),
        ("setup folder left", add_setup_folder),
        ("setup folder left, settings gone", |dir| {
            add_setup_folder(dir);
            fs::remove_file(dir.join("state.json")).unwrap();
        }),
        ("setup folder left from another setup", |dir| {
            add_setup_folder(dir);
            for name in ["machine-key.json", "state.json"] {
                let other = dir.join("setup.unfinished").join(name);
                fs::remove_file(&other).unwrap();
                fs::write(&other, "{}").unwrap();
            }
        }),
        ("setup folder empty, settings gone", |dir| {
            fs::create_dir(dir.join("setup.unfinished")).unwrap();
            fs::remove_file(dir.join("state.json")).unwrap();
        }),
        ("folder open to others", |dir| set_mode(dir, 0o755)),
        ("lock file gone", |dir| {
            fs::remove_file(dir.join("state.lock")).unwrap()
        }),
    ];
    for (what, change) in changes {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("signet");
        success(Store::open(&dir).init("Original", "http://127.0.0.1:8601"));
        assert!(key(&dir).exists());
        change(&dir);
        let before = snapshot(temp.path());
        assert!(
            matches!(
                Store::open(&dir).init("New", "http://127.0.0.1:8602"),
                Err(DesktopError::AlreadyInitialized(_))
            ),
            "{what}"
        );
        assert!(snapshot(temp.path()) == before, "{what}: changed");
    }
}

// An unfinished setup is cleared only when everything about it is as a setup
// of this account leaves it.
#[cfg(unix)]
#[test]
fn an_unfinished_setup_that_looks_wrong_is_left_alone() {
    use std::os::unix::fs::symlink;

    type Change = fn(&Path);
    let changes: [(&str, Change); 9] = [
        ("folder open to others", |dir| set_mode(dir, 0o750)),
        ("folder a link", |dir| {
            let real = dir.with_file_name("real");
            fs::rename(dir, &real).unwrap();
            symlink(real, dir).unwrap();
        }),
        ("setup folder open to others", |dir| {
            set_mode(&dir.join("setup.unfinished"), 0o701)
        }),
        ("setup folder a link", |dir| {
            let real = dir.join("real");
            fs::rename(dir.join("setup.unfinished"), &real).unwrap();
            symlink(real, dir.join("setup.unfinished")).unwrap();
        }),
        ("setup folder a file", |dir| {
            fs::remove_dir_all(dir.join("setup.unfinished")).unwrap();
            fs::write(dir.join("setup.unfinished"), "").unwrap();
        }),
        ("no setup folder", |dir| {
            fs::remove_dir_all(dir.join("setup.unfinished")).unwrap()
        }),
        ("settings changed since", |dir| {
            let settings = fs::read_to_string(dir.join("state.json")).unwrap();
            fs::remove_file(dir.join("state.json")).unwrap();
            fs::write(dir.join("state.json"), settings + "\n").unwrap();
        }),
        ("settings a link", |dir| {
            fs::remove_file(dir.join("state.json")).unwrap();
            symlink("setup.unfinished/state.json", dir.join("state.json")).unwrap();
        }),
        ("no settings in the setup folder", |dir| {
            fs::remove_file(dir.join("setup.unfinished/state.json")).unwrap()
        }),
    ];
    for (what, change) in changes {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("signet");
        unfinished(&dir);
        change(&dir);
        let before = snapshot(temp.path());
        assert!(
            matches!(
                Store::open(&dir).init("New", "http://127.0.0.1:8602"),
                Err(DesktopError::Storage(_))
            ),
            "{what}"
        );
        assert!(snapshot(temp.path()) == before, "{what}: changed");
    }

    // A trailing slash makes the operating system follow a link.
    let temp = tempfile::tempdir().unwrap();
    let real = temp.path().join("real");
    unfinished(&real);
    symlink(&real, temp.path().join("link")).unwrap();
    let before = snapshot(temp.path());
    let store = Store::open(format!("{}/link/", temp.path().display()));
    assert!(store.init("New", "http://127.0.0.1:8602").is_err());
    assert!(snapshot(temp.path()) == before);
    // The same one is cleared when nothing is wrong with it.
    success(Store::open(&real).init("New", "http://127.0.0.1:8602"));
    assert_entries(&real, &["machine-key.json", "state.json", "state.lock"]);
}

// Files of someone else in the setup folder are not setup's to remove.
#[cfg(unix)]
#[test]
fn another_file_in_the_setup_folder_is_kept() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("signet");
    unfinished(&dir);
    let other = dir.join("setup.unfinished/notes");
    fs::write(&other, "mine").unwrap();
    assert!(matches!(
        Store::open(&dir).init("New", "http://127.0.0.1:8602"),
        Err(DesktopError::Storage(_))
    ));
    assert_eq!(fs::read(&other).unwrap(), b"mine");
    fs::remove_file(&other).unwrap();
    success(Store::open(&dir).init("New", "http://127.0.0.1:8602"));
}

// A folder the person already has is refused, not changed.
#[cfg(unix)]
#[test]
fn setup_does_not_restrict_a_folder_it_did_not_make() {
    let temp = tempfile::tempdir().unwrap();
    for mode in [0o755, 0o770, 0o701] {
        set_mode(temp.path(), mode);
        let before = snapshot(temp.path());
        let refused = Store::open(temp.path()).init("Laptop", "http://127.0.0.1:8101");
        assert!(refused.err().unwrap().to_string().contains("chmod 700"));
        assert!(snapshot(temp.path()) == before);
        use std::os::unix::fs::PermissionsExt;
        let now = fs::metadata(temp.path()).unwrap().permissions().mode();
        assert_eq!(now & 0o777, mode);
    }
}

// The program itself, twice at the same time, in an empty place and on top of
// an unfinished setup.
#[cfg(unix)]
#[test]
fn of_two_programs_setting_up_at_once_one_succeeds() {
    use std::process::{Command, Stdio};

    for round in 0..20 {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("signet");
        if round % 2 == 1 {
            unfinished(&dir);
        }
        let programs = ["First", "Second"].map(|name| {
            let program = Command::new(env!("CARGO_BIN_EXE_signet-passkey"))
                .arg("--dir")
                .arg(&dir)
                .args(["init", "--relay", "http://127.0.0.1:8701", "--name", name])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            (name, program)
        });
        let results = programs.map(|(name, program)| (name, program.wait_with_output().unwrap()));
        let (won, lost): (Vec<_>, Vec<_>) = results
            .into_iter()
            .partition(|(_, output)| output.status.success());
        assert_eq!((won.len(), lost.len()), (1, 1));
        let complaint = String::from_utf8(lost[0].1.stderr.clone()).unwrap();
        assert!(complaint.contains("already set up"), "{complaint}");
        let store = Store::open(&dir);
        assert_eq!(success(store.load()).device_name, won[0].0);
        let shown = String::from_utf8(won[0].1.stdout.clone()).unwrap();
        let fingerprint = success(store.identity()).public().fingerprint();
        assert!(shown.contains(&fingerprint));
        assert_entries(&dir, &["machine-key.json", "state.json", "state.lock"]);
    }
}
