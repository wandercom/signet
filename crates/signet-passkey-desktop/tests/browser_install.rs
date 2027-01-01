#![cfg(unix)]

use std::error::Error;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use signet_passkey_desktop::browser;
use tempfile::TempDir;

const EXTENSION_ID: &str = "abcdefghijklmnopabcdefghijklmnop";

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct Profile {
    binary: PathBuf,
    home: TempDir,
    config: TempDir,
    manifests: TempDir,
}

impl Profile {
    fn new() -> io::Result<Self> {
        Ok(Self {
            binary: fs::canonicalize(env!("CARGO_BIN_EXE_signet-passkey"))?,
            home: tempfile::tempdir()?,
            config: tempfile::tempdir()?,
            manifests: tempfile::tempdir()?,
        })
    }

    // C2: even the program launched from the manifest gets a fresh environment.
    fn command(&self, program: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("HOME", self.home.path())
            .env("XDG_CONFIG_HOME", self.config.path())
            .env("PATH", "/usr/bin:/bin")
            .current_dir(self.home.path());
        command
    }

    fn cli(&self, env_dir: Option<&Path>) -> Command {
        let mut command = self.command(&self.binary);
        if let Some(dir) = env_dir {
            command.env("SIGNET_PASSKEY_DIR", dir);
        }
        command
    }

    fn seed(&self, env_dir: Option<&Path>, site: &str) -> io::Result<()> {
        let relay = "http://127.0.0.1:8080";
        let init = ["init", "--name", "browser-test", "--relay", relay];
        run(self.cli(env_dir).args(init))?;
        run(self.cli(env_dir).args(["sites", "add", site]))?;
        Ok(())
    }

    fn install(&self, env_dir: Option<&Path>, flag_dir: Option<&Path>) -> TestResult<PathBuf> {
        self.install_with(self.cli(env_dir), flag_dir)
    }

    fn install_with(&self, mut command: Command, flag_dir: Option<&Path>) -> TestResult<PathBuf> {
        if let Some(dir) = flag_dir {
            command.arg("--dir").arg(dir);
        }
        command.args(["browser", "install", "--extension-id", EXTENSION_ID]);
        run(command.arg("--manifest-dir").arg(self.manifests.path()))?;

        let mut files = Vec::new();
        for entry in fs::read_dir(self.manifests.path())? {
            let path = entry?.path();
            if path.extension() == Some(OsStr::new("json")) {
                files.push(path);
            }
        }
        let [file] = files.as_slice() else {
            return Err(format!("expected one manifest, found {files:?}").into());
        };
        let manifest: serde_json::Value = serde_json::from_slice(&fs::read(file)?)?;
        let program = manifest["path"].as_str().ok_or("missing host path")?;
        Ok(PathBuf::from(program))
    }

    fn assert_only_site(&self, program: &Path, site: &str) -> TestResult {
        let stdout = run(self.command(program).args(["sites", "list"]))?;
        let listing = String::from_utf8(stdout)?;
        assert_eq!(listing.lines().collect::<Vec<_>>(), [site]);
        Ok(())
    }
}

fn run(command: &mut Command) -> io::Result<Vec<u8>> {
    let output = command.output()?;
    assert!(
        output.status.success(),
        "{command:?} exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output.stdout)
}

#[test]
fn manifest_host_keeps_the_environment_selected_store() -> TestResult {
    let profile = Profile::new()?;
    let parent = tempfile::tempdir()?;
    let store = parent.path().join("team dir");
    // D1: falling back to a working default store must still fail the exact listing.
    profile.seed(None, "default.test")?;
    profile.seed(Some(&store), "selected.test")?;
    let program = profile.install(Some(&store), None)?;
    profile.assert_only_site(&program, "selected.test")
}

#[test]
fn explicit_directory_wins_over_the_install_environment() -> TestResult {
    let profile = Profile::new()?;
    let parent = tempfile::tempdir()?;
    let env_store = parent.path().join("environment");
    let explicit_store = parent.path().join("explicit");
    // D2: reversing precedence would list the other valid store's site.
    profile.seed(Some(&env_store), "environment.test")?;
    profile.seed(Some(&explicit_store), "explicit.test")?;
    let program = profile.install(Some(&env_store), Some(&explicit_store))?;
    profile.assert_only_site(&program, "explicit.test")
}

#[test]
fn unset_and_empty_directory_install_the_executable_directly() -> TestResult {
    // D2: either default case acquiring a launcher changes the manifest path.
    for env_dir in [None, Some(Path::new(""))] {
        let profile = Profile::new()?;
        let mut command = profile.cli(env_dir);
        command.env_remove("XDG_CONFIG_HOME");
        let program = profile.install_with(command, None)?;
        assert_eq!(program, profile.binary, "SIGNET_PASSKEY_DIR = {env_dir:?}");
    }
    Ok(())
}

// The browser may be started without the variable the settings were found by.
#[cfg(not(target_os = "macos"))]
#[test]
fn manifest_host_keeps_the_store_found_through_the_configuration_folder() -> TestResult {
    let profile = Profile::new()?;
    profile.seed(None, "configured.test")?;
    let usual = |program: &Path| {
        let mut command = profile.command(program);
        command.env_remove("XDG_CONFIG_HOME");
        command
    };
    let init = [
        "init",
        "--name",
        "usual",
        "--relay",
        "http://127.0.0.1:8080",
    ];
    run(usual(&profile.binary).args(init))?;
    run(usual(&profile.binary).args(["sites", "add", "usual.test"]))?;
    let program = profile.install(None, None)?;
    let listing = run(usual(&program).args(["sites", "list"]))?;
    assert_eq!(String::from_utf8(listing)?.trim(), "configured.test");
    Ok(())
}

// A relative path would mean another store in every working directory.
#[cfg(not(target_os = "macos"))]
#[test]
fn a_relative_configuration_folder_is_ignored() -> TestResult {
    let profile = Profile::new()?;
    let relative = |arguments: &[&str]| {
        let mut command = profile.cli(None);
        command.env("XDG_CONFIG_HOME", "relative").args(arguments);
        run(&mut command)
    };
    relative(&["init", "--name", "a", "--relay", "http://127.0.0.1:8080"])?;
    assert!(!profile.home.path().join("relative").exists());
    let usual = profile.home.path().join(".config/signet-passkey");
    assert!(usual.join("state.json").is_file());
    Ok(())
}

// Chrome, Chromium and the others look under XDG_CONFIG_HOME when it is set,
// so a manifest anywhere else is never found.
#[cfg(not(target_os = "macos"))]
#[test]
fn the_manifest_goes_where_the_browser_keeps_its_configuration() -> TestResult {
    let manifest = "chromium/NativeMessagingHosts/io.github.jmcentire.signet_passkey.json";
    let install = ["browser", "install", "--extension-id", EXTENSION_ID];
    let profile = Profile::new()?;
    profile.seed(None, "site.test")?;
    let mut command = profile.cli(None);
    run(command.args(install).args(["--browser", "chromium"]))?;
    assert!(profile.config.path().join(manifest).is_file());
    assert!(!profile.home.path().join(".config").exists());

    // Chrome's own variable comes first.
    let chrome = tempfile::tempdir()?;
    fs::remove_file(profile.config.path().join(manifest))?;
    let mut command = profile.cli(None);
    command.env("CHROME_CONFIG_HOME", chrome.path());
    run(command.args(install).args(["--browser", "chromium"]))?;
    assert!(chrome.path().join(manifest).is_file());
    assert!(!profile.config.path().join(manifest).exists());

    // Unset, empty and relative all mean the default, as the specification says.
    for config in [None, Some(""), Some("relative")] {
        let profile = Profile::new()?;
        let mut command = profile.cli(None);
        command.env_remove("XDG_CONFIG_HOME");
        if let Some(config) = config {
            command.env("XDG_CONFIG_HOME", config);
        }
        run(command.args(install).args(["--browser", "chromium"]))?;
        assert!(profile.home.path().join(".config").join(manifest).is_file());
    }
    Ok(())
}

// Linux allows such a name; a manifest, which is JSON, cannot hold it.
#[cfg(target_os = "linux")]
#[test]
fn a_program_path_that_is_not_utf8_is_an_error() -> TestResult {
    use std::os::unix::ffi::OsStrExt;
    let folder = tempfile::tempdir()?;
    let program = folder.path().join(OsStr::from_bytes(b"signet-\xff"));
    let hosts = folder.path().join("hosts");
    let refused = browser::install(&hosts, &program, EXTENSION_ID, None).unwrap_err();
    assert!(refused.to_string().contains("UTF-8"), "{refused}");
    assert!(!hosts.exists(), "nothing was written");
    Ok(())
}
