#![cfg(unix)]

use std::error::Error;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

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
        let mut command = self.cli(env_dir);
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
    let store = tempfile::Builder::new().prefix("team dir ").tempdir()?;
    // D1: falling back to a working default store must still fail the exact listing.
    profile.seed(None, "default.test")?;
    profile.seed(Some(store.path()), "selected.test")?;
    let program = profile.install(Some(store.path()), None)?;
    profile.assert_only_site(&program, "selected.test")
}

#[test]
fn explicit_directory_wins_over_the_install_environment() -> TestResult {
    let profile = Profile::new()?;
    let env_store = tempfile::tempdir()?;
    let explicit_store = tempfile::tempdir()?;
    // D2: reversing precedence would list the other valid store's site.
    profile.seed(Some(env_store.path()), "environment.test")?;
    profile.seed(Some(explicit_store.path()), "explicit.test")?;
    let program = profile.install(Some(env_store.path()), Some(explicit_store.path()))?;
    profile.assert_only_site(&program, "explicit.test")
}

#[test]
fn unset_and_empty_directory_install_the_executable_directly() -> TestResult {
    // D2: either default case acquiring a launcher changes the manifest path.
    for env_dir in [None, Some(Path::new(""))] {
        let profile = Profile::new()?;
        let program = profile.install(env_dir, None)?;
        assert_eq!(program, profile.binary, "SIGNET_PASSKEY_DIR = {env_dir:?}");
    }
    Ok(())
}
