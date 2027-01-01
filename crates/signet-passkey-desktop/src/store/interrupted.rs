//! Setup cut off at every point it can be, and run again.
use super::*;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

const RELAY: &str = "http://127.0.0.1:8787";

thread_local! {
    /// How many more steps to let pass, and what happens at the one after.
    static CUT: Cell<Option<(usize, Cut)>> = const { Cell::new(None) };
}

#[derive(Clone, Copy)]
enum Cut {
    /// Say so on standard output and wait there to be killed.
    Wait,
    /// Fail, as a full disk would.
    Fail,
}

pub(super) fn step(reached: &str) -> std::io::Result<()> {
    match CUT.get() {
        Some((0, Cut::Wait)) => {
            // Not `println!`, which the test harness keeps to itself.
            writeln!(std::io::stdout(), "\nstopped: {reached}")?;
            std::io::stdout().flush()?;
            loop {
                std::thread::park();
            }
        }
        Some((0, Cut::Fail)) => {
            CUT.set(None);
            Err(std::io::Error::other("injected"))
        }
        Some((left, cut)) => {
            CUT.set(Some((left - 1, cut)));
            Ok(())
        }
        None => Ok(()),
    }
}

/// The body of a process that [`kill_setup`] starts. Does nothing otherwise.
#[test]
fn setup_in_a_process_of_its_own() {
    let Some(dir) = std::env::var_os("SIGNET_TEST_SETUP_DIR") else {
        return;
    };
    let steps = std::env::var("SIGNET_TEST_SETUP_STEPS").unwrap();
    CUT.set(Some((steps.parse().unwrap(), Cut::Wait)));
    Store::open(dir).init("Interrupted", RELAY).unwrap();
}

/// Run setup in another process and kill it after `steps` steps. Returns where
/// it was, or nothing when it finished first.
fn kill_setup(dir: &Path, steps: usize) -> Option<String> {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "store::interrupted::setup_in_a_process_of_its_own",
        ])
        .env("SIGNET_TEST_SETUP_DIR", dir)
        .env("SIGNET_TEST_SETUP_STEPS", steps.to_string())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stopped = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .find_map(|line| Some(line.unwrap().strip_prefix("stopped: ")?.to_owned()));
    if stopped.is_some() {
        child.kill().unwrap();
    }
    let status = child.wait().unwrap();
    assert_eq!(status.success(), stopped.is_none(), "{status}");
    stopped
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Every name under `dir`, with what it holds.
fn contents(dir: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut found = BTreeMap::new();
    for name in names(dir) {
        let path = dir.join(name);
        if path.is_dir() {
            found.extend(contents(&path));
            found.insert(path, None);
        } else {
            let bytes = std::fs::read(&path).unwrap();
            found.insert(path, Some(bytes));
        }
    }
    found
}

fn copy(from: &Path, to: &Path) {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(to).unwrap();
    for name in names(from) {
        let (source, target) = (from.join(&name), to.join(&name));
        if source.is_dir() {
            copy(&source, &target);
        } else {
            std::fs::copy(source, target).unwrap();
        }
    }
}

/// After a setup that was cut off: either it had put its key in place, and
/// that identity stays, or setup runs again as if for the first time. In both
/// cases the computer then works. Returns whether it had finished.
fn settle(dir: &Path) -> bool {
    let store = Store::open(dir);
    let finished = store.identity().ok().map(|identity| identity.public());
    assert_eq!(store.is_initialized(), finished.is_some());
    if finished.is_none() {
        assert!(matches!(
            store.update(|state| state.new_passkeys = false),
            Err(DesktopError::NotInitialized)
        ));
    }
    let before = finished.as_ref().map(|_| contents(dir));
    let again = store.init("Again", "http://127.0.0.1:8788");
    let (public, name, relay) = match &finished {
        Some(public) => {
            assert!(matches!(again, Err(DesktopError::AlreadyInitialized(_))));
            assert_eq!(Some(contents(dir)), before);
            (public.clone(), "Interrupted", RELAY)
        }
        None => (again.unwrap(), "Again", "http://127.0.0.1:8788"),
    };
    let state = store.load().unwrap();
    assert_eq!((&*state.device_name, &*state.relay), (name, relay));
    store.update(|state| state.new_passkeys = false).unwrap();
    assert_eq!(store.identity().unwrap().public(), public);
    assert_eq!(names(dir), [KEY_FILE, STATE_FILE, LOCK_FILE]);
    finished.is_some()
}

#[test]
fn a_setup_killed_at_any_step_can_be_run_again_or_had_finished() {
    let scratch = tempfile::tempdir().unwrap();
    let mut places = Vec::new();
    let mut finished = Vec::new();
    for steps in 0.. {
        // A folder in a folder that isn't there either.
        let dir = scratch.path().join(format!("{steps}/signet"));
        let Some(place) = kill_setup(&dir, steps) else {
            break;
        };
        finished.push(settle(&dir));
        places.push(place);
    }
    // The first and last points, so that the loop can't pass by doing nothing.
    assert_eq!(places.first().unwrap(), "folder created");
    assert_eq!(places.last().unwrap(), "folder to be synced");
    // Nothing is finished until the second file, the key, is in place, and
    // from then on it always is.
    let key = places
        .iter()
        .enumerate()
        .filter(|(_, place)| *place == "file put in place")
        .nth(1)
        .unwrap()
        .0;
    let expected: Vec<_> = (0..places.len()).map(|at| at >= key).collect();
    assert_eq!(finished, expected, "{places:?}");
}

#[test]
fn a_recovery_killed_at_any_step_can_be_run_again() {
    let scratch = tempfile::tempdir().unwrap();
    // A setup killed with its settings in place and not yet its key: the state
    // in which there is most to undo.
    let left = scratch.path().join("left");
    let settings_in_place = (0..)
        .find(|steps| {
            let _ = std::fs::remove_dir_all(&left);
            kill_setup(&left, *steps).unwrap() == "file in place on disk"
        })
        .unwrap();
    assert!(settings_in_place > 0);
    assert_eq!(names(&left), [SETUP_DIR, STATE_FILE, LOCK_FILE]);
    let mut places = Vec::new();
    for steps in 0.. {
        let dir = scratch.path().join(steps.to_string());
        copy(&left, &dir);
        let Some(place) = kill_setup(&dir, steps) else {
            break;
        };
        settle(&dir);
        places.push(place);
    }
    assert!(places.iter().any(|place| place == "settings taken back"));
    assert_eq!(places.last().unwrap(), "folder to be synced");
}

#[test]
fn a_setup_that_fails_at_any_step_leaves_nothing_or_an_identity() {
    let scratch = tempfile::tempdir().unwrap();
    let mut failures = 0;
    for steps in 0.. {
        let dir = scratch.path().join(steps.to_string());
        CUT.set(Some((steps, Cut::Fail)));
        let result = Store::open(&dir).init("Interrupted", RELAY);
        if CUT.take().is_some() {
            result.unwrap();
            break;
        }
        failures += usize::from(result.is_err());
        let store = Store::open(&dir);
        if store.identity().is_err() {
            assert!(result.is_err());
            assert!(names(&dir).iter().all(|name| name == LOCK_FILE));
        }
        settle(&dir);
    }
    assert!(failures > 10, "{failures}");
}

#[test]
fn a_half_written_setup_is_cleared() {
    let scratch = tempfile::tempdir().unwrap();
    let whole = scratch.path().join("whole");
    Store::open(&whole).init("Whole", RELAY).unwrap();
    for length in [0, 1, 40] {
        for name in [STATE_FILE, KEY_FILE] {
            let dir = scratch.path().join(format!("{name}-{length}"));
            copy(&whole, &dir);
            let unfinished = dir.join(SETUP_DIR);
            copy(&whole, &unfinished);
            std::fs::remove_file(unfinished.join(LOCK_FILE)).unwrap();
            std::fs::remove_file(dir.join(KEY_FILE)).unwrap();
            std::fs::remove_file(dir.join(STATE_FILE)).unwrap();
            let half = std::fs::read(whole.join(name)).unwrap()[..length].to_vec();
            std::fs::write(unfinished.join(name), half).unwrap();
            assert!(!settle(&dir));
        }
    }
}

#[test]
fn a_folder_of_another_account_is_refused() {
    let scratch = tempfile::tempdir().unwrap();
    let dir = scratch.path().join("signet");
    Store::open(&dir).init("Laptop", RELAY).unwrap();
    let account = rustix::process::geteuid().as_raw();
    assert!(check_private_folder(&dir, account).is_ok());
    let refused = check_private_folder(&dir, account + 1).unwrap_err();
    assert!(refused.to_string().contains("another account"));
}

#[test]
fn a_change_is_reported_saved_only_once_the_folder_is_on_disk() {
    let scratch = tempfile::tempdir().unwrap();
    let store = Store::open(scratch.path().join("signet"));
    store.init("Laptop", RELAY).unwrap();
    CUT.set(Some((0, Cut::Fail)));
    let saved = store.update(|state| state.new_passkeys = false);
    assert!(CUT.take().is_none(), "the folder was not synced");
    assert!(saved.unwrap_err().to_string().contains("replaced"));
    // What was replaced is whole, and the change can be made again.
    assert!(!store.load().unwrap().new_passkeys);
    store.update(|state| state.new_passkeys = true).unwrap();
}
