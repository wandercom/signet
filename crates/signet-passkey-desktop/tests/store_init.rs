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
    let temp = tempfile::tempdir().unwrap();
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
    assert_entries(dir, &["machine-key.json", "state.json"]);

    assert!(matches!(
        reopened.init("Replacement", "http://127.0.0.1:8103"),
        Err(DesktopError::AlreadyInitialized(_))
    ));
    let after = Store::open(dir);
    assert_eq!(success(after.load()), state);
    assert_eq!(success(after.identity()).public(), public);
    assert_entries(dir, &["machine-key.json", "state.json"]);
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
    assert_entries(dir, &["machine-key.json"]);
}

// #7 C1. A missing key does not give a new setup ownership of state.json.
// Compare the prior owner's bytes so even a partial rewrite is visible.
#[test]
fn missing_key_does_not_make_existing_settings_replaceable() {
    let temp = tempfile::tempdir().unwrap();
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
    assert_entries(dir, &["state.json"]);
}

// #7 C1. Release both callers at the public init boundary. Either may win,
// but the loser must not remove the winner's key or publish its own settings.
#[test]
fn competing_initializers_leave_one_complete_setup() {
    use std::sync::Barrier;
    use std::thread;

    let temp = tempfile::tempdir().unwrap();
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
    assert_entries(dir, &["machine-key.json", "state.json"]);
}

// Pairing refuses these names, and setup doesn't run twice, so accepting one
// here would leave a computer that can never be paired.
#[test]
fn setup_refuses_a_name_that_pairing_would_refuse() {
    let temp = tempfile::tempdir().unwrap();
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
