//! Disposable keys, software authenticator and an ephemeral loopback listener only.
#![cfg(unix)]
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use signet::authority::{
    owner::{file_signer, http, OwnerConfig, OwnerService},
    Authority,
};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
};
use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};

fn cli(dir: &Path, args: &[&str], input: &[u8], success: bool) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_signet"))
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    let v: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        output.status.code(),
        Some(if success { 0 } else { 1 }),
        "{}: {}",
        args[0],
        v["error"]
    );
    assert_eq!(v["ok"], success);
    if !success {
        assert!(v["error"].is_string());
        assert!(v.get("state").is_none());
    }
    v
}

fn bootstrap(dir: &Path, origin: &str, rp_id: &str) -> Value {
    let args = [
        "owner-bootstrap",
        "--dir",
        "service",
        "--origin",
        origin,
        "--rp-id",
        rp_id,
        "--display-name",
        "Test owner",
        "--agent-label",
        "Local agent",
    ];
    let result = cli(dir, &args, &[], true);
    cli(dir, &args, &[], false);
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_cli_round_trip_uses_live_sqlite_router_and_verifies_offline() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let endpoint = format!("{origin}/api/agent");
    let tmp = tempfile::tempdir().unwrap();
    let invitation = bootstrap(tmp.path(), &origin, "localhost");
    let dir = tmp.path().join("service");
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700);
    for name in [
        "owner.seed",
        "executor.seed",
        "agent.seed",
        "authority.sqlite",
        "owner.json",
        "trust.json",
    ] {
        assert_eq!(mode(&dir.join(name)), 0o600);
    }
    let token = invitation["invitation"].as_str().unwrap();
    let owner = fs::read_to_string(dir.join("owner.json")).unwrap();
    assert!(!owner.contains(token));
    let config: OwnerConfig = serde_json::from_str(&owner).unwrap();
    assert_eq!(
        config.enrollment_token_hash,
        hex::encode(Sha256::digest(token))
    );
    assert_eq!(config.enrollment_expires_at, invitation["expires_at"]);
    assert!((890..=900).contains(&(config.enrollment_expires_at - chrono::Utc::now().timestamp())));
    let trust = serde_json::from_slice(&fs::read(dir.join("trust.json")).unwrap()).unwrap();
    let authority = Authority::open(&dir.join("authority.sqlite"), trust).unwrap();
    let mut service = OwnerService::open(
        authority,
        file_signer::load(&dir.join("owner.seed")).unwrap(),
        config,
    )
    .unwrap();
    let (sid, session) = service.session(None).unwrap();
    let csrf = session["csrf"].as_str().unwrap();
    let mut auth = WebauthnAuthenticator::new(SoftPasskey::new(true));
    let options = service
        .begin_enrollment(&sid, csrf, token, "Tester".into())
        .unwrap();
    let credential = auth
        .do_registration(
            origin.parse().unwrap(),
            serde_json::from_value(options["options"].clone()).unwrap(),
        )
        .unwrap();
    service
        .finish_registration(
            &sid,
            csrf,
            options["challenge_id"].as_str().unwrap(),
            &credential,
        )
        .unwrap();
    let server =
        tokio::spawn(async move { axum::serve(listener, http::router(service)).await.unwrap() });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let post = |path: &str| {
        client
            .post(format!("{origin}/api/{path}"))
            .header("origin", &origin)
            .header("cookie", format!("signet-owner-dev={sid}"))
            .header("x-signet-csrf", csrf)
    };
    let body = "Line one\n<em>plain text</em> & https://example.test";
    let digest = "a".repeat(64);
    let common = [
        "--endpoint",
        &endpoint,
        "--trust-config",
        "trust.json",
        "--agent-key-file",
        "agent.seed",
        "--issuer",
        "local-agent",
        "--request-digest",
        &digest,
    ];
    let propose = [&["agent-propose-external", "--document", "-"][..], &common].concat();
    cli(&dir, &propose, &[0xff], false);
    cli(&dir, &propose, b"two\nlines\twith tab", false);
    for seconds in ["59", "86401"] {
        cli(
            &dir,
            &[&propose[..], &["--valid-for", seconds]].concat(),
            &[],
            false,
        );
    }
    let propose = [&propose[..], &["--valid-for", "86400"]].concat();
    let mut signed = Value::Null;
    for purpose in ["reject", "approve"] {
        let proposal = cli(&dir, &propose, body.as_bytes(), true);
        let pid = proposal["proposal_id"].as_str().unwrap();
        let args = [
            &["agent-approval-status", "--proposal-id", pid][..],
            &common,
        ]
        .concat();
        assert_eq!(cli(&dir, &args, &[], true)["state"], "pending");
        let dashboard: Value = post("dashboard")
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let review = &dashboard["requests"][0];
        let remaining = review["expires_at"].as_i64().unwrap() - chrono::Utc::now().timestamp();
        assert!((86_390..=86_400).contains(&remaining));
        assert_eq!(review["agent_label"], "Local agent");
        assert_eq!(review["review"]["kind"], "external");
        assert_eq!(review["review"]["document"], body);
        let begin: Value = post("auth/begin")
            .json(&json!({"purpose":purpose,"proposal_id":pid}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let response = auth
            .do_authentication(
                origin.parse().unwrap(),
                serde_json::from_value(begin["options"].clone()).unwrap(),
            )
            .unwrap();
        let finish = json!({"challenge_id":begin["challenge_id"],"credential":response});
        assert!(post("auth/finish")
            .json(&finish)
            .send()
            .await
            .unwrap()
            .status()
            .is_success());
        assert!(!post("auth/finish")
            .json(&finish)
            .send()
            .await
            .unwrap()
            .status()
            .is_success());
        let result = cli(&dir, &args, &[], true);
        if purpose == "reject" {
            assert_eq!(result["state"], "rejected");
            assert!(result.get("approval").is_none());
        } else {
            assert_eq!(result["state"], "approved");
            let facts = &result["verified"];
            assert!((1..=120).contains(
                &(facts["expires_at"].as_i64().unwrap() - facts["issued_at"].as_i64().unwrap())
            ));
            assert_eq!(cli(&dir, &args, &[], true), result);
            assert_eq!(
                result["verified"]["document"],
                hex::encode(Sha256::digest(body))
            );
            let mut wrong = args.clone();
            let bad = "b".repeat(64);
            *wrong.last_mut().unwrap() = &bad;
            cli(&dir, &wrong, &[], false);
            signed = result;
        }
    }
    server.abort();
    let offline = tmp.path().join("offline");
    fs::create_dir(&offline).unwrap();
    fs::copy(dir.join("trust.json"), offline.join("trust.json")).unwrap();
    let mut verify = [
        "external-verify",
        "--trust-config",
        "trust.json",
        "--issuer",
        "local-agent",
        "--request-digest",
        &digest,
        "--approval",
        "-",
    ];
    let bytes = serde_json::to_vec(&signed["approval"]).unwrap();
    let verified = cli(&offline, &verify, &bytes, true);
    assert_eq!(verified["nonce"], signed["verified"]["nonce"]);
    fs::write(offline.join("proof.json"), bytes).unwrap();
    verify[8] = "@proof.json";
    assert_eq!(cli(&offline, &verify, &[], true), verified);
    let issued = verified["issued_at"].as_i64().unwrap();
    let expires = verified["expires_at"].as_i64().unwrap();
    for (at, ok) in [
        (issued - 1, false),
        (issued, true),
        (issued + 1, true),
        (expires - 1, true),
        (expires, false),
        (expires + 1, false),
    ] {
        let result = cli(
            &offline,
            &[&verify[..], &["--at", &at.to_string()]].concat(),
            &[],
            ok,
        );
        if ok {
            assert_eq!(result, verified);
        } else {
            assert!(result["error"].as_str().unwrap().contains("lifetime"));
        }
    }
    let mut trust: Value =
        serde_json::from_slice(&fs::read(offline.join("trust.json")).unwrap()).unwrap();
    let key = trust["agent_keys"][0].as_str().unwrap().to_owned();
    let second = ed25519_dalek::SigningKey::generate(&mut getrandom::rand_core::UnwrapErr(
        getrandom::SysRng,
    ));
    let other = hex::encode(second.verifying_key().to_bytes());
    trust["agent_keys"] = json!([key, other]);
    fs::write(
        offline.join("trust.json"),
        serde_json::to_vec(&trust).unwrap(),
    )
    .unwrap();
    cli(&offline, &verify, &[], false);
    let explicit = |args: &[&str], client: &str, ok| {
        cli(
            &offline,
            &[args, &["--client-key", client]].concat(),
            &[],
            ok,
        )
    };
    assert_eq!(explicit(&verify, &key, true), verified);
    explicit(&verify, &other, false);
    verify[4] = "different";
    explicit(&verify, &key, false);
}

#[test]
fn agent_seed_requires_exact_modes_and_no_links() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let path = dir.join("agent.seed");
    let chmod = |p: &Path, mode| fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    fs::write(&path, [0; 32]).unwrap();
    chmod(dir, 0o700);
    for mode in [0o400, 0o644, 0o700] {
        chmod(&path, mode);
        assert!(file_signer::load_agent(&path).is_err());
    }
    chmod(&path, 0o600);
    chmod(dir, 0o755);
    assert!(file_signer::load_agent(&path).is_err());
    chmod(dir, 0o700);
    assert!(file_signer::load_agent(&path).is_ok());
    let link = dir.join("symbolic");
    symlink(&path, &link).unwrap();
    assert!(file_signer::load_agent(&link).is_err());
    fs::hard_link(&path, dir.join("hard")).unwrap();
    assert!(file_signer::load_agent(&path).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_origin_host_is_checked_on_both_loopback_agent_commands() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/api/agent", listener.local_addr().unwrap());
    let tmp = tempfile::tempdir().unwrap();
    bootstrap(tmp.path(), "https://owner.example.test", "example.test");
    let dir = tmp.path().join("service");
    let config = serde_json::from_slice(&fs::read(dir.join("owner.json")).unwrap()).unwrap();
    let trust = serde_json::from_slice(&fs::read(dir.join("trust.json")).unwrap()).unwrap();
    let service = OwnerService::open(
        Authority::open(&dir.join("authority.sqlite"), trust).unwrap(),
        file_signer::load(&dir.join("owner.seed")).unwrap(),
        config,
    )
    .unwrap();
    let server =
        tokio::spawn(async move { axum::serve(listener, http::router(service)).await.unwrap() });
    let digest = "a".repeat(64);
    let common = [
        "--endpoint",
        &endpoint,
        "--trust-config",
        "trust.json",
        "--agent-key-file",
        "agent.seed",
        "--issuer",
        "local-agent",
        "--request-digest",
        &digest,
    ];
    let host = ["--host", "owner.example.test"];
    let propose = [&["agent-propose-external", "--document", "-"][..], &common].concat();
    let refused = cli(&dir, &propose, b"Review", false);
    assert_eq!(
        refused["error"],
        "authorization rejected: service refused the request host"
    );
    let created = cli(&dir, &[&propose[..], &host].concat(), b"Review", true);
    let pid = created["proposal_id"].as_str().unwrap();
    let poll = [
        &["agent-approval-status", "--proposal-id", pid][..],
        &common,
    ]
    .concat();
    assert_eq!(
        cli(
            &dir,
            &[&poll[..], &["--host", "wrong.test"]].concat(),
            &[],
            false
        ),
        refused
    );
    assert_eq!(
        cli(&dir, &[&poll[..], &host].concat(), &[], true)["state"],
        "pending"
    );
    server.abort();
}
