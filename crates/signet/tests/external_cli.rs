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
    // The CLI names the problem before signing instead of sending a document
    // the service would refuse with a generic error.
    let control = "document contains a control character other than a newline";
    for (document, problem) in [
        (&b"two\nlines\twith tab"[..], control),
        (b"carriage\r\nreturn", control),
        (b" \n\t ", "document is empty or only whitespace"),
        (
            "Pay \u{202e}evil".as_bytes(),
            "document contains a bidirectional formatting character",
        ),
    ] {
        assert_eq!(
            cli(&dir, &propose, document, false)["error"],
            format!("authorization rejected: {problem}")
        );
    }
    for seconds in ["59", "2592001"] {
        cli(
            &dir,
            &[&propose[..], &["--valid-for", seconds]].concat(),
            &[],
            false,
        );
    }
    let propose = [&propose[..], &["--valid-for", "86400"]].concat();
    let mut signed = Value::Null;
    for purpose in ["approve", "reject"] {
        let proposal = cli(&dir, &propose, body.as_bytes(), true);
        assert_eq!(proposal["state"], "pending");
        // A repeat gets the same request, with the answer that it has by then.
        let answered = |state: &str| {
            let mut answered = proposal.clone();
            answered["state"] = json!(state);
            answered
        };
        let pid = proposal["proposal_id"].as_str().unwrap();
        let args = [
            &["agent-approval-status", "--proposal-id", pid][..],
            &common,
        ]
        .concat();
        let waits = cli(&dir, &args, &[], true);
        assert_eq!(waits["state"], "pending");
        // The agent hears when the request ends, which the owner can change.
        assert_eq!(waits["expires_at"], proposal["expires_at"]);
        let dashboard: Value = post("dashboard")
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(dashboard["requests"][0]["proposal_id"], pid);
        let review: Value = post("request")
            .json(&json!({"proposal_id":pid}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let remaining = review["expires_at"].as_i64().unwrap() - chrono::Utc::now().timestamp();
        assert!((86_390..=86_400).contains(&remaining));
        assert_eq!(waits["expires_at"], review["expires_at"]);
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
        if purpose == "approve" {
            // The yes is there for the agent. Neither a look at it nor a repeat collects it.
            let look = cli(&dir, &[&args[..], &["--audit"]].concat(), &[], true);
            // It says until when the yes can be collected.
            assert_eq!(
                look,
                json!({"ok":true,"state":"approved","expires_at":answered("approved")["expires_at"],
                    "collected":false,"audit_only":true,"usable_for_execution":false})
            );
            assert_eq!(
                cli(&dir, &propose, body.as_bytes(), true),
                answered("approved")
            );
            assert_eq!(
                cli(&dir, &[&args[..], &["--audit"]].concat(), &[], true),
                look
            );
        }
        let mut result = cli(&dir, &args, &[], true);
        if purpose == "reject" {
            // The agent hears the no once the owner can't undo it any more.
            assert_eq!(result["state"], "pending");
            let patience = std::time::Instant::now() + std::time::Duration::from_secs(45);
            while result["state"] == "pending" && std::time::Instant::now() < patience {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                result = cli(&dir, &args, &[], true);
            }
            assert_eq!(result["state"], "rejected");
            assert!(result.get("approval").is_none());
            // Asking again gets the same request, and so the same no.
            assert_eq!(
                cli(&dir, &propose, body.as_bytes(), true),
                answered("rejected")
            );
        } else {
            assert_eq!(result["state"], "approved");
            let facts = &result["verified"];
            assert!((1..=120).contains(
                &(facts["expires_at"].as_i64().unwrap() - facts["issued_at"].as_i64().unwrap())
            ));
            assert_eq!(cli(&dir, &args, &[], true), result);
            let audit = cli(&dir, &[&args[..], &["--audit"]].concat(), &[], true);
            assert_eq!(audit["audit_only"], true);
            assert_eq!(audit["usable_for_execution"], false);
            assert_eq!(audit["expired"], false);
            assert_eq!(audit["approval"], result["approval"]);
            assert_eq!(audit["facts"], result["verified"]);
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

#[test]
fn invalid_owner_origin_leaves_nothing_behind_and_the_path_can_be_retried() {
    let tmp = tempfile::tempdir().unwrap();
    let args = |origin| {
        [
            "owner-bootstrap",
            "--dir",
            "service",
            "--origin",
            origin,
            "--rp-id",
            "example.test",
            "--display-name",
            "Test owner",
            "--agent-label",
            "Local agent",
        ]
    };
    for origin in [
        "http://owner.example.test",
        "https://owner.example.test/path",
    ] {
        cli(tmp.path(), &args(origin), &[], false);
        assert!(
            !tmp.path().join("service").exists(),
            "{origin} left files behind"
        );
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);
    }
    let created = cli(tmp.path(), &args("https://owner.example.test"), &[], true);
    assert!(created["invitation"].is_string());
    assert!(tmp.path().join("service/owner.json").exists());
}

#[test]
fn owner_settings_are_checked_before_any_file_is_created() {
    // Validation must run first: with an invalid origin the command reports the
    // origin, not a file error, and never touches the target path.
    let tmp = tempfile::tempdir().unwrap();
    let bootstrap = |origin, label| {
        cli(
            tmp.path(),
            &[
                "owner-bootstrap",
                "--dir",
                "service",
                "--origin",
                origin,
                "--rp-id",
                "example.test",
                "--display-name",
                "Test owner",
                "--agent-label",
                label,
            ],
            &[],
            false,
        )
    };
    fs::create_dir(tmp.path().join("service")).unwrap();
    fs::write(tmp.path().join("service/keep"), b"operator data").unwrap();
    let refused = bootstrap("http://owner.example.test", "Local agent");
    assert!(
        refused["error"].as_str().unwrap().contains("origin"),
        "expected an origin error before any file operation, got {}",
        refused["error"]
    );
    let refused = bootstrap("https://owner.example.test", "");
    assert!(
        refused["error"]
            .as_str()
            .unwrap()
            .contains("owner configuration"),
        "expected a label error before any file operation, got {}",
        refused["error"]
    );
    assert_eq!(
        fs::read(tmp.path().join("service/keep")).unwrap(),
        b"operator data"
    );
    assert_eq!(fs::read_dir(tmp.path().join("service")).unwrap().count(), 1);
}

#[test]
fn json_diagnostics_follow_the_selected_subcommand_not_any_matching_argument() {
    let tmp = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_signet"))
            .current_dir(tmp.path())
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    for args in [
        &["authority-init", "external-verify"][..],
        &["authority-init", "--bogus", "owner-bootstrap"],
        &["-c", "external-verify", "authority-init", "--bogus"],
        &["--config", "agent-approval-status", "authority-init", "--x"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(!output.stderr.is_empty(), "{args:?}");
    }
    for args in [
        &["external-verify", "--bogus"][..],
        &["-v", "agent-approval-status", "--bogus"],
        &["-vc", "x.toml", "owner-bootstrap"],
        &["-cx.toml", "agent-propose-external"],
        &["--config=x.toml", "--verbose", "external-verify"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        let v: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            v,
            json!({"ok":false,"error":"invalid command arguments"}),
            "{args:?}"
        );
    }
}

#[test]
fn json_diagnostics_survive_a_config_path_that_is_not_utf8() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};
    let tmp = tempfile::tempdir().unwrap();
    let arg = |prefix: &[u8]| {
        let mut bytes = prefix.to_vec();
        bytes.extend_from_slice(b"conf\xff\xfe.toml");
        OsString::from_vec(bytes)
    };
    for config in [arg(b"-c"), arg(b"-vc"), arg(b"--config=")] {
        let output = Command::new(env!("CARGO_BIN_EXE_signet"))
            .current_dir(tmp.path())
            .arg(&config)
            .args(["external-verify", "--bogus"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{config:?}");
        let v: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            v,
            json!({"ok":false,"error":"invalid command arguments"}),
            "{config:?}"
        );
    }
    // A legacy command keeps clap's own diagnostics with the same option.
    let output = Command::new(env!("CARGO_BIN_EXE_signet"))
        .current_dir(tmp.path())
        .arg(arg(b"-c"))
        .args(["authority-init", "--bogus"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_retrieval_returns_an_expired_approval_marked_unusable() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use ed25519_dalek::Signer;
    use signet::authority::{
        signing_bytes, ApprovedAction, AuthorityConfig, OwnerApproval, SignedMessage, OWNER_DOMAIN,
    };
    let tmp = tempfile::tempdir().unwrap();
    bootstrap(tmp.path(), "https://owner.example.test", "example.test");
    let dir = tmp.path().join("service");
    let trust: AuthorityConfig =
        serde_json::from_slice(&fs::read(dir.join("trust.json")).unwrap()).unwrap();
    let seed: [u8; 32] = fs::read(dir.join("owner.seed"))
        .unwrap()
        .try_into()
        .unwrap();
    let owner = ed25519_dalek::SigningKey::from_bytes(&seed);
    let digest = "a".repeat(64);
    let document = hex::encode(Sha256::digest(b"Review"));
    let issued = chrono::Utc::now().timestamp() - 1_000;
    let payload = serde_json::to_vec(&OwnerApproval {
        authority_id: trust.authority_id.clone(),
        client_key: trust.agent_keys[0].clone(),
        nonce: "d".repeat(64),
        issued_at: issued,
        expires_at: issued + 120,
        policy_revision: 0,
        action: ApprovedAction::External {
            issuer: "local-agent".into(),
            request_digest: digest.clone(),
            document: document.clone(),
        },
    })
    .unwrap();
    let approval = SignedMessage {
        payload: URL_SAFE_NO_PAD.encode(&payload),
        signature: hex::encode(
            owner
                .sign(&signing_bytes(OWNER_DOMAIN, &payload))
                .to_bytes(),
        ),
    };
    let mut forged = approval.clone();
    forged.signature = format!("{}0", &forged.signature[..forged.signature.len() - 1]);
    if forged.signature == approval.signature {
        forged.signature = format!("{}1", &forged.signature[..forged.signature.len() - 1]);
    }
    let pid = "c".repeat(64);
    for (stored, valid) in [(approval.clone(), true), (forged, false)] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!(
            "http://127.0.0.1:{}/api/agent",
            listener.local_addr().unwrap().port()
        );
        let reply = json!({"proposal_id":pid,"kind":"external","state":"approved","grant_id":null,"approval":stored});
        let router = axum::Router::new().route(
            "/api/agent",
            axum::routing::post(move || async move { axum::Json(reply) }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let poll = [
            "agent-approval-status",
            "--proposal-id",
            &pid,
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
        // Ordinary polling keeps refusing an expired approval.
        let refused = cli(&dir, &poll, &[], false);
        assert!(refused["error"].as_str().unwrap().contains("lifetime") || !valid);
        let audit = [&poll[..], &["--audit"]].concat();
        if valid {
            let result = cli(&dir, &audit, &[], true);
            assert_eq!(result["audit_only"], true);
            assert_eq!(result["usable_for_execution"], false);
            assert_eq!(result["expired"], true);
            assert_eq!(result["state"], "approved");
            assert!(result.get("verified").is_none());
            assert_eq!(result["approval"], json!(approval));
            assert_eq!(result["facts"]["issued_at"], issued);
            assert_eq!(result["facts"]["document"], document);
            let other = "b".repeat(64);
            let mut wrong = audit.clone();
            wrong[12] = &other;
            cli(&dir, &wrong, &[], false);
        } else {
            assert!(cli(&dir, &audit, &[], false)["error"]
                .as_str()
                .unwrap()
                .contains("signature"));
        }
        server.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn polling_a_purchase_or_rule_proposal_says_it_is_not_an_external_approval() {
    let tmp = tempfile::tempdir().unwrap();
    bootstrap(tmp.path(), "https://owner.example.test", "example.test");
    let dir = tmp.path().join("service");
    let pid = "c".repeat(64);
    let digest = "a".repeat(64);
    let mut replies = vec![
        // An approved purchase carries its grant, not a signed external approval.
        json!({"proposal_id":pid,"kind":"purchase","state":"approved","grant_id":"e".repeat(64),"expires_at":0}),
        // An approved rule change is committed.
        json!({"proposal_id":pid,"kind":"rule_mutation","state":"committed","grant_id":null,"expires_at":0}),
        // A reply that does not name its kind is refused as well.
        json!({"proposal_id":pid,"state":"pending","grant_id":null,"expires_at":0}),
    ];
    // Undecided and refused proposals of the other kinds are refused just the same.
    for kind in ["purchase", "rule_mutation"] {
        for state in ["pending", "rejected", "expired"] {
            replies.push(
                json!({"proposal_id":pid,"kind":kind,"state":state,"grant_id":null,"expires_at":0}),
            );
        }
    }
    for reply in replies {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!(
            "http://127.0.0.1:{}/api/agent",
            listener.local_addr().unwrap().port()
        );
        let router = axum::Router::new().route(
            "/api/agent",
            axum::routing::post(move || async move { axum::Json(reply) }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let poll = [
            "agent-approval-status",
            "--proposal-id",
            &pid,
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
        for args in [poll.to_vec(), [&poll[..], &["--audit"]].concat()] {
            assert_eq!(
                cli(&dir, &args, &[], false)["error"],
                "authorization rejected: proposal is not an external approval"
            );
        }
        server.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_can_register_another_agent_with_its_own_key() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let endpoint = format!("{origin}/api/agent");
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    bootstrap(root, &origin, "localhost");
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let add = |label: &str, key: &str, trust: &str, ok| {
        let args = [
            "owner-add-agent",
            "--database",
            "service/authority.sqlite",
            "--trust-config",
            trust,
            "--owner-config",
            "service/owner.json",
            "--agent-label",
            label,
            "--agent-key-file",
            key,
        ];
        cli(root, &args, &[], ok)
    };
    let config = "service/trust.json";
    let read = |name: &str| fs::read(root.join("service").join(name)).unwrap();
    let files = || {
        let mut names: Vec<_> = [root.to_owned(), root.join("service")]
            .iter()
            .flat_map(|dir| fs::read_dir(dir).unwrap())
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| !name.starts_with("authority.sqlite-"))
            .collect();
        names.sort();
        names
    };
    let before = (read("trust.json"), read("owner.json"));
    let old_store = read("authority.sqlite");

    // A refusal changes no file and leaves none behind.
    fs::create_dir(root.join("open")).unwrap();
    fs::set_permissions(root.join("open"), fs::Permissions::from_mode(0o755)).unwrap();
    let mut other: Value = serde_json::from_slice(&before.0).unwrap();
    other["authority_id"] = json!("another service");
    fs::write(root.join("other.json"), other.to_string()).unwrap();
    // Nor is a file changed that names an agent the database doesn't, as after a restore.
    let mut newer: Value = serde_json::from_slice(&before.0).unwrap();
    let agents = newer["agent_keys"].as_array_mut().unwrap();
    agents.push(json!("c".repeat(64)));
    fs::write(root.join("newer.json"), newer.to_string()).unwrap();
    let listed = files();
    for (label, key, trust) in [
        ("Local agent", "second.seed", config), // another agent has this name
        ("", "second.seed", config),
        ("Second", "service/agent.seed", config), // the first agent's own key
        ("Second", "open/second.seed", config),
        ("Second", "second.seed", "other.json"),
        ("Second", "second.seed", "newer.json"),
        ("Second", "second.seed", "missing.json"),
    ] {
        add(label, key, trust, false);
        assert_eq!((read("trust.json"), read("owner.json")), before);
        // But for the key, which the next run would use.
        let _ = fs::remove_file(root.join("second.seed"));
        assert_eq!(files(), listed, "{label} {key} {trust}");
    }
    assert!(!root.join("open/second.seed").exists());

    let added = add("Second", "second.seed", config, true);
    let mode = |name: &str| fs::metadata(root.join(name)).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode("second.seed"), mode(config)), (0o600, 0o600));
    let after = (read("trust.json"), read("owner.json"));
    let trust: signet::authority::AuthorityConfig = serde_json::from_slice(&after.0).unwrap();
    let owner: OwnerConfig = serde_json::from_slice(&after.1).unwrap();
    assert_eq!(trust.agent_keys.len(), 2);
    let second = added["client_key"].as_str().unwrap();
    assert_eq!(trust.agent_keys[1], second);
    assert_eq!(owner.agent_labels[second], "Second");
    // A run that stopped before it replaced the files is finished by the next one.
    fs::write(root.join(config), &before.0).unwrap();
    assert_eq!(add("Second", "second.seed", config, true), added);
    assert_eq!((read("trust.json"), read("owner.json")), after);
    // Files that name this very agent, and a store from before it: the store is the old one.
    let database = root.join("service/authority.sqlite");
    let registered = fs::read(&database).unwrap();
    fs::write(&database, &old_store).unwrap();
    let refused = add("Second", "second.seed", config, false);
    assert!(refused["error"]
        .as_str()
        .unwrap()
        .contains("the database does not"));
    assert!(root.join("second.seed").exists());
    fs::write(&database, &registered).unwrap();
    assert_eq!(add("Second", "second.seed", config, true), added);

    assert!(Authority::open(&database, serde_json::from_slice(&before.0).unwrap()).is_err());
    let service = OwnerService::open(
        Authority::open(&database, trust.clone()).unwrap(),
        file_signer::load(&root.join("service/owner.seed")).unwrap(),
        owner,
    )
    .unwrap();
    let server =
        tokio::spawn(async move { axum::serve(listener, http::router(service)).await.unwrap() });
    // The same question from each is a request of its own, which only its agent can poll.
    let digest = std::cell::RefCell::new("a".repeat(64));
    let agent = |command: &str, key: &str, rest: &[&str], ok| {
        let digest = digest.borrow();
        let mut args = vec![command, "--endpoint", &endpoint, "--trust-config", config];
        args.extend(["--agent-key-file", key, "--issuer", "local-agent"]);
        args.extend(["--request-digest", digest.as_str()]);
        args.extend(rest);
        cli(root, &args, b"Read the notes", ok)
    };
    let ask = |key| agent("agent-propose-external", key, &["--document", "-"], true);
    let (one, two) = (ask("service/agent.seed"), ask("second.seed"));
    assert_eq!(one["client_key"], json!(trust.agent_keys[0]));
    assert_eq!(two["client_key"], json!(second));
    assert_ne!(one["proposal_id"], two["proposal_id"]);
    let id = two["proposal_id"].as_str().unwrap();
    let poll = |key, ok| agent("agent-approval-status", key, &["--proposal-id", id], ok);
    assert_eq!(poll("second.seed", true)["state"], "pending");
    poll("service/agent.seed", false);

    // The owner declines this type every time, for the second agent. Only that agent hears
    // so, and in these words. Every other refusal stays unexplained.
    rusqlite::Connection::open(&database)
        .unwrap()
        .execute(
            "INSERT INTO refusals(client,topic,effect,proposal_id,batch)
             SELECT client,topic,'',id,'' FROM owner_proposals WHERE client=?1",
            [second],
        )
        .unwrap();
    digest.replace("b".repeat(64));
    let args = ["--document", "-"];
    let refused = agent("agent-propose-external", "second.seed", &args, false);
    assert_eq!(
        refused["error"],
        "authorization rejected: the owner declines this request every time"
    );
    ask("service/agent.seed");
    let unexplained = poll("service/agent.seed", false);
    assert_eq!(
        unexplained["error"],
        "authorization rejected: agent request rejected by service"
    );
    server.abort();
}

#[test]
fn agents_registered_at_the_same_time_are_all_in_the_files() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    bootstrap(root, "http://localhost:4399", "localhost");
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let added: Vec<String> = std::thread::scope(|scope| {
        let runs: Vec<_> = (0..8)
            .map(|n| {
                scope.spawn(move || {
                    let (label, key) = (format!("Agent {n}"), format!("{n}.seed"));
                    let args = [
                        "owner-add-agent",
                        "--database",
                        "service/authority.sqlite",
                        "--trust-config",
                        "service/trust.json",
                        "--owner-config",
                        "service/owner.json",
                        "--agent-label",
                        &label,
                        "--agent-key-file",
                        &key,
                    ];
                    let added = cli(root, &args, &[], true);
                    added["client_key"].as_str().unwrap().to_owned()
                })
            })
            .collect();
        runs.into_iter().map(|run| run.join().unwrap()).collect()
    });
    let read = |name: &str| fs::read(root.join("service").join(name)).unwrap();
    let trust: signet::authority::AuthorityConfig =
        serde_json::from_slice(&read("trust.json")).unwrap();
    let owner: OwnerConfig = serde_json::from_slice(&read("owner.json")).unwrap();
    for client in &added {
        assert!(trust.agent_keys.contains(client));
        assert!(owner.agent_labels.contains_key(client));
    }
    assert_eq!(trust.agent_keys.len(), 9);
    // The service starts again with them.
    let authority = Authority::open(&root.join("service/authority.sqlite"), trust).unwrap();
    let signer = file_signer::load(&root.join("service/owner.seed")).unwrap();
    OwnerService::open(authority, signer, owner).unwrap();
    // No half-made file stays behind.
    let hidden = |dir: &Path| {
        fs::read_dir(dir)
            .unwrap()
            .filter(|entry| {
                let name = entry.as_ref().unwrap().file_name();
                name.to_string_lossy().starts_with('.')
            })
            .count()
    };
    assert_eq!((hidden(root), hidden(&root.join("service"))), (0, 0));
}

#[test]
fn runs_that_share_a_key_file_register_one_key() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    bootstrap(root, "http://localhost:4399", "localhost");
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let add = |database: &str, label: &str, key: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_signet"))
            .current_dir(root)
            .args(["owner-add-agent", "--database", database])
            .args(["--trust-config", "service/trust.json"])
            .args(["--owner-config", "service/owner.json"])
            .args(["--agent-label", label, "--agent-key-file", key])
            .output()
            .unwrap();
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    // The wrong store is found out before a key is made.
    assert_eq!(
        add("service/other.sqlite", "Other", "other.seed")["ok"],
        false
    );
    assert!(!root.join("other.seed").exists());
    for round in 0..4 {
        let key = format!("shared-{round}.seed");
        let results: Vec<Value> = std::thread::scope(|scope| {
            let runs: Vec<_> = (0..8)
                .map(|n| {
                    let (add, key) = (&add, &key);
                    // Half of them ask for a name that is taken, so they are refused.
                    let label = match n % 2 {
                        0 => "Local agent".to_owned(),
                        _ => format!("Agent {round}"),
                    };
                    scope.spawn(move || add("service/authority.sqlite", &label, key))
                })
                .collect();
            runs.into_iter().map(|run| run.join().unwrap()).collect()
        });
        let kept = file_signer::load_agent(&root.join(&key)).unwrap();
        for (n, result) in results.iter().enumerate() {
            match n % 2 {
                0 => assert_eq!(
                    result["error"],
                    "authorization rejected: another agent has this name"
                ),
                _ => assert_eq!(result["client_key"], hex::encode(kept.public_key_ed25519())),
            }
        }
    }
    // A refused key stays, and the next run uses it.
    let taken = add("service/authority.sqlite", "Local agent", "kept.seed");
    assert_eq!(taken["ok"], false);
    let kept = file_signer::load_agent(&root.join("kept.seed")).unwrap();
    let added = add("service/authority.sqlite", "Kept", "kept.seed");
    assert_eq!(added["client_key"], hex::encode(kept.public_key_ed25519()));
}

/// The file can be read, and nothing can be put beside it, not even by root.
#[cfg(target_os = "linux")]
#[test]
fn a_file_that_cannot_be_written_is_named_and_nothing_is_registered() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    bootstrap(root, "http://localhost:4399", "localhost");
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let database = fs::read(root.join("service/authority.sqlite")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_signet"))
        .current_dir(root)
        .args(["owner-add-agent", "--database", "service/authority.sqlite"])
        .args(["--trust-config", "/dev/fd/0"])
        .args(["--owner-config", "service/owner.json"])
        .args(["--agent-label", "Second", "--agent-key-file", "second.seed"])
        .stdin(fs::File::open(root.join("service/trust.json")).unwrap())
        .output()
        .unwrap();
    let refused: Value = serde_json::from_slice(&output.stdout).unwrap();
    let error = refused["error"].as_str().unwrap();
    assert!(
        error.starts_with("this run registered nothing, because /dev/fd/0 could not be written: "),
        "{error}"
    );
    assert_eq!(
        fs::read(root.join("service/authority.sqlite")).unwrap(),
        database
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_that_is_not_an_object_is_reported_like_any_other() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    bootstrap(root, "http://localhost:4399", "localhost");
    for body in [
        "[\"error\"]",
        "\"error\"",
        "7",
        "null",
        "not JSON",
        "{\"error\":7}",
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let endpoint = format!("http://localhost:{port}/api/agent");
        let router = axum::Router::new().route(
            "/api/agent",
            axum::routing::post(move || async move { (axum::http::StatusCode::BAD_GATEWAY, body) }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let digest = "a".repeat(64);
        let args = [
            "agent-propose-external",
            "--endpoint",
            &endpoint,
            "--trust-config",
            "service/trust.json",
            "--agent-key-file",
            "service/agent.seed",
            "--issuer",
            "local-agent",
            "--request-digest",
            &digest,
            "--document",
            "-",
        ];
        assert_eq!(
            cli(root, &args, b"Read the notes", false)["error"],
            "authorization rejected: agent request rejected by service",
            "{body}"
        );
        server.abort();
    }
}
