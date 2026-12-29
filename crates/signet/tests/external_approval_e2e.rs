// A software passkey stands in for the owner's device in this test. No real
// phone, security key or device passkey is used, and no real person approved
// anything: every key is generated here and every company is made up.
//
// Authority: normative. The test drives the real `signet` binary as separate
// processes, the way an owner's browser and a requesting agent do, and asserts
// only outcomes the documents promise: who may enroll, what the owner is
// shown, what the proposer is told, and which signed decisions an offline
// verifier accepts. Expected values come from the documented contract
// (docs/owner-approval.md, docs/authority-service.md) and the calls the served
// page makes, never from a recorded run.
//
// What is real: the binary, its SQLite store, its HTTP interface on loopback,
// its signer and its offline verifier. What is a double: the authenticator.
// `SoftPasskey` produces genuine WebAuthn signatures with a generated key; it
// claims user verification instead of performing it, which is exactly the
// part a real device would do with a fingerprint, face or PIN.

// The fixture sets Unix file modes on the directories and seeds it creates.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use webauthn_authenticator_rs::prelude::{Url, WebauthnAuthenticator};
use webauthn_authenticator_rs::softpasskey::SoftPasskey;

const AGENT_LABEL: &str = "Brindlewick courier";
const READY_TIMEOUT: Duration = Duration::from_secs(30);

fn signet_bin() -> PathBuf {
    option_env!("CARGO_BIN_EXE_signet")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("SIGNET_BIN").map(PathBuf::from))
        .expect("build the signet binary, or set SIGNET_BIN to it")
}

/// A `signet` invocation that inherits nothing from the contributor's machine.
fn signet(home: &Path) -> Command {
    let mut command = Command::new(signet_bin());
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("TMPDIR", home)
        .current_dir(home)
        .stdin(Stdio::null());
    command
}

fn describe(output: &Output) -> String {
    format!(
        "exit {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// The single JSON object a command prints, whatever its exit status.
fn printed_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "output is not one JSON object: {error}\n{}",
            describe(output)
        )
    })
}

/// Success is promised as `ok: true` with exit 0.
fn succeeded(output: &Output) -> Value {
    let value = printed_json(output);
    assert!(
        output.status.success() && value["ok"] == json!(true),
        "command did not succeed\n{}",
        describe(output)
    );
    value
}

/// Failure is promised as `ok: false` with a non-zero exit.
fn assert_refused(output: &Output, what: &str) {
    let value = printed_json(output);
    assert!(
        !output.status.success() && value["ok"] == json!(false),
        "{what}: expected a refusal\n{}",
        describe(output)
    );
}

fn private_dir(path: &Path) {
    fs::create_dir(path).expect("create directory");
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("chmod directory");
}

fn private_copy(from: &Path, to: &Path) {
    fs::copy(from, to).expect("copy file");
    fs::set_permissions(to, fs::Permissions::from_mode(0o600)).expect("chmod file");
}

/// Kills and reaps the service however the test ends.
struct Service {
    child: Child,
}

impl Service {
    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Deployment {
    service: Service,
    port: u16,
    invitation: String,
    trust_config: PathBuf,
    agent_seed: PathBuf,
}

/// Bootstraps a new owner directory and serves it on a free loopback port.
///
/// The port is chosen by the operating system and released just before the
/// service binds it, because the origin must be pinned at bootstrap. A fresh
/// directory and port are tried only when the service exits early and this
/// process then finds the port held by someone else (address in use). Any
/// other early exit, and a service that starts but never answers, fails the
/// test at once with the service's error output.
fn deploy(root: &Path) -> Deployment {
    let mut collisions = Vec::new();
    for attempt in 0..3 {
        let port = TcpListener::bind(("127.0.0.1", 0))
            .and_then(|listener| listener.local_addr())
            .expect("reserve a loopback port")
            .port();
        let dir = root.join(format!("service-{attempt}"));
        let bootstrap = signet(root)
            .arg("owner-bootstrap")
            .arg("--dir")
            .arg(&dir)
            .args(["--rp-id", "localhost"])
            .args(["--origin", &format!("http://localhost:{port}")])
            .args(["--display-name", "Fixture owner"])
            .args(["--agent-label", AGENT_LABEL])
            .output()
            .expect("run owner-bootstrap");
        assert!(
            bootstrap.status.success(),
            "owner-bootstrap failed\n{}",
            describe(&bootstrap)
        );
        let invitation = printed_json(&bootstrap)["invitation"]
            .as_str()
            .expect("bootstrap prints the one-time invitation")
            .to_owned();

        let child = signet(root)
            .arg("owner-serve")
            .arg("--database")
            .arg(dir.join("authority.sqlite"))
            .arg("--trust-config")
            .arg(dir.join("trust.json"))
            .arg("--owner-config")
            .arg(dir.join("owner.json"))
            .arg("--owner-key-file")
            .arg(dir.join("owner.seed"))
            .args(["--port", &port.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start owner-serve");
        let mut service = Service { child };

        match wait_until_ready(&mut service, port) {
            Ok(()) => {
                return Deployment {
                    service,
                    port,
                    invitation,
                    trust_config: dir.join("trust.json"),
                    agent_seed: dir.join("agent.seed"),
                }
            }
            Err(Startup::Exited(detail)) => match TcpListener::bind(("127.0.0.1", port)) {
                Err(error) if error.kind() == ErrorKind::AddrInUse => {
                    collisions.push(format!("port {port} was taken: {detail}"));
                }
                _ => panic!("owner-serve exited before becoming ready on a free port: {detail}"),
            },
            Err(Startup::TimedOut) => {
                panic!("owner-serve did not answer on port {port} within {READY_TIMEOUT:?}")
            }
        }
    }
    panic!("every chosen port was taken by another process: {collisions:#?}");
}

enum Startup {
    Exited(String),
    TimedOut,
}

/// Readiness is the service answering its session endpoint, not elapsed time.
fn wait_until_ready(service: &mut Service, port: u16) -> Result<(), Startup> {
    let runtime = runtime();
    let client = http_client();
    let deadline = Instant::now() + READY_TIMEOUT;
    while Instant::now() < deadline {
        if let Some(status) = service.child.try_wait().expect("poll owner-serve") {
            let mut stderr = String::new();
            if let Some(mut pipe) = service.child.stderr.take() {
                let _ = std::io::Read::read_to_string(&mut pipe, &mut stderr);
            }
            return Err(Startup::Exited(format!("{status}: {stderr}")));
        }
        let answered = runtime.block_on(async {
            client
                .get(format!("http://127.0.0.1:{port}/api/session"))
                .header("Host", format!("localhost:{port}"))
                .send()
                .await
                .map(|response| response.status().is_success())
                .unwrap_or(false)
        });
        if answered {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(Startup::TimedOut)
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .build()
        .expect("http client")
}

struct Reply {
    ok: bool,
    body: Value,
}

/// The owner's browser: one cookie jar, one CSRF token, the pinned origin.
/// It makes the same calls, with the same headers, as the served page.
struct Browser {
    runtime: tokio::runtime::Runtime,
    client: reqwest::Client,
    port: u16,
    cookies: BTreeMap<String, String>,
    csrf: String,
}

impl Browser {
    fn open(port: u16) -> Self {
        Self {
            runtime: runtime(),
            client: http_client(),
            port,
            cookies: BTreeMap::new(),
            csrf: String::new(),
        }
    }

    fn origin(&self) -> String {
        format!("http://localhost:{}", self.port)
    }

    fn call(&mut self, path: &str, body: Option<&Value>) -> Reply {
        let url = format!("http://127.0.0.1:{}{path}", self.port);
        let mut request = match body {
            None => self.client.get(url),
            Some(body) => self
                .client
                .post(url)
                .header("Origin", self.origin())
                .header("X-Signet-CSRF", self.csrf.clone())
                .json(body),
        };
        request = request.header("Host", format!("localhost:{}", self.port));
        if !self.cookies.is_empty() {
            let cookie = self
                .cookies
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("; ");
            request = request.header("Cookie", cookie);
        }
        let (ok, set_cookies, text) = self.runtime.block_on(async {
            let response = request.send().await.expect("the service answers");
            let ok = response.status().is_success();
            let set_cookies: Vec<String> = response
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|value| value.to_str().ok().map(str::to_owned))
                .collect();
            let text = response.text().await.expect("read the response");
            (ok, set_cookies, text)
        });
        for header in set_cookies {
            let pair = header.split(';').next().unwrap_or_default();
            if let Some((name, value)) = pair.split_once('=') {
                self.cookies
                    .insert(name.trim().to_owned(), value.trim().to_owned());
            }
        }
        Reply {
            ok,
            body: serde_json::from_str(&text).unwrap_or(Value::Null),
        }
    }

    /// Loads the session, as the page does on every refresh.
    fn session(&mut self) -> Value {
        let reply = self.call("/api/session", None);
        assert!(reply.ok, "session request failed: {}", reply.body);
        self.csrf = reply.body["csrf"]
            .as_str()
            .expect("the session carries a CSRF token")
            .to_owned();
        reply.body
    }

    fn post(&mut self, path: &str, body: Value) -> Reply {
        self.call(path, Some(&body))
    }

    fn inbox(&mut self) -> Vec<Value> {
        let reply = self.post("/api/dashboard", json!({}));
        assert!(
            reply.ok,
            "the signed-in owner can open the inbox: {}",
            reply.body
        );
        reply.body["requests"]
            .as_array()
            .expect("the inbox lists requests")
            .iter()
            .map(|summary| {
                assert!(
                    summary["review"].get("document").is_none(),
                    "the list holds summaries, not full texts"
                );
                // The page opens a request to show its complete review.
                let id = &summary["proposal_id"];
                let opened = self.post("/api/request", json!({"proposal_id": id}));
                assert!(opened.ok, "a listed request opens: {}", opened.body);
                opened.body
            })
            .collect()
    }

    /// Starts a passkey ceremony for `intent` and returns the server's
    /// challenge, or the refusal.
    fn begin(&mut self, intent: Value) -> Result<Value, Value> {
        let reply = self.post("/api/auth/begin", intent);
        if reply.ok {
            Ok(reply.body)
        } else {
            Err(reply.body)
        }
    }

    fn finish(&mut self, challenge: &Value, credential: &Value) -> Reply {
        self.post(
            "/api/auth/finish",
            json!({"challenge_id": challenge["challenge_id"], "credential": credential}),
        )
    }
}

type Passkey = WebauthnAuthenticator<SoftPasskey>;

fn origin_url(browser: &Browser) -> Url {
    Url::parse(&browser.origin()).expect("origin")
}

/// Creates a credential for the server's registration options.
fn create_credential(passkey: &mut Passkey, browser: &Browser, options: &Value) -> Value {
    let options = serde_json::from_value(options.clone()).expect("registration options");
    let credential = passkey
        .do_registration(origin_url(browser), options)
        .expect("the software passkey creates a credential");
    serde_json::to_value(credential).expect("credential JSON")
}

/// Signs the server's assertion options exactly as given.
fn assert_with(passkey: &mut Passkey, browser: &Browser, options: &Value) -> Value {
    let options = serde_json::from_value(options.clone()).expect("assertion options");
    let assertion = passkey
        .do_authentication(origin_url(browser), options)
        .expect("the software passkey signs the challenge");
    serde_json::to_value(assertion).expect("assertion JSON")
}

/// An agent's private directory: its own seed and a trusted copy of the
/// public trust configuration, as the documents place them.
struct Agent {
    dir: PathBuf,
    port: u16,
}

struct Request {
    issuer: &'static str,
    digest: String,
    text: &'static str,
}

impl Agent {
    fn command(&self, subcommand: &str, request: &Request) -> Command {
        let mut command = signet(&self.dir);
        command
            .arg(subcommand)
            .args([
                "--endpoint",
                &format!("http://127.0.0.1:{}/api/agent", self.port),
            ])
            .args(["--host", &format!("localhost:{}", self.port)])
            .arg("--trust-config")
            .arg(self.dir.join("trust.json"))
            .arg("--agent-key-file")
            .arg(self.dir.join("agent.seed"))
            .args(["--issuer", request.issuer])
            .args(["--request-digest", &request.digest]);
        command
    }

    fn propose(&self, request: &Request) -> String {
        let document = self.dir.join(format!("{}.txt", request.issuer));
        fs::write(&document, request.text).expect("write the request text");
        let output = self
            .command("agent-propose-external", request)
            .arg("--document")
            .arg(format!("@{}", document.display()))
            .output()
            .expect("run agent-propose-external");
        succeeded(&output)["proposal_id"]
            .as_str()
            .expect("proposing returns a proposal id")
            .to_owned()
    }

    fn status(&self, request: &Request, proposal_id: &str) -> Value {
        let output = self
            .command("agent-approval-status", request)
            .args(["--proposal-id", proposal_id])
            .output()
            .expect("run agent-approval-status");
        succeeded(&output)
    }
}

/// `external-verify` run where only the trust configuration exists.
struct Verifier {
    dir: PathBuf,
}

impl Verifier {
    fn verify(&self, approval: &Value, issuer: &str, digest: &str, at: Option<i64>) -> Output {
        let file = self.dir.join("approval.json");
        fs::write(&file, serde_json::to_vec(approval).expect("approval JSON"))
            .expect("write approval");
        let mut command = signet(&self.dir);
        command
            .arg("external-verify")
            .arg("--trust-config")
            .arg(self.dir.join("trust.json"))
            .arg("--approval")
            .arg(format!("@{}", file.display()))
            .args(["--issuer", issuer])
            .args(["--request-digest", digest]);
        if let Some(at) = at {
            command.args(["--at", &at.to_string()]);
        }
        let output = command.output().expect("run external-verify");
        fs::remove_file(&file).expect("remove approval");
        output
    }
}

fn find<'a>(inbox: &'a [Value], proposal_id: &str) -> Option<&'a Value> {
    inbox
        .iter()
        .find(|request| request["proposal_id"] == json!(proposal_id))
}

/// The inbox must show the owner what the agent proposed, not a paraphrase.
fn assert_shown(inbox: &[Value], proposal_id: &str, request: &Request) {
    let shown = find(inbox, proposal_id)
        .unwrap_or_else(|| panic!("proposal {proposal_id} is missing from the inbox: {inbox:#?}"));
    assert_eq!(shown["review"]["kind"], json!("external"));
    assert_eq!(shown["review"]["document"], json!(request.text));
    assert_eq!(shown["review"]["issuer"], json!(request.issuer));
    assert_eq!(shown["review"]["request_digest"], json!(request.digest));
    assert_eq!(shown["agent_label"], json!(AGENT_LABEL));
}

fn has_no_decision(status: &Value) -> bool {
    status.get("approval").is_none_or(Value::is_null)
}

#[test]
fn owner_approves_and_declines_external_requests_with_a_software_passkey() {
    let temp = tempfile::tempdir().expect("temporary directory");
    let root = temp.path();
    let mut deployment = deploy(root);
    let port = deployment.port;

    // Two made-up requesting systems. Each digest is its issuer's own
    // identifier for one request; Signet treats it as opaque.
    let freight = Request {
        issuer: "brindlewick-freight",
        digest: "a1".repeat(32),
        text: "Release pallet 14 to dock 3.\n  Carrier: Brindlewick Freight\nValue: 1,250.00\n",
    };
    let ledger = Request {
        issuer: "tallowmere-ledger",
        digest: "5e".repeat(32),
        text: "Close the March books for Tallowmere Ledger & Co.",
    };

    // ---- 1. Enroll -------------------------------------------------------
    // Falsifier: anyone who reaches the page can enroll without the
    // privately delivered invitation, or the invitation works twice.
    let mut browser = Browser::open(port);
    let session = browser.session();
    assert_eq!(
        session["enrolled"],
        json!(false),
        "a fresh service has no owner"
    );

    let mut wrong = deployment.invitation.clone();
    let last = wrong.pop().expect("the invitation is not empty");
    wrong.push(if last == 'A' { 'B' } else { 'A' });
    let refused = browser.post(
        "/api/enroll/begin",
        json!({"token": wrong, "label": "Intruder"}),
    );
    assert!(!refused.ok, "a wrong invitation must not start enrollment");
    assert_eq!(
        browser.session()["enrolled"],
        json!(false),
        "a refused invitation enrolls nobody"
    );

    // The owner's software passkey. `true` makes it claim user verification.
    let mut owner: Passkey = WebauthnAuthenticator::new(SoftPasskey::new(true));
    // A second passkey that is never enrolled. It creates its key from the
    // same registration options but its credential is never sent.
    let mut stranger: Passkey = WebauthnAuthenticator::new(SoftPasskey::new(true));

    let enrollment = browser.post(
        "/api/enroll/begin",
        json!({"token": deployment.invitation, "label": "Software passkey"}),
    );
    assert!(
        enrollment.ok,
        "the invitation starts enrollment: {}",
        enrollment.body
    );
    let stranger_credential =
        create_credential(&mut stranger, &browser, &enrollment.body["options"]);
    let credential = create_credential(&mut owner, &browser, &enrollment.body["options"]);
    let enrolled = browser.post(
        "/api/enroll/finish",
        json!({"challenge_id": enrollment.body["challenge_id"], "credential": credential}),
    );
    assert!(enrolled.ok, "enrollment completes: {}", enrolled.body);
    let mut session = browser.session();
    assert_eq!(session["enrolled"], json!(true));

    // One enrollment only: the spent invitation cannot enroll a second key.
    let mut second_browser = Browser::open(port);
    second_browser.session();
    let again = second_browser.post(
        "/api/enroll/begin",
        json!({"token": deployment.invitation, "label": "Second"}),
    );
    if again.ok {
        let mut extra: Passkey = WebauthnAuthenticator::new(SoftPasskey::new(true));
        let credential = create_credential(&mut extra, &second_browser, &again.body["options"]);
        let finished = second_browser.post(
            "/api/enroll/finish",
            json!({"challenge_id": again.body["challenge_id"], "credential": credential}),
        );
        assert!(
            !finished.ok,
            "a used invitation must not enroll a second passkey"
        );
    }

    // Signing in opens the inbox; the page does this when the session is not
    // already authenticated after enrollment.
    if session["authenticated"] != json!(true) {
        let challenge = browser
            .begin(json!({"purpose": "login"}))
            .expect("login begins");
        let assertion = assert_with(&mut owner, &browser, &challenge["options"]);
        let login = browser.finish(&challenge, &assertion);
        assert!(login.ok, "the enrolled passkey signs in: {}", login.body);
        session = browser.session();
    }
    assert_eq!(session["authenticated"], json!(true));

    // ---- 2. Propose ------------------------------------------------------
    // Falsifier: the proposer is told something other than pending, or the
    // owner is shown text, issuer or agent other than what was proposed.
    let agent = Agent {
        dir: root.join("agent"),
        port,
    };
    private_dir(&agent.dir);
    private_copy(&deployment.agent_seed, &agent.dir.join("agent.seed"));
    private_copy(&deployment.trust_config, &agent.dir.join("trust.json"));

    let freight_id = agent.propose(&freight);
    let ledger_id = agent.propose(&ledger);
    assert_ne!(freight_id, ledger_id);
    for (request, id) in [(&freight, &freight_id), (&ledger, &ledger_id)] {
        let status = agent.status(request, id);
        assert_eq!(status["state"], json!("pending"));
        assert!(
            has_no_decision(&status),
            "a pending request has no decision"
        );
    }
    let inbox = browser.inbox();
    assert_shown(&inbox, &freight_id, &freight);
    assert_shown(&inbox, &ledger_id, &ledger);

    // ---- 6. The passkey check is real ------------------------------------
    // Falsifier: the service approves on any well-formed assertion, without
    // the user-verified flag or without the enrolled key.
    let approve_freight = json!({"purpose": "approve", "proposal_id": freight_id});

    // (a) The enrolled credential, genuinely signed, but with user
    // verification not performed. A client that skips verification asks the
    // authenticator with `discouraged`; the software passkey then signs with
    // the user-verified flag clear.
    let challenge = browser
        .begin(approve_freight.clone())
        .expect("approval begins");
    assert_eq!(
        challenge["options"]["publicKey"]["userVerification"],
        json!("required"),
        "every decision asks the device to verify the user"
    );
    let mut unverified_options = challenge["options"].clone();
    unverified_options["publicKey"]["userVerification"] = json!("discouraged");
    let unverified = assert_with(&mut owner, &browser, &unverified_options);
    let flags = URL_SAFE_NO_PAD
        .decode(
            unverified["response"]["authenticatorData"]
                .as_str()
                .expect("authenticator data"),
        )
        .expect("authenticator data is base64url")[32];
    assert_eq!(
        flags & 0x04,
        0,
        "fixture: this assertion must not claim user verification"
    );
    let reply = browser.finish(&challenge, &unverified);
    assert!(
        !reply.ok,
        "an assertion without user verification approves nothing"
    );
    assert_eq!(
        agent.status(&freight, &freight_id)["state"],
        json!("pending")
    );

    // (b) A never-enrolled passkey signing the real challenge under its own
    // credential id.
    let challenge = browser
        .begin(approve_freight.clone())
        .expect("approval begins");
    let options = stranger_options_for(&challenge, &stranger_credential);
    let foreign = assert_with(&mut stranger, &browser, &options);
    let reply = browser.finish(&challenge, &foreign);
    assert!(!reply.ok, "an unknown passkey approves nothing");
    assert_eq!(
        agent.status(&freight, &freight_id)["state"],
        json!("pending")
    );

    // (c) The same stranger's signature presented under the enrolled
    // credential's id.
    let challenge = browser
        .begin(approve_freight.clone())
        .expect("approval begins");
    let options = stranger_options_for(&challenge, &stranger_credential);
    let mut disguised = assert_with(&mut stranger, &browser, &options);
    disguised["id"] = credential["id"].clone();
    disguised["rawId"] = credential["rawId"].clone();
    let reply = browser.finish(&challenge, &disguised);
    assert!(!reply.ok, "another key's signature approves nothing");
    let status = agent.status(&freight, &freight_id);
    assert_eq!(status["state"], json!("pending"));
    assert!(has_no_decision(&status));

    // ---- 3. Approve ------------------------------------------------------
    // Falsifier: the owner's verified approval does not reach the proposer
    // as a signed decision.
    let challenge = browser
        .begin(approve_freight.clone())
        .expect("approval begins");
    let approving = assert_with(&mut owner, &browser, &challenge["options"]);
    let reply = browser.finish(&challenge, &approving);
    assert!(
        reply.ok,
        "the enrolled, verified passkey approves: {}",
        reply.body
    );

    let status = agent.status(&freight, &freight_id);
    assert_eq!(status["state"], json!("approved"));
    assert!(
        !matches!(
            status.get("verified"),
            None | Some(Value::Null | Value::Bool(false))
        ),
        "the status command reports its own verification of the decision: {status}"
    );
    let approval = status["approval"].clone();
    assert!(
        approval["payload"].is_string() && approval["signature"].is_string(),
        "an approved status carries the signed decision: {status}"
    );
    assert!(
        find(&browser.inbox(), &freight_id).is_none(),
        "a decided request no longer waits in the inbox"
    );
    // Approving one request decides nothing about the other.
    assert_eq!(agent.status(&ledger, &ledger_id)["state"], json!("pending"));

    // ---- 7a. An approval is final ----------------------------------------
    // Falsifier: a captured assertion can be replayed, or a later decline
    // withdraws a decision the requesting system may already have used.
    let replay = browser.finish(&challenge, &approving);
    assert!(
        !replay.ok,
        "a completed assertion cannot be submitted again"
    );
    if let Ok(challenge) = browser.begin(json!({"purpose": "reject", "proposal_id": freight_id})) {
        let declining = assert_with(&mut owner, &browser, &challenge["options"]);
        let reply = browser.finish(&challenge, &declining);
        assert!(!reply.ok, "an approved request cannot then be declined");
    }
    let status = agent.status(&freight, &freight_id);
    assert_eq!(status["state"], json!("approved"));
    assert_eq!(status["approval"], approval, "the original decision stands");

    // ---- 4. Reject -------------------------------------------------------
    // Falsifier: a declined request still yields a decision an integrating
    // system could act on.
    let reject_ledger = json!({"purpose": "reject", "proposal_id": ledger_id});
    let challenge = browser.begin(reject_ledger).expect("decline begins");
    let declining = assert_with(&mut owner, &browser, &challenge["options"]);
    let reply = browser.finish(&challenge, &declining);
    assert!(
        reply.ok,
        "the enrolled, verified passkey declines: {}",
        reply.body
    );
    // The owner can undo a decline for a moment. Until then the agent hears nothing new.
    let mut status = agent.status(&ledger, &ledger_id);
    assert_eq!(status["state"], json!("pending"));
    let patience = Instant::now() + Duration::from_secs(45);
    while status["state"] == json!("pending") && Instant::now() < patience {
        assert!(has_no_decision(&status));
        std::thread::sleep(Duration::from_secs(1));
        status = agent.status(&ledger, &ledger_id);
    }
    assert_eq!(status["state"], json!("rejected"));
    assert!(
        has_no_decision(&status),
        "a rejected request carries no decision"
    );

    // ---- 7b. A rejection is final ----------------------------------------
    let replay = browser.finish(&challenge, &declining);
    assert!(!replay.ok, "a completed decline cannot be submitted again");
    if let Ok(challenge) = browser.begin(json!({"purpose": "approve", "proposal_id": ledger_id})) {
        let approving = assert_with(&mut owner, &browser, &challenge["options"]);
        let reply = browser.finish(&challenge, &approving);
        assert!(!reply.ok, "a rejected request cannot then be approved");
    }
    let status = agent.status(&ledger, &ledger_id);
    assert_eq!(status["state"], json!("rejected"));
    assert!(has_no_decision(&status));

    // ---- 3 and 5. Verify offline -----------------------------------------
    // The service is stopped and reaped; only the trust configuration is
    // available to the verifier.
    deployment.service.stop();
    let verifier = Verifier {
        dir: root.join("verifier"),
    };
    private_dir(&verifier.dir);
    private_copy(&deployment.trust_config, &verifier.dir.join("trust.json"));

    // Checked at the current time, as an integrating system would on receipt.
    let now = verifier.verify(&approval, freight.issuer, &freight.digest, None);
    succeeded(&now);

    // The signed validity window is part of the signed payload. Every
    // refusal below is checked at an instant inside it, next to an
    // acceptance at that same instant, so no refusal can be explained by
    // the decision merely having expired.
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(approval["payload"].as_str().expect("payload"))
        .expect("the payload is unpadded base64url");
    let payload: Value = serde_json::from_slice(&payload_bytes).expect("the payload is JSON");
    let issued_at = payload["issued_at"].as_i64().expect("issued_at");
    let expires_at = payload["expires_at"].as_i64().expect("expires_at");
    assert!(
        issued_at < expires_at && expires_at - issued_at <= 120,
        "a signed decision lasts at most two minutes: {issued_at}..{expires_at}"
    );
    let inside = Some(issued_at);

    // The decision's signed action names the issuer, the request and the
    // exact text the owner read (by SHA-256 of its bytes), each in its own
    // documented field, and nothing of the other request appears anywhere.
    // Falsifier: a decision that is not bound to what was reviewed.
    let action = external_action(&payload)
        .unwrap_or_else(|| panic!("the decision carries its external action: {payload}"));
    assert_eq!(action["issuer"], json!(freight.issuer));
    assert_eq!(action["request_digest"], json!(freight.digest));
    assert_eq!(
        action["document"],
        json!(hex::encode(Sha256::digest(freight.text.as_bytes()))),
        "the decision binds the exact text that was reviewed"
    );
    let payload_text = String::from_utf8(payload_bytes).expect("the payload is UTF-8");
    for foreign in [
        ledger.issuer.to_owned(),
        ledger.digest.clone(),
        hex::encode(Sha256::digest(ledger.text.as_bytes())),
    ] {
        assert!(
            !payload_text.contains(&foreign),
            "the first decision carries nothing of the second request"
        );
    }

    succeeded(&verifier.verify(&approval, freight.issuer, &freight.digest, inside));
    succeeded(&verifier.verify(
        &approval,
        freight.issuer,
        &freight.digest,
        Some(expires_at - 1),
    ));

    // Bound to time: valid for issued_at <= at < expires_at only.
    // Falsifier: a decision recorded once can be honored forever, or before
    // it was made.
    assert_refused(
        &verifier.verify(&approval, freight.issuer, &freight.digest, Some(expires_at)),
        "at the instant of expiry",
    );
    assert_refused(
        &verifier.verify(
            &approval,
            freight.issuer,
            &freight.digest,
            Some(expires_at + 86_400),
        ),
        "a day after expiry",
    );
    assert_refused(
        &verifier.verify(
            &approval,
            freight.issuer,
            &freight.digest,
            Some(issued_at - 1),
        ),
        "before the decision was signed",
    );

    // No cross-talk. Falsifier: one company's approval authorizes another
    // request or another issuer's request.
    assert_refused(
        &verifier.verify(&approval, freight.issuer, &ledger.digest, inside),
        "the first decision for the second request digest",
    );
    assert_refused(
        &verifier.verify(&approval, ledger.issuer, &freight.digest, inside),
        "the first decision for the second issuer",
    );
    assert_refused(
        &verifier.verify(&approval, ledger.issuer, &ledger.digest, inside),
        "the first decision for the second request",
    );

    // No forgery. Falsifier: the verifier accepts a decision whose signature
    // or signed content is not what the owner's signer produced.
    let signature = approval["signature"].as_str().expect("signature");
    let mut bad_signature = approval.clone();
    bad_signature["signature"] = json!(flip_hex_digit(signature));
    assert_refused(
        &verifier.verify(&bad_signature, freight.issuer, &freight.digest, inside),
        "one changed signature byte",
    );

    // One byte of signed content changed: the last digit of the expiry.
    let later = alter_last_digit(expires_at);
    let extended = payload_text.replacen(&expires_at.to_string(), &later.to_string(), 1);
    assert_ne!(extended, payload_text, "fixture: the payload must change");
    let mut bad_payload = approval.clone();
    bad_payload["payload"] = json!(URL_SAFE_NO_PAD.encode(extended));
    assert_refused(
        &verifier.verify(&bad_payload, freight.issuer, &freight.digest, inside),
        "one changed byte of signed content",
    );

    // The signed content rewritten to name the second request.
    let retargeted = payload_text.replace(&freight.digest, &ledger.digest);
    assert_ne!(
        retargeted, payload_text,
        "the decision names its request digest"
    );
    let mut forged = approval.clone();
    forged["payload"] = json!(URL_SAFE_NO_PAD.encode(retargeted));
    assert_refused(
        &verifier.verify(&forged, freight.issuer, &ledger.digest, inside),
        "a decision rewritten for the second request",
    );
}

/// The documented external action (`kind`, `issuer`, `request_digest`,
/// `document`) wherever the signed content places it.
fn external_action(value: &Value) -> Option<&Value> {
    match value {
        Value::Object(map) if map.get("kind") == Some(&json!("external")) => Some(value),
        Value::Object(map) => map.values().find_map(external_action),
        Value::Array(items) => items.iter().find_map(external_action),
        _ => None,
    }
}

/// The server's options with the allowed credential replaced by the
/// never-enrolled passkey's own, so that passkey can sign the real challenge.
fn stranger_options_for(challenge: &Value, stranger_credential: &Value) -> Value {
    let mut options = challenge["options"].clone();
    options["publicKey"]["allowCredentials"] =
        json!([{"type": "public-key", "id": stranger_credential["rawId"]}]);
    options
}

fn flip_hex_digit(hex: &str) -> String {
    let mut characters: Vec<char> = hex.chars().collect();
    let middle = characters.len() / 2;
    characters[middle] = if characters[middle] == '0' { '1' } else { '0' };
    characters.into_iter().collect()
}

fn alter_last_digit(value: i64) -> i64 {
    if value % 10 == 9 {
        value - 1
    } else {
        value + 1
    }
}

/// The owner's yes travels: the agent takes a pass to a directory that stands for another
/// machine, with the public trust configuration and nothing that reaches the service.
#[test]
fn a_pass_works_on_a_machine_that_cannot_reach_the_service_until_it_is_taken_back() {
    let temp = tempfile::tempdir().expect("temporary directory");
    let root = temp.path();
    let mut deployment = deploy(root);
    let mut browser = Browser::open(deployment.port);
    browser.session();
    let mut owner: Passkey = WebauthnAuthenticator::new(SoftPasskey::new(true));
    let enrollment = browser.post(
        "/api/enroll/begin",
        json!({"token": deployment.invitation, "label": "Software passkey"}),
    );
    let credential = create_credential(&mut owner, &browser, &enrollment.body["options"]);
    let enrolled = browser.post(
        "/api/enroll/finish",
        json!({"challenge_id": enrollment.body["challenge_id"], "credential": credential}),
    );
    assert!(enrolled.ok, "enrollment completes: {}", enrolled.body);
    if browser.session()["authenticated"] != json!(true) {
        let challenge = browser.begin(json!({"purpose": "login"})).expect("login");
        let assertion = assert_with(&mut owner, &browser, &challenge["options"]);
        assert!(browser.finish(&challenge, &assertion).ok);
        browser.session();
    }

    // The agent's directory has its key. The other machine has only the trust configuration.
    let (agent, machine) = (root.join("agent"), root.join("machine"));
    for dir in [&agent, &machine] {
        private_dir(dir);
        private_copy(&deployment.trust_config, &dir.join("trust.json"));
    }
    private_copy(&deployment.agent_seed, &agent.join("agent.seed"));
    let trust: Value =
        serde_json::from_slice(&fs::read(&deployment.trust_config).unwrap()).unwrap();
    let port = deployment.port;
    let service = |path: &str| {
        [
            "--trust-config".to_owned(),
            "trust.json".to_owned(),
            "--endpoint".to_owned(),
            format!("http://127.0.0.1:{port}{path}"),
            "--host".to_owned(),
            format!("localhost:{port}"),
        ]
    };
    let ask = |command: &str, args: &[&str]| {
        let mut run = signet(&agent);
        run.arg(command)
            .args(service("/api/agent"))
            .args(["--agent-key-file", "agent.seed"])
            .args(args);
        succeeded(&run.output().expect("run the agent's command"))
    };
    let save = |dir: &Path, name: &str, value: &Value| {
        fs::write(dir.join(name), serde_json::to_vec(value).unwrap()).expect("write file");
    };
    let clock = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };

    // The agent that carries it has a key that Signet never saw.
    let own_key = |dir: &Path, name: &str| {
        let mut run = signet(dir);
        run.args(["agent-key", "--agent-key-file", name]);
        run.output().expect("run agent-key")
    };
    let holder = succeeded(&own_key(&agent, "courier.seed"))["client_key"].clone();
    let known = own_key(&agent, "agent.seed");
    assert_eq!(succeeded(&known)["client_key"], trust["agent_keys"][0]);
    assert_ne!(holder, trust["agent_keys"][0]);
    let open = root.join("open");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
    assert_refused(&own_key(&open, "new.seed"), "a key where others can read");
    assert!(!open.join("new.seed").exists());

    let asked = json!({"holder": holder, "holder_name": "Courier",
        "checker": "dock-machine", "purpose": "Release pallets overnight",
        "action": "pallet.release",
        "parameters": {"dock": {"one_of": ["dock 3", "dock 4"]}, "pallets": {"up_to": 2},
            "note": "any"},
        "uses": 2, "starts_at": clock() - 5, "ends_at": clock() + 3600});
    save(&agent, "asked.json", &asked);
    let proposed = ask("agent-propose-pass", &["--pass", "@asked.json"]);
    assert_eq!(proposed["state"], "pending");
    let id = proposed["proposal_id"].as_str().unwrap().to_owned();
    let poll = || ask("agent-pass-status", &["--proposal-id", &id]);
    assert!(
        poll().get("pass").is_none(),
        "nothing before the owner's yes"
    );

    let inbox = browser.inbox();
    let shown = &find(&inbox, &id).expect("the owner sees it")["review"];
    for field in [
        "holder",
        "checker",
        "purpose",
        "action",
        "parameters",
        "uses",
    ] {
        assert_eq!(shown[field], asked[field], "{field}");
    }
    let challenge = browser
        .begin(json!({"purpose": "approve", "proposal_id": id}))
        .expect("the approval begins");
    let assertion = assert_with(&mut owner, &browser, &challenge["options"]);
    let approved = browser.finish(&challenge, &assertion);
    assert!(approved.ok, "{}", approved.body);

    let collected = poll();
    assert_eq!(collected["state"], "approved");
    save(&agent, "pass.json", &collected["pass"]);
    let fetch = || {
        let mut run = signet(&machine);
        run.arg("withdrawn-passes")
            .args(service("/api/withdrawn-passes"));
        succeeded(&run.output().expect("run withdrawn-passes"))["withdrawn"].clone()
    };
    save(&machine, "withdrawn.json", &fetch());

    // One step: the machine writes it, the agent signs it, the machine decides.
    let step = |nth: u32, parameters: Value| {
        let step = json!({"pass": id, "checker": "dock-machine", "action": "pallet.release",
            "parameters": parameters, "use": nth, "now": clock(),
            "challenge": hex::encode(Sha256::digest(format!("{nth}{parameters}")))});
        save(&machine, "step.json", &step);
        save(&agent, "step.json", &step);
        fs::copy(agent.join("pass.json"), machine.join("pass.json")).expect("the pass travels");
        let mut run = signet(&agent);
        run.args(["pass-present", "--pass", "@pass.json"]).args([
            "--request",
            "@step.json",
            "--agent-key-file",
            "courier.seed",
        ]);
        let shown = succeeded(&run.output().expect("run pass-present"));
        let mut run = signet(&machine);
        run.args(["pass-check", "--trust-config", "trust.json"])
            .args(["--checker", "dock-machine", "--pass", "@pass.json"])
            .args(["--request", "@step.json", "--withdrawn", "@withdrawn.json"])
            .args(["--withdrawn-max-age", "600"])
            .args(["--presentation", shown["presentation"].as_str().unwrap()]);
        run.output().expect("run pass-check")
    };
    let good = json!({"dock": "dock 3", "pallets": 2, "note": "overnight"});

    // The owner takes it back, and the service is gone. The machine doesn't know yet.
    let back = browser.post(
        "/api/control",
        json!({"control": "withdraw_pass", "proposal_id": id}),
    );
    assert!(back.ok, "{}", back.body);
    let newer = fetch();
    let after = poll();
    assert_eq!(after["state"], "withdrawn");
    assert!(after.get("pass").is_none());
    deployment.service.stop();
    assert_eq!(succeeded(&step(1, good.clone()))["allowed"], json!(true));
    succeeded(&step(2, good.clone()));
    assert_refused(&step(3, good.clone()), "a third use");
    for (name, value) in [("dock", json!("dock 5")), ("pallets", json!(3))] {
        let mut wide = good.clone();
        wide[name] = value;
        assert_refused(&step(1, wide), name);
    }
    // Someone carries the newer list over. The machine can tell that it is the owner's.
    save(&machine, "carried.json", &newer);
    let carried = || {
        let mut run = signet(&machine);
        run.args(["withdrawn-passes", "--trust-config", "trust.json"])
            .args(["--list", "@carried.json"]);
        run.output().expect("run withdrawn-passes")
    };
    let known = succeeded(&carried());
    assert_eq!(known["withdrawn"], newer);
    assert!(known["issued_at"].as_u64().is_some());
    let mut forged = newer.clone();
    forged["signature"] = json!(flip_hex_digit(newer["signature"].as_str().unwrap()));
    save(&machine, "carried.json", &forged);
    assert_refused(&carried(), "a list that the owner didn't sign");
    save(&machine, "withdrawn.json", &newer);
    assert_refused(&step(1, good.clone()), "a pass that the owner took back");
    fs::remove_file(machine.join("withdrawn.json")).expect("lose the list");
    assert_refused(&step(1, good), "a check without the list");
}
