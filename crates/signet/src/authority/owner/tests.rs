//! Synthetic WebAuthn credentials only. SoftPasskey's simulated UV is test-only.
use super::*;
use ed25519_dalek::{Signer as EdSigner, SigningKey};
use getrandom::{rand_core::UnwrapErr, SysRng};
use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};
type Authenticator = WebauthnAuthenticator<SoftPasskey>;
struct TestSigner(SigningKey);
impl Signer for TestSigner {
    fn sign_ed25519(&self, message: &[u8]) -> signet_core::SignetResult<[u8; 64]> {
        Ok(self.0.sign(message).to_bytes())
    }
    fn public_key_ed25519(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }
}
fn public(k: &SigningKey) -> String {
    hex::encode(k.verifying_key().to_bytes())
}
fn sign(k: &SigningKey, domain: &str, value: &impl Serialize) -> SignedMessage {
    let bytes = serde_json::to_vec(value).unwrap();
    SignedMessage {
        payload: URL_SAFE_NO_PAD.encode(&bytes),
        signature: hex::encode(k.sign(&signing_bytes(domain, &bytes)).to_bytes()),
    }
}
fn hash(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}
/// What the owner reads about the lamp: the requirements, the terms and the delivery.
const LAMP_WORDS: [&str; 3] = [
    "Warm light and the approved size.",
    "One purchase; no subscription.",
    "Approved address, standard delivery.",
];
struct Fixture {
    _dir: tempfile::TempDir,
    service: OwnerService,
    agent: SigningKey,
    executor: SigningKey,
    sid: String,
    csrf: String,
    token: String,
}
impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let owner = SigningKey::generate(&mut UnwrapErr(SysRng));
        let agent = SigningKey::generate(&mut UnwrapErr(SysRng));
        let executor = SigningKey::generate(&mut UnwrapErr(SysRng));
        let trust = AuthorityConfig {
            authority_id: id(),
            owner_key: public(&owner),
            agent_keys: vec![public(&agent)],
            executor_key: public(&executor),
        };
        let authority = Authority::create(&dir.path().join("authority.sqlite"), trust).unwrap();
        let token = id();
        let config = OwnerConfig {
            rp_id: "signet.test".into(),
            origin: "https://owner.signet.test".into(),
            user_id: uuid::Uuid::new_v4(),
            display_name: "Synthetic owner".into(),
            agent_labels: BTreeMap::from([(public(&agent), "Personal agent".into())]),
            enrollment_token_hash: hash(&token),
            enrollment_expires_at: now() + 600,
        };
        let mut service =
            OwnerService::open(authority, Box::new(TestSigner(owner)), config).unwrap();
        let (sid, s) = service.session(None).unwrap();
        let csrf = s["csrf"].as_str().unwrap().into();
        Self {
            _dir: dir,
            service,
            agent,
            executor,
            sid,
            csrf,
            token,
        }
    }
    fn origin(&self) -> Url {
        Url::parse(self.service.origin()).unwrap()
    }
    fn enroll(&mut self, auth: &mut Authenticator) -> String {
        let begin = self
            .service
            .begin_enrollment(&self.sid, &self.csrf, &self.token, "First passkey".into())
            .unwrap();
        let response = auth
            .do_registration(
                self.origin(),
                serde_json::from_value(begin["options"].clone()).unwrap(),
            )
            .unwrap();
        self.service
            .finish_registration(
                &self.sid,
                &self.csrf,
                begin["challenge_id"].as_str().unwrap(),
                &response,
            )
            .unwrap()["credential_id"]
            .as_str()
            .unwrap()
            .into()
    }
    fn begin(&mut self, intent: OwnerIntent) -> Value {
        self.service
            .begin_authentication(&self.sid, &self.csrf, intent)
            .unwrap()
    }
    fn response(&self, auth: &mut Authenticator, begin: &Value) -> PublicKeyCredential {
        auth.do_authentication(
            self.origin(),
            serde_json::from_value(begin["options"].clone()).unwrap(),
        )
        .unwrap()
    }
    fn finish(&mut self, begin: &Value, response: &PublicKeyCredential) -> Result<Value> {
        self.service.finish_authentication(
            &self.sid,
            &self.csrf,
            begin["challenge_id"].as_str().unwrap(),
            response,
        )
    }
    fn authenticate(&mut self, auth: &mut Authenticator, intent: OwnerIntent) -> Value {
        let begin = self.begin(intent);
        let response = self.response(auth, &begin);
        self.finish(&begin, &response).unwrap()
    }
    fn agent_message(&self, command: Command) -> SignedMessage {
        sign(
            &self.agent,
            CLIENT_DOMAIN,
            &Request {
                authority_id: self.service.authority.config.authority_id.clone(),
                client_key: public(&self.agent),
                nonce: id(),
                issued_at: now(),
                expires_at: now() + 120,
                command,
            },
        )
    }
    fn executor_message(&self, command: Command) -> SignedMessage {
        sign(
            &self.executor,
            CLIENT_DOMAIN,
            &Request {
                authority_id: self.service.authority.config.authority_id.clone(),
                client_key: public(&self.executor),
                nonce: id(),
                issued_at: now(),
                expires_at: now() + 120,
                command,
            },
        )
    }
    fn call(&mut self, command: Command) -> Value {
        let signed = self.agent_message(command);
        self.service.agent_request(&signed).unwrap()
    }
    fn propose(&mut self, action: ApprovedAction, documents: BTreeMap<String, String>) -> Value {
        self.call(Command::ProposeApproval {
            action,
            documents,
            valid_for: None,
        })
    }
    fn rule(&mut self) -> Value {
        self.propose(
            ApprovedAction::RuleMutation {
                mutation: Mutation::Add {
                    rule_id: id(),
                    rule: Rule::RequireConfirmation {
                        // No two of these ask for the same rule.
                        category: Some(id()[..32].into()),
                    },
                },
            },
            BTreeMap::new(),
        )
    }
    fn purchase(&mut self) -> (Value, Purchase) {
        let words = LAMP_WORDS;
        let docs = words.iter().map(|s| (hash(s), s.to_string())).collect();
        let p = Purchase {
            merchant: "amazon.com".into(),
            currency: "USD".into(),
            item_id: "test-lamp".into(),
            description: "Synthetic desk lamp".into(),
            category: "electronics".into(),
            quantity: 1,
            total_minor: 7500,
            requirements_digest: hash(words[0]),
            terms_digest: hash(words[1]),
            fulfillment_digest: hash(words[2]),
        };
        let quote = sign(
            &self.executor,
            QUOTE_DOMAIN,
            &Quote {
                authority_id: self.service.authority.config.authority_id.clone(),
                client_key: public(&self.agent),
                quote_id: id(),
                issued_at: now(),
                expires_at: now() + 120,
                purchase: p.clone(),
            },
        );
        (self.propose(ApprovedAction::Purchase { quote }, docs), p)
    }
}
mod answers;
mod capacity;
mod changes;
mod controls;
mod finding;
mod passes;
mod refusals;
mod repeats;
mod waits;
fn authenticator() -> Authenticator {
    WebauthnAuthenticator::new(SoftPasskey::new(true))
}

#[test]
fn passkey_approves_exact_rule_and_core_rejects_replay() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    let proposal = f.rule();
    let id = proposal["proposal_id"].as_str().unwrap().to_owned();
    let begin = f.begin(OwnerIntent::Approve {
        proposal_id: id.clone(),
    });
    let response = f.response(&mut auth, &begin);
    assert_eq!(f.finish(&begin, &response).unwrap()["state"], "committed");
    assert!(f.finish(&begin, &response).is_err());
    assert_eq!(
        f.call(Command::ApprovalStatus { proposal_id: id })["state"],
        "committed"
    );
    assert_eq!(
        f.call(Command::Snapshot)["rules"].as_array().unwrap().len(),
        1
    );
}
#[test]
fn purchase_approval_creates_one_grant_without_execution_or_rule_changes() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    let (proposal, p) = f.purchase();
    let id = proposal["proposal_id"].as_str().unwrap().to_owned();
    assert_eq!(proposal["review"]["purchase"]["total_minor"], "7500");
    let result = f.authenticate(
        &mut auth,
        OwnerIntent::Approve {
            proposal_id: id.clone(),
        },
    );
    assert_eq!(result["executed"], false);
    let status = f.call(Command::ApprovalStatus { proposal_id: id });
    let grant_id = status["grant_id"].as_str().unwrap();
    let signed = f.executor_message(Command::ConsumePurchase {
        grant_id: grant_id.into(),
        purchase: p,
    });
    assert_eq!(
        f.service.agent_request(&signed).unwrap()["state"],
        "reserved"
    );
    assert!(f.service.agent_request(&signed).is_err());
    assert!(f.call(Command::Snapshot)["rules"]
        .as_array()
        .unwrap()
        .is_empty());
}
#[test]
fn login_is_not_approval_and_anonymous_sessions_cannot_review() {
    let mut f = Fixture::new();
    let p = f.rule();
    assert!(f.service.dashboard(&f.sid, &f.csrf).is_err());
    assert!(f
        .service
        .begin_authentication(
            &f.sid,
            &f.csrf,
            OwnerIntent::Approve {
                proposal_id: p["proposal_id"].as_str().unwrap().into()
            }
        )
        .is_err());
    let mut auth = authenticator();
    f.enroll(&mut auth);
    let p = f.rule();
    f.authenticate(&mut auth, OwnerIntent::Login);
    assert_eq!(
        f.call(Command::ApprovalStatus {
            proposal_id: p["proposal_id"].as_str().unwrap().into()
        })["state"],
        "pending"
    );
    assert!(f.call(Command::Snapshot)["rules"]
        .as_array()
        .unwrap()
        .is_empty());
}
#[test]
fn enrollment_invitation_is_single_use_and_not_a_recovery_backdoor() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    assert!(f
        .service
        .begin_enrollment(&f.sid, &f.csrf, "wrong", "Key".into())
        .is_err());
    f.enroll(&mut auth);
    assert!(f
        .service
        .begin_enrollment(&f.sid, &f.csrf, &f.token, "Key".into())
        .is_err());
    f.service
        .authority
        .connection
        .execute("UPDATE owner_credentials SET revoked=1", [])
        .unwrap();
    assert!(f
        .service
        .begin_enrollment(&f.sid, &f.csrf, &f.token, "Recovery".into())
        .is_err());
    assert!(f
        .service
        .begin_authentication(&f.sid, &f.csrf, OwnerIntent::Login)
        .is_err());
}
#[test]
fn wrong_origin_port_and_rp_id_are_rejected() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    for origin in ["https://evil.signet.test", "https://owner.signet.test:8443"] {
        let begin = f.begin(OwnerIntent::Login);
        let response = auth
            .do_authentication(
                Url::parse(origin).unwrap(),
                serde_json::from_value(begin["options"].clone()).unwrap(),
            )
            .unwrap();
        assert!(f.finish(&begin, &response).is_err());
    }
    let begin = f.begin(OwnerIntent::Login);
    let mut options: RequestChallengeResponse =
        serde_json::from_value(begin["options"].clone()).unwrap();
    options.public_key.rp_id = "owner.signet.test".into();
    let response = auth.do_authentication(f.origin(), options).unwrap();
    assert!(f.finish(&begin, &response).is_err());
}
#[test]
fn valid_signed_assertion_without_user_verification_is_rejected() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    let begin = f.begin(OwnerIntent::Login);
    let mut options: RequestChallengeResponse =
        serde_json::from_value(begin["options"].clone()).unwrap();
    options.public_key.user_verification = serde_json::from_value(json!("discouraged")).unwrap();
    let response = auth.do_authentication(f.origin(), options).unwrap();
    assert!(f.finish(&begin, &response).is_err());
    let mut f = Fixture::new();
    let begin = f
        .service
        .begin_enrollment(&f.sid, &f.csrf, &f.token, "No UV".into())
        .unwrap();
    let mut options: CreationChallengeResponse =
        serde_json::from_value(begin["options"].clone()).unwrap();
    options
        .public_key
        .authenticator_selection
        .as_mut()
        .unwrap()
        .user_verification = serde_json::from_value(json!("discouraged")).unwrap();
    let response = auth.do_registration(f.origin(), options).unwrap();
    assert!(f
        .service
        .finish_registration(
            &f.sid,
            &f.csrf,
            begin["challenge_id"].as_str().unwrap(),
            &response
        )
        .is_err());
}
#[test]
fn challenges_bind_session_action_expiry_and_policy_revision() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    let p = f.rule();
    let begin = f.begin(OwnerIntent::Approve {
        proposal_id: p["proposal_id"].as_str().unwrap().into(),
    });
    let response = f.response(&mut auth, &begin);
    let (other, s) = f.service.session(None).unwrap();
    assert!(f
        .service
        .finish_authentication(
            &other,
            s["csrf"].as_str().unwrap(),
            begin["challenge_id"].as_str().unwrap(),
            &response
        )
        .is_err());
    let second = f.begin(OwnerIntent::Login);
    assert!(f.finish(&second, &response).is_err());
    f.service
        .authority
        .connection
        .execute(
            "UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='revision'",
            [],
        )
        .unwrap();
    assert!(f.finish(&begin, &response).is_err());
    let begin = f.begin(OwnerIntent::Login);
    let response = f.response(&mut auth, &begin);
    f.service
        .pending
        .get_mut(begin["challenge_id"].as_str().unwrap())
        .unwrap()
        .expires = now() - 1;
    assert!(f.finish(&begin, &response).is_err());
    assert!(f.call(Command::Snapshot)["rules"]
        .as_array()
        .unwrap()
        .is_empty());
}
#[test]
fn backup_enrollment_and_revocation_require_fresh_proof_and_invalidate_old_challenges() {
    let mut f = Fixture::new();
    let mut first = authenticator();
    let cid = f.enroll(&mut first);
    assert!(f
        .service
        .begin_authentication(
            &f.sid,
            &f.csrf,
            OwnerIntent::RevokePasskey {
                credential_id: cid.clone()
            }
        )
        .is_err());
    let old = f.begin(OwnerIntent::Login);
    let old_response = f.response(&mut first, &old);
    let registration = f.authenticate(
        &mut first,
        OwnerIntent::AddPasskey {
            label: "Backup".into(),
        },
    );
    let mut backup = authenticator();
    let response = backup
        .do_registration(
            f.origin(),
            serde_json::from_value(registration["options"].clone()).unwrap(),
        )
        .unwrap();
    f.service
        .finish_registration(
            &f.sid,
            &f.csrf,
            registration["challenge_id"].as_str().unwrap(),
            &response,
        )
        .unwrap();
    assert!(f.finish(&old, &old_response).is_err());
    let external = f.external();
    let challenge = f.begin(OwnerIntent::Approve {
        proposal_id: external.clone(),
    });
    let assertion = f.response(&mut first, &challenge);
    let result = f.authenticate(
        &mut backup,
        OwnerIntent::RevokePasskey { credential_id: cid },
    );
    assert!(f.finish(&challenge, &assertion).is_err());
    assert_eq!(
        f.call(Command::ApprovalStatus {
            proposal_id: external
        })["state"],
        "expired"
    );
    assert_eq!(result["state"], "revoked");
    assert_eq!(
        f.service.dashboard(&f.sid, &f.csrf).unwrap()["passkeys"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let begin = f.begin(OwnerIntent::Login);
    assert!(first
        .do_authentication(
            f.origin(),
            serde_json::from_value(begin["options"].clone()).unwrap()
        )
        .is_err());
}
#[test]
fn counter_updates_reject_out_of_order_authentication_and_approval_tampering() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    let first = f.begin(OwnerIntent::Login);
    let a = f.response(&mut auth, &first);
    let second = f.begin(OwnerIntent::Login);
    let b = f.response(&mut auth, &second);
    f.finish(&second, &b).unwrap();
    assert!(f.finish(&first, &a).is_err());
    let p = f.rule();
    let begin = f.begin(OwnerIntent::Approve {
        proposal_id: p["proposal_id"].as_str().unwrap().into(),
    });
    let response = f.response(&mut auth, &begin);
    f.service
        .authority
        .connection
        .execute(
            "UPDATE owner_proposals SET review='{}' WHERE id=?1",
            [p["proposal_id"].as_str().unwrap()],
        )
        .unwrap();
    assert!(f.finish(&begin, &response).is_err());
}
#[test]
fn readable_terms_are_hash_bound_and_signer_failures_do_not_commit() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    let action = ApprovedAction::RuleMutation {
        mutation: Mutation::Add {
            rule_id: "limit".into(),
            rule: Rule::SpendLimit {
                merchant: "amazon.com".into(),
                currency: "USD".into(),
                requirements_digest: hash("Real conditions"),
                max_total_minor: 5000,
            },
        },
    };
    let signed = f.agent_message(Command::ProposeApproval {
        valid_for: None,
        action: action.clone(),
        documents: BTreeMap::from([(hash("Real conditions"), "Misleading conditions".into())]),
    });
    assert!(f.service.agent_request(&signed).is_err());
    let signed = f.agent_message(Command::ProposeApproval {
        valid_for: None,
        action: action.clone(),
        documents: BTreeMap::new(),
    });
    assert!(f.service.agent_request(&signed).is_err());
    let p = f.propose(
        action,
        BTreeMap::from([(hash("Real conditions"), "Real conditions".into())]),
    );
    // A signer mismatch/failure must roll back passkey counter, grant and rule state.
    f.service.signer = Box::new(TestSigner(SigningKey::generate(&mut UnwrapErr(SysRng))));
    let begin = f.begin(OwnerIntent::Approve {
        proposal_id: p["proposal_id"].as_str().unwrap().into(),
    });
    let response = f.response(&mut auth, &begin);
    assert!(f.finish(&begin, &response).is_err());
    assert!(f.call(Command::Snapshot)["rules"]
        .as_array()
        .unwrap()
        .is_empty());
    let count: u64 = f
        .service
        .authority
        .connection
        .query_row("SELECT COUNT(*) FROM grants", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn two_fresh_approvals_cannot_commit_one_proposal_twice() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    let p = f.rule();
    let intent = OwnerIntent::Approve {
        proposal_id: p["proposal_id"].as_str().unwrap().into(),
    };
    let a = f.begin(intent.clone());
    let ra = f.response(&mut auth, &a);
    let b = f.begin(intent);
    let rb = f.response(&mut auth, &b);
    f.finish(&a, &ra).unwrap();
    assert!(f.finish(&b, &rb).is_err());
    let count: u64 = f
        .service
        .authority
        .connection
        .query_row("SELECT COUNT(*) FROM grants", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
}
#[test]
fn registration_is_one_shot_expiring_and_restart_loses_all_sessions() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    let begin = f
        .service
        .begin_enrollment(&f.sid, &f.csrf, &f.token, "First".into())
        .unwrap();
    let response = auth
        .do_registration(
            f.origin(),
            serde_json::from_value(begin["options"].clone()).unwrap(),
        )
        .unwrap();
    let cid = begin["challenge_id"].as_str().unwrap();
    f.service.pending.get_mut(cid).unwrap().expires = now() - 1;
    assert!(f
        .service
        .finish_registration(&f.sid, &f.csrf, cid, &response)
        .is_err());
    f.enroll(&mut auth);
    let begin = f.begin(OwnerIntent::Login);
    let response = f.response(&mut auth, &begin);
    let OwnerService {
        authority,
        signer,
        config,
        ..
    } = f.service;
    let mut changed = config.clone();
    changed.origin = "https://wrong.signet.test".into();
    let mut service = OwnerService::open(authority, signer, config).unwrap();
    assert!(service
        .finish_authentication(
            &f.sid,
            &f.csrf,
            begin["challenge_id"].as_str().unwrap(),
            &response
        )
        .is_err());
    let OwnerService {
        authority, signer, ..
    } = service;
    assert!(OwnerService::open(authority, signer, changed).is_err());
}
#[test]
fn removing_a_passkey_invalidates_unspent_purchase_authority() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    let first = f.enroll(&mut auth);
    let registration = f.authenticate(
        &mut auth,
        OwnerIntent::AddPasskey {
            label: "Backup".into(),
        },
    );
    let mut backup = authenticator();
    let response = backup
        .do_registration(
            f.origin(),
            serde_json::from_value(registration["options"].clone()).unwrap(),
        )
        .unwrap();
    f.service
        .finish_registration(
            &f.sid,
            &f.csrf,
            registration["challenge_id"].as_str().unwrap(),
            &response,
        )
        .unwrap();
    let (proposal, purchase) = f.purchase();
    let pid = proposal["proposal_id"].as_str().unwrap().to_owned();
    f.authenticate(
        &mut auth,
        OwnerIntent::Approve {
            proposal_id: pid.clone(),
        },
    );
    let grant = f.call(Command::ApprovalStatus { proposal_id: pid })["grant_id"]
        .as_str()
        .unwrap()
        .to_owned();
    f.authenticate(
        &mut backup,
        OwnerIntent::RevokePasskey {
            credential_id: first,
        },
    );
    let message = f.executor_message(Command::ConsumePurchase {
        grant_id: grant,
        purchase,
    });
    assert!(f.service.agent_request(&message).is_err());
}
#[cfg(unix)]
#[test]
fn file_signer_requires_private_regular_files_and_matches_provisioned_identity() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("synthetic.seed");
    let key = SigningKey::generate(&mut UnwrapErr(SysRng));
    fs::write(&path, key.to_bytes()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(file_signer::load(&path).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        file_signer::load(&path).unwrap().public_key_ed25519(),
        key.verifying_key().to_bytes()
    );
    let link = dir.path().join("linked.seed");
    symlink(&path, &link).unwrap();
    assert!(file_signer::load(&link).is_err());
    let hard = dir.path().join("hard.seed");
    fs::hard_link(&path, &hard).unwrap();
    assert!(file_signer::load(&path).is_err());
}
async fn http_request(
    app: &axum::Router,
    method: &str,
    path: &str,
    extra: &[(&str, &str)],
    body: Value,
) -> (axum::http::StatusCode, axum::http::HeaderMap, Value) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let mut r = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "owner.signet.test")
        .header("content-type", "application/json");
    for (k, v) in extra {
        r = r.header(*k, *v);
    }
    let response = app
        .clone()
        .oneshot(r.body(axum::body::Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        serde_json::from_slice(&body).unwrap_or(Value::Null),
    )
}
#[tokio::test]
async fn http_passkey_flow_rotates_cookies_checks_csrf_and_approves_signed_proposal() {
    let f = Fixture::new();
    let origin = f.origin();
    let invitation = f.token.clone();
    let agent = f.agent.clone();
    let aid = f.service.authority.config.authority_id.clone();
    let app = http::router(f.service);
    let mut auth = authenticator();
    let (status, headers, session) =
        http_request(&app, "GET", "/api/session", &[], json!(null)).await;
    assert_eq!(status, 200);
    assert!(headers["content-security-policy"]
        .to_str()
        .unwrap()
        .contains("frame-ancestors 'none'"));
    let raw = headers["set-cookie"].to_str().unwrap();
    assert!(raw.contains("HttpOnly") && raw.contains("SameSite=Strict") && raw.contains("Secure"));
    let cookie = raw.split(';').next().unwrap().to_owned();
    let csrf = session["csrf"].as_str().unwrap();
    let h = [
        ("origin", origin.as_str().trim_end_matches('/')),
        ("cookie", cookie.as_str()),
        ("x-signet-csrf", csrf),
    ];
    assert_eq!(
        http_request(&app, "POST", "/api/dashboard", &h, json!({}))
            .await
            .0,
        400
    );
    let (status, _, start) = http_request(
        &app,
        "POST",
        "/api/enroll/begin",
        &h,
        json!({"token":invitation,"label":"Synthetic browser key"}),
    )
    .await;
    assert_eq!(status, 200);
    let credential = auth
        .do_registration(
            origin.clone(),
            serde_json::from_value(start["options"].clone()).unwrap(),
        )
        .unwrap();
    let body = json!({"challenge_id":start["challenge_id"],"credential":credential});
    let (status, headers, _) =
        http_request(&app, "POST", "/api/enroll/finish", &h, body.clone()).await;
    assert_eq!(status, 200);
    let rotated = headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    assert_ne!(cookie, rotated);
    assert_eq!(
        http_request(&app, "POST", "/api/enroll/finish", &h, body)
            .await
            .0,
        400
    );
    let (_, _, s) = http_request(
        &app,
        "GET",
        "/api/session",
        &[("cookie", &rotated)],
        json!(null),
    )
    .await;
    assert_eq!(s["authenticated"], true);
    let csrf = s["csrf"].as_str().unwrap();
    let h = [
        ("origin", origin.as_str().trim_end_matches('/')),
        ("cookie", rotated.as_str()),
        ("x-signet-csrf", csrf),
    ];
    assert_eq!(
        http_request(&app, "POST", "/api/dashboard", &h, json!({}))
            .await
            .0,
        200
    );
    assert_eq!(
        http_request(
            &app,
            "POST",
            "/api/dashboard",
            &[
                ("origin", "https://owner.signet.test"),
                ("cookie", &rotated)
            ],
            json!({})
        )
        .await
        .0,
        400
    );
    let signed = sign(
        &agent,
        CLIENT_DOMAIN,
        &Request {
            authority_id: aid,
            client_key: public(&agent),
            nonce: id(),
            issued_at: now(),
            expires_at: now() + 120,
            command: Command::ProposeApproval {
                valid_for: None,
                action: ApprovedAction::RuleMutation {
                    mutation: Mutation::Add {
                        rule_id: "electronics".into(),
                        rule: Rule::RequireConfirmation {
                            category: Some("electronics".into()),
                        },
                    },
                },
                documents: BTreeMap::new(),
            },
        },
    );
    let (status, _, proposal) = http_request(
        &app,
        "POST",
        "/api/agent",
        &[],
        serde_json::to_value(signed).unwrap(),
    )
    .await;
    assert_eq!(status, 200);
    let open = json!({"proposal_id":proposal["proposal_id"]});
    for (path, body, field) in [
        ("/api/requests", json!({"before":1}), "requests"),
        ("/api/find", json!({"text":"approve"}), "requests"),
        ("/api/request", open.clone(), "review"),
        ("/api/control", json!({"control":"stop_requests"}), "state"),
    ] {
        let (status, _, reply) = http_request(&app, "POST", path, &h, body.clone()).await;
        assert_eq!(status, 200);
        assert!(!reply[field].is_null());
        // Without the CSRF token, the cookie, or our origin, nothing is shown.
        for kept in [&h[..2], &[h[0], h[2]], &h[1..]] {
            let (status, _, reply) = http_request(&app, "POST", path, kept, body.clone()).await;
            assert!(status.is_client_error(), "{path} answered {status}");
            assert!(reply[field].is_null());
        }
    }
    // Nothing that gives an agent something back goes without a passkey.
    let client_key = proposal["client_key"].clone();
    for given_back in [
        json!({"control":"resume_requests"}),
        json!({"control":"unmute_agent","client_key":client_key}),
        json!({"control":"unblock_agent","client_key":client_key}),
        json!({"control":"approve","proposal_id":proposal["proposal_id"]}),
    ] {
        let (status, _, _) = http_request(&app, "POST", "/api/control", &h, given_back).await;
        assert!(status.is_client_error());
    }
    let (_, _, dashboard) = http_request(&app, "POST", "/api/dashboard", &h, json!({})).await;
    assert_eq!(dashboard["stopped"], true);
    // A visitor who isn't signed in can't learn whether a request waits.
    let (_, headers, visitor) = http_request(&app, "GET", "/api/session", &[], json!(null)).await;
    let visitor_cookie = headers["set-cookie"].to_str().unwrap();
    let visitor = [
        h[0],
        ("cookie", visitor_cookie.split(';').next().unwrap()),
        ("x-signet-csrf", visitor["csrf"].as_str().unwrap()),
    ];
    let missing = json!({"proposal_id":id()});
    for body in [&open, &missing] {
        let (status, _, _) =
            http_request(&app, "POST", "/api/request", &visitor, body.clone()).await;
        assert_eq!(status, 400);
    }
    let (_, _, start) = http_request(
        &app,
        "POST",
        "/api/auth/begin",
        &h,
        json!({"purpose":"approve","proposal_id":proposal["proposal_id"]}),
    )
    .await;
    let credential = auth
        .do_authentication(
            origin.clone(),
            serde_json::from_value(start["options"].clone()).unwrap(),
        )
        .unwrap();
    let (status, _, finished) = http_request(
        &app,
        "POST",
        "/api/auth/finish",
        &h,
        json!({"challenge_id":start["challenge_id"],"credential":credential}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(finished["state"], "committed");
    // The owner is told that a decided or unknown request no longer waits.
    for body in [open, missing] {
        let (status, _, _) = http_request(&app, "POST", "/api/request", &h, body).await;
        assert_eq!(status, 410);
    }
    let (_, _, dashboard) = http_request(&app, "POST", "/api/dashboard", &h, json!({})).await;
    assert_eq!(dashboard["rules"].as_array().unwrap().len(), 1);
}
/// The macOS installer sends this empty POST to see whether the login gate covers
/// enrollment. When the gate is missing, the service must refuse it unread.
#[tokio::test]
async fn an_empty_enrollment_post_is_refused_before_enrollment() {
    use tower::ServiceExt;
    let request = axum::http::Request::post("/api/enroll/begin")
        .header("host", "owner.signet.test")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("content-length", "0")
        .body(axum::body::Body::empty())
        .unwrap();
    let app = http::router(Fixture::new().service);
    assert_eq!(app.oneshot(request).await.unwrap().status(), 415);
}
#[tokio::test]
async fn http_transport_rejects_untrusted_origins_and_mcp_never_infers_approval() {
    let f = Fixture::new();
    let app = http::router(f.service);
    for path in ["/api/session", "/mcp", "/"] {
        assert_eq!(
            http_request(
                &app,
                "GET",
                path,
                &[("origin", "https://evil.example")],
                json!(null)
            )
            .await
            .0,
            403
        );
    }
    assert_eq!(
        http_request(
            &app,
            "GET",
            "/api/session",
            &[("sec-fetch-site", "cross-site")],
            json!(null)
        )
        .await
        .0,
        403
    );
    assert_eq!(
        http_request(&app, "GET", "/mcp", &[], json!(null)).await.0,
        405
    );
    let h = [("accept", "application/json, text/event-stream")];
    let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}});
    assert_eq!(
        http_request(&app, "POST", "/mcp", &[], init.clone())
            .await
            .0,
        400
    );
    assert_eq!(
        http_request(
            &app,
            "POST",
            "/mcp",
            &[("accept", h[0].1), ("mcp-protocol-version", "invalid")],
            init.clone()
        )
        .await
        .0,
        400
    );
    let (status, _, r) = http_request(&app, "POST", "/mcp", &h, init).await;
    assert_eq!(status, 200);
    assert_eq!(r["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(
        http_request(
            &app,
            "POST",
            "/mcp",
            &h,
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        )
        .await
        .0,
        202
    );
    let (_,_,r)=http_request(&app,"POST","/mcp",&h,json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"authority_request","arguments":{"approved":true}}})).await;
    assert_eq!(r["result"]["isError"], true);
    assert_eq!(
        http_request(
            &http::preview_router(),
            "POST",
            "/api/enroll/begin",
            &[],
            json!({})
        )
        .await
        .0,
        404
    );
}

#[test]
fn backup_registration_cannot_adopt_epoch_after_authorizing_key_revocation() {
    let mut f = Fixture::new();
    let mut first = authenticator();
    let credential = f.enroll(&mut first);
    // Model the precise cross-process interleaving after the assertion commits,
    // before registration() is called: another connection revokes the authorizer.
    let authorized_epoch = epoch(&f.service.authority.connection).unwrap();
    let mut other = Connection::open(f._dir.path().join("authority.sqlite")).unwrap();
    let tx = other
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    tx.execute(
        "UPDATE owner_credentials SET revoked=1 WHERE id=?1",
        [&credential],
    )
    .unwrap();
    bump_epoch(&tx).unwrap();
    tx.commit().unwrap();
    let challenge = f
        .service
        .registration(
            &f.sid,
            "Attacker backup".into(),
            Some((authorized_epoch, credential)),
        )
        .unwrap();
    let mut backup = authenticator();
    let response = backup
        .do_registration(
            f.origin(),
            serde_json::from_value(challenge["options"].clone()).unwrap(),
        )
        .unwrap();
    assert!(f
        .service
        .finish_registration(
            &f.sid,
            &f.csrf,
            challenge["challenge_id"].as_str().unwrap(),
            &response
        )
        .is_err());
    let count: u64 = other
        .query_row("SELECT COUNT(*) FROM owner_credentials", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1, "revoked proof must not create a new credential");
}

impl Fixture {
    /// A request for something that no other request asks for.
    fn external(&mut self) -> String {
        self.external_for(&id())
    }
    fn external_for(&mut self, request: &str) -> String {
        let body = "Review this action\n<literal> & terms";
        let proposal = self.propose(
            ApprovedAction::External {
                issuer: "local-agent".into(),
                request_digest: hash(request),
                document: hash(body),
            },
            BTreeMap::from([(hash(body), body.into())]),
        );
        proposal["proposal_id"].as_str().unwrap().into()
    }
}

#[test]
fn external_assertions_require_uv_for_both_decisions_and_expire() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    let proposal_id = f.external();
    let status = Command::ApprovalStatus {
        proposal_id: proposal_id.clone(),
    };
    let approve = OwnerIntent::Approve {
        proposal_id: proposal_id.clone(),
    };
    let decline = OwnerIntent::Reject { proposal_id };
    for intent in [approve.clone(), decline.clone()] {
        let start = f.begin(intent);
        let mut options: RequestChallengeResponse =
            serde_json::from_value(start["options"].clone()).unwrap();
        options.public_key.user_verification =
            serde_json::from_value(json!("discouraged")).unwrap();
        let response = auth.do_authentication(f.origin(), options).unwrap();
        assert!(f.finish(&start, &response).is_err());
        assert_eq!(f.call(status.clone())["state"], "pending");
    }
    let pending = f.begin(approve);
    f.authenticate(&mut auth, decline);
    let response = f.response(&mut auth, &pending);
    assert!(f.finish(&pending, &response).is_err());
    assert_eq!(
        f.call(status.clone())["state"],
        "pending",
        "it can be undone"
    );
    let connection = &f.service.authority.connection;
    connection
        .execute("UPDATE declines SET undo_until=0", [])
        .unwrap();
    let outcome = f.call(status);
    assert_eq!(outcome["state"], "rejected");
    assert!(outcome.get("approval").is_none());
    let proposal_id = f.external();
    let begin = f.begin(OwnerIntent::Approve {
        proposal_id: proposal_id.clone(),
    });
    f.service
        .authority
        .connection
        .execute(
            "UPDATE owner_proposals SET expires=?1 WHERE id=?2",
            params![now() - 1, proposal_id],
        )
        .unwrap();
    let response = f.response(&mut auth, &begin);
    assert!(f.finish(&begin, &response).is_err());
    assert_eq!(
        f.call(Command::ApprovalStatus { proposal_id })["state"],
        "expired"
    );
}

#[test]
fn external_decision_is_atomic_and_recoverable_after_restart() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    let proposal_id = f.external_for("exact action");
    let intent = OwnerIntent::Approve {
        proposal_id: proposal_id.clone(),
    };
    let status = Command::ApprovalStatus { proposal_id };
    let snapshot = f.call(Command::Snapshot);
    let fail = |f: &Fixture, step: &str| {
        let sql = format!(
            "CREATE TRIGGER fail_proof BEFORE {step} BEGIN SELECT RAISE(ABORT,'injected failure'); END;"
        );
        f.service.authority.connection.execute_batch(&sql).unwrap();
    };
    let mend = |f: &Fixture| {
        let connection = &f.service.authority.connection;
        connection.execute_batch("DROP TRIGGER fail_proof").unwrap();
    };
    let first = f.begin(intent.clone());
    fail(&f, "UPDATE OF state ON owner_proposals");
    let response = f.response(&mut auth, &first);
    assert!(f.finish(&first, &response).is_err());
    mend(&f);
    assert_eq!(f.call(status.clone())["state"], "pending");
    let race = f.begin(intent.clone());
    let start = f.begin(intent);
    let response = f.response(&mut auth, &start);
    let outcome = f.finish(&start, &response).unwrap();
    assert_eq!(outcome["kind"], "external");
    assert!(f.finish(&start, &response).is_err());
    let other = f.response(&mut auth, &race);
    assert!(f.finish(&race, &other).is_err());
    assert_eq!(snapshot, f.call(Command::Snapshot));
    // A collection that fails halfway spends nothing, and the agent can come again.
    fail(&f, "UPDATE OF state ON owner_proposals");
    let poll = f.agent_message(status.clone());
    assert!(f.service.agent_request(&poll).is_err());
    mend(&f);
    let kept =
        "SELECT (SELECT count(*) FROM owner_nonces)+(SELECT count(*) FROM external_approvals)";
    let db = &f.service.authority.connection;
    let kept: i64 = db.query_row(kept, [], |r| r.get(0)).unwrap();
    assert_eq!(kept, 0);
    let collected = f.call(status.clone());
    let db = &f.service.authority.connection;
    let counts:(i64,i64,i64)=db.query_row("SELECT (SELECT count(*) FROM owner_nonces),(SELECT count(*) FROM grants),(SELECT count(*) FROM approval_results)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert_eq!(counts, (1, 0, 0));
    let trust = f.service.authority.config.clone();
    let path = f._dir.path().join("authority.sqlite");
    drop(f.service);
    let mut reopened = Authority::open(&path, trust.clone()).unwrap();
    let mut poll = |command| {
        reopened.handle(&sign(
            &f.agent,
            CLIENT_DOMAIN,
            &Request {
                authority_id: trust.authority_id.clone(),
                client_key: public(&f.agent),
                nonce: id(),
                issued_at: now(),
                expires_at: now() + 120,
                command,
            },
        ))
    };
    let value = poll(status.clone()).unwrap();
    assert_eq!(value, collected);
    assert_eq!(value, poll(status).unwrap());
    assert_eq!(value["state"], "approved");
    assert!(value["grant_id"].is_null());
    let approval = serde_json::from_value(value["approval"].clone()).unwrap();
    let facts = verify_external_approval(
        &approval,
        &trust.owner_key,
        &trust.authority_id,
        &public(&f.agent),
        "local-agent",
        &hash("exact action"),
        now(),
    )
    .unwrap();
    assert_eq!(
        facts.policy_revision,
        snapshot["policy_revision"].as_u64().unwrap()
    );
    assert_eq!(
        facts.document,
        hash("Review this action\n<literal> & terms")
    );
    assert!(poll(Command::SubmitApproval { approval }).is_err());
}

/// Pins which limit each action uses. Both limits are 120 seconds today, so
/// this cannot detect a wrong choice until they differ; it guards the mapping
/// for when one of them changes.
#[test]
fn only_external_decisions_take_the_external_lifetime() {
    let message = SignedMessage {
        payload: String::new(),
        signature: String::new(),
    };
    let external = ApprovedAction::External {
        issuer: "issuer".into(),
        request_digest: hash("request"),
        document: hash("document"),
    };
    let purchase = ApprovedAction::Purchase { quote: message };
    let rule = ApprovedAction::RuleMutation {
        mutation: Mutation::Remove {
            rule_id: "rule".into(),
            expected_version: 1,
        },
    };
    assert_eq!(decision_lifetime(&external), EXTERNAL_DECISION_TTL);
    assert_eq!(decision_lifetime(&purchase), CHALLENGE_TTL);
    assert_eq!(decision_lifetime(&rule), CHALLENGE_TTL);
}

#[test]
fn no_agent_can_push_another_request_out_of_the_owner_inbox() {
    let mut f = Fixture::new();
    // A second registered agent, which will fill every queue it has.
    let noisy = SigningKey::generate(&mut UnwrapErr(SysRng));
    f.service.authority.config.agent_keys.push(public(&noisy));
    let mut auth = authenticator();
    f.enroll(&mut auth);
    f.authenticate(&mut auth, OwnerIntent::Login);
    let quiet = [
        f.rule()["proposal_id"].clone(),
        f.purchase().0["proposal_id"].clone(),
        json!(f.external()),
    ];
    let quiet_agent = std::mem::replace(&mut f.agent, noisy);
    for _ in 0..32 {
        f.external();
        f.rule();
    }
    f.agent = quiet_agent;
    // The first agent's own external requests must not hide its other kinds either.
    for _ in 0..31 {
        f.external();
    }
    let dashboard = f.service.dashboard(&f.sid, &f.csrf).unwrap();
    let ids = |page: &Value| -> Vec<Value> {
        let requests = page["requests"].as_array().unwrap();
        requests.iter().map(|r| r["proposal_id"].clone()).collect()
    };
    let shown = ids(&dashboard);
    // Two agents have four queues, and the newest of each one comes first.
    let first: Vec<_> = dashboard["requests"].as_array().unwrap()[..4]
        .iter()
        .map(|r| (r["client_key"].clone(), r["review"]["kind"] == "external"))
        .collect();
    assert_eq!(
        first.iter().collect::<std::collections::HashSet<_>>().len(),
        4
    );
    let total = quiet.len() + 64 + 31;
    assert_eq!(dashboard["waiting"], total);
    assert!(dashboard["next"].is_null());
    for id in &quiet {
        assert!(shown.contains(id), "a waiting request is hidden");
    }
    assert_eq!(shown.len(), total);
}

#[test]
fn a_full_inbox_opens_with_one_page_of_short_summaries() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    f.authenticate(&mut auth, OwnerIntent::Login);
    let newest = f.external();
    // Copy it with the longest accepted text for every agent at every limit.
    f.service
        .authority
        .connection
        .execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<4095)
             INSERT INTO owner_proposals(id,client,revision,expires,topic,action,review)
             SELECT printf('%064x',i),printf('%064x',i%64),revision,expires,topic,action,
                    json_set(review,'$.document',replace(hex(zeroblob(4096)),'0','x'))
             FROM owner_proposals,n WHERE id=?1",
            [&newest],
        )
        .unwrap();
    let dashboard = f.service.dashboard(&f.sid, &f.csrf).unwrap();
    assert_eq!(dashboard["waiting"], 4096);
    let requests = dashboard["requests"].as_array().unwrap();
    assert_eq!(requests.len() as u64, inbox::INBOX_PAGE);
    let agents: std::collections::HashSet<_> = requests.iter().map(|r| &r["client_key"]).collect();
    assert_eq!(agents.len(), 65, "every agent is on the first page");
    assert!(dashboard.to_string().len() < 100_000);
    assert!(!dashboard.to_string().contains("<literal>"));

    // An expired request and one from an older policy are never listed.
    for (dead, change) in [("expires", "expires=0"), ("policy", "revision=revision-1")] {
        let connection = &f.service.authority.connection;
        connection
            .execute(
                "INSERT INTO owner_proposals(id,client,revision,expires,topic,action,review)
                 SELECT ?1,client,revision,expires,topic,action,review FROM owner_proposals WHERE id=?2",
                [dead, &newest],
            )
            .unwrap();
        connection
            .execute(
                &format!("UPDATE owner_proposals SET {change} WHERE id=?1"),
                [dead],
            )
            .unwrap();
    }
    let page = f.service.requests(&f.sid, &f.csrf, i64::MAX).unwrap();
    assert_eq!(page["waiting"], 4096);
    assert!(!page.to_string().contains("\"expires\""));
    assert!(!page.to_string().contains("\"policy\""));

    // Read on while the queue changes: after every page, a request already
    // listed ends. Every request that still waits must turn up.
    let id_of = |r: &Value| r["proposal_id"].as_str().unwrap().to_owned();
    let mut shown: std::collections::HashSet<_> = requests.iter().map(id_of).collect();
    let mut ended = std::collections::HashSet::new();
    let mut next = dashboard["next"].clone();
    let mut pages = 0;
    while let Some(before) = next.as_i64() {
        let gone = shown
            .iter()
            .find(|id| !ended.contains(*id))
            .unwrap()
            .clone();
        f.service
            .authority
            .connection
            .execute(
                "UPDATE owner_proposals SET state='rejected' WHERE id=?1",
                [&gone],
            )
            .unwrap();
        ended.insert(gone);
        let page = f.service.requests(&f.sid, &f.csrf, before).unwrap();
        assert_eq!(page["waiting"], 4096 - ended.len());
        assert!(page.to_string().len() < 100_000);
        shown.extend(page["requests"].as_array().unwrap().iter().map(id_of));
        next = page["next"].clone();
        pages += 1;
        assert!(pages <= 32, "paging must end");
    }
    assert_eq!(shown.len(), 4096, "a waiting request was skipped");
}

#[test]
fn each_kind_of_request_is_listed_with_only_the_fields_the_inbox_shows() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    f.authenticate(&mut auth, OwnerIntent::Login);
    let external = f.external();
    let purchase = f.purchase().0;
    let rule = f.rule();
    let limit = f.propose(
        ApprovedAction::RuleMutation {
            mutation: Mutation::Add {
                rule_id: id(),
                rule: Rule::SpendLimit {
                    merchant: "amazon.com".into(),
                    currency: "USD".into(),
                    max_total_minor: 5000,
                    requirements_digest: hash("Household essentials."),
                },
            },
        },
        BTreeMap::from([(
            hash("Household essentials."),
            "Household essentials.".into(),
        )]),
    );
    let external = f.service.request(&f.sid, &f.csrf, &external).unwrap();
    let title = |full: &Value| full["review"]["title"].clone();
    let expected: Vec<Value> = [
        (
            &limit,
            json!({"kind":"rule_add","title":title(&limit),"rule_id":limit["review"]["rule_id"],
                "after":{"kind":"spend_limit","merchant":"amazon.com","currency":"USD",
                    "total_minor":"5000"}}),
        ),
        (
            &rule,
            json!({"kind":"rule_add","title":title(&rule),"rule_id":rule["review"]["rule_id"],
                "after":{"kind":"require_confirmation",
                    "category":rule["review"]["after"]["category"]}}),
        ),
        (
            &purchase,
            json!({"kind":"purchase","title":title(&purchase),
                "purchase":{"merchant":"amazon.com","currency":"USD","total_minor":"7500"}}),
        ),
        (
            &external,
            json!({"kind":"external","title":title(&external),"issuer":"local-agent",
                "request_digest":external["review"]["request_digest"]}),
        ),
    ]
    .into_iter()
    .map(|(full, review)| {
        json!({"proposal_id":full["proposal_id"],"client_key":public(&f.agent),
            "agent_label":"Personal agent","expires_at":full["expires_at"],"review":review})
    })
    .collect();
    let page = f.service.requests(&f.sid, &f.csrf, i64::MAX).unwrap();
    assert_eq!(page["requests"], json!(expected));
    assert!(expected.iter().all(|r| r["review"]["title"].is_string()));
}

#[test]
fn only_the_signed_in_owner_opens_one_waiting_request_in_full() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    f.authenticate(&mut auth, OwnerIntent::Login);
    let external = f.external();
    let rule = f.rule()["proposal_id"].as_str().unwrap().to_owned();
    let (sid, csrf) = (f.sid.clone(), f.csrf.clone());
    let (visitor, session) = f.service.session(None).unwrap();
    let visitor_csrf = session["csrf"].as_str().unwrap().to_owned();
    for (sid, csrf) in [(&visitor, &visitor_csrf), (&sid, &visitor_csrf)] {
        assert!(f.service.request(sid, csrf, &external).is_err());
        assert!(f.service.requests(sid, csrf, 1).is_err());
    }
    let opened = f.service.request(&sid, &csrf, &external).unwrap();
    assert_eq!(
        opened["review"]["document"],
        "Review this action\n<literal> & terms"
    );
    assert_eq!(opened["agent_label"], "Personal agent");
    assert!(opened.get("action").is_none());
    // The ceremony shows the same review the owner opened.
    let start = f.begin(OwnerIntent::Approve {
        proposal_id: external.clone(),
    });
    assert_eq!(start["review"], opened["review"]);
    assert!(f.service.request(&sid, &csrf, &id()).is_err());
    f.authenticate(
        &mut auth,
        OwnerIntent::Reject {
            proposal_id: external.clone(),
        },
    );
    assert!(f.service.request(&sid, &csrf, &external).is_err());
    f.authenticate(
        &mut auth,
        OwnerIntent::Approve {
            proposal_id: rule.clone(),
        },
    );
    assert!(f.service.request(&sid, &csrf, &rule).is_err());
}

#[test]
fn approval_status_names_the_kind_of_proposal() {
    let mut f = Fixture::new();
    let rule = f.rule()["proposal_id"].clone();
    let purchase = f.purchase().0["proposal_id"].clone();
    let external = json!(f.external());
    for (id, kind) in [
        (rule, "rule_mutation"),
        (purchase, "purchase"),
        (external, "external"),
    ] {
        let status = f.call(Command::ApprovalStatus {
            proposal_id: id.as_str().unwrap().into(),
        });
        assert_eq!(status["kind"], kind);
        assert_eq!(status["state"], "pending");
    }
}
