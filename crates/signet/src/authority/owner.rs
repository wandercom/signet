//! Isolated owner approval boundary. WebAuthn state never leaves this process.
//! The injected owner signer is inaccessible to agent/browser request parameters.
use super::*;
use sha2::{Digest, Sha256};
use signet_core::Signer;
use std::collections::{BTreeMap, HashMap};
use subtle::ConstantTimeEq;
use webauthn_rs::prelude::*;

pub mod api;
pub mod cloud_kms;
pub mod file_signer;
pub mod http;
pub mod native;
#[cfg(test)]
mod tests;
const CHALLENGE_TTL: i64 = 120;
const SESSION_TTL: i64 = 900;

/// The longest an owner decision for this action may stay valid once signed.
/// Only external decisions carry the external verifier's limit; purchase and rule
/// approvals keep the owner ceremony's own limit.
fn decision_lifetime(action: &ApprovedAction) -> i64 {
    match action {
        // A pass has its own end, and is signed as one.
        ApprovedAction::External { .. } | ApprovedAction::Pass { .. } => EXTERNAL_DECISION_TTL,
        ApprovedAction::Purchase { .. } | ApprovedAction::RuleMutation { .. } => CHALLENGE_TTL,
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OwnerConfig {
    pub rp_id: String,
    pub origin: String,
    pub user_id: uuid::Uuid,
    pub display_name: String,
    pub agent_labels: BTreeMap<String, String>,
    /// Operator-delivered, one-time enrollment invitation. Never a recovery bypass.
    pub enrollment_token_hash: String,
    pub enrollment_expires_at: i64,
}
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "purpose", rename_all = "snake_case", deny_unknown_fields)]
pub enum OwnerIntent {
    ManageRings {
        expected_revision: u64,
        action: super::rings::Management,
    },
    Login,
    Approve {
        proposal_id: String,
    },
    Reject {
        proposal_id: String,
    },
    /// Decline the requests that the owner picked, with one passkey check.
    RejectSelected {
        proposal_ids: Vec<String>,
    },
    /// Decline everything on the list, or everything from one agent, up to the newest
    /// request that the page had counted. `list` is the name of the list that it counted.
    /// With a topic, only the requests about that.
    RejectWaiting {
        client_key: Option<String>,
        topic: Option<String>,
        through: i64,
        list: String,
    },
    /// Decline one waiting request, and every later one that is the same in what it would
    /// do, or that comes from the same agent about the same topic.
    RejectAlways {
        proposal_id: String,
        /// Only the exact request, until anything in it changes.
        exact: bool,
        /// How long. Without it, until the owner removes it.
        days: Option<u16>,
    },
    /// Let an agent ask again for what was declined every time.
    AcceptAgain {
        id: i64,
    },
    /// Set how long requests about one topic can wait, or all those without a wait of
    /// their own. Without `seconds`, that goes back to the usual one.
    SetWait {
        topic: Option<String>,
        seconds: Option<i64>,
    },
    /// Put a rule back as it was before the changes that still wait to count in full: from
    /// the `version` that the owner sees now, `to` the one shown as the rule from before.
    PutRuleBack {
        rule_id: String,
        version: u64,
        to: u64,
    },
    /// Set how long a change of a rule waits before it allows more.
    SetRuleDelay {
        seconds: i64,
    },
    ResumeRequests,
    UnmuteAgent {
        client_key: String,
    },
    UnblockAgent {
        client_key: String,
    },
    /// Let one declined request, or all of them, be asked again.
    ForgetDeclined {
        proposal_id: Option<String>,
    },
    AddPasskey {
        label: String,
    },
    RevokePasskey {
        credential_id: String,
    },
}
/// What a signed-in owner can do without another passkey check. Each one only takes
/// something away from an agent, or puts a declined request back to waiting.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "control", rename_all = "snake_case", deny_unknown_fields)]
pub enum OwnerControl {
    StopRequests,
    MuteAgent { client_key: String, seconds: i64 },
    BlockAgent { client_key: String },
    UndoDecline { batch: String },
    TakeBack { proposal_id: String },
    WithdrawPass { proposal_id: String },
}
/// Requests picked by hand for one decline. Declining a whole agent has no such limit.
const SELECTED_LIMIT: usize = 500;
/// The longest that a rule to decline can have an end. After that, it is one without.
const REFUSAL_DAYS: u16 = 365;
struct Session {
    csrf: String,
    expires: i64,
    authenticated_epoch: Option<u64>,
}
enum Ceremony {
    Register {
        state: PasskeyRegistration,
        label: String,
        bootstrap: bool,
        authorized_by: Option<String>,
    },
    Authenticate {
        state: PasskeyAuthentication,
        intent: OwnerIntent,
        revision: u64,
        proposal_digest: Option<String>,
        /// The exact requests that this passkey check declines.
        declines: Vec<String>,
    },
}
struct Pending {
    session: String,
    expires: i64,
    epoch: u64,
    ceremony: Ceremony,
}
pub struct OwnerService {
    authority: Authority,
    signer: Box<dyn Signer>,
    config: OwnerConfig,
    webauthn: Webauthn,
    sessions: HashMap<String, Session>,
    pending: HashMap<String, Pending>,
    /// The signed list of withdrawn passes, so that a stranger who asks for it again and
    /// again doesn't make the signer work.
    withdrawn: Option<(WithdrawnPasses, SignedMessage)>,
}
/// How long the same signed list is given out while nothing in it changes.
const LIST_AGE: i64 = 30;
fn webauthn_error(_: WebauthnError) -> AuthorityError {
    AuthorityError::Rejected("passkey verification failed")
}
fn credential_id(value: &CredentialID) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}
fn owner_meta(conn: &Connection, key: &str) -> Result<String> {
    Ok(
        conn.query_row("SELECT value FROM owner_meta WHERE key=?1", [key], |r| {
            r.get(0)
        })?,
    )
}
fn epoch(conn: &Connection) -> Result<u64> {
    owner_meta(conn, "epoch")?
        .parse()
        .map_err(|_| AuthorityError::Rejected("invalid owner epoch"))
}
fn now() -> i64 {
    chrono::Utc::now().timestamp()
}
fn valid_label(value: &str) -> bool {
    text(value) && value.len() <= 60
}
fn check_origin(rp_id: &str, origin: &str) -> Result<Url> {
    let parsed =
        Url::parse(origin).map_err(|_| AuthorityError::Rejected("invalid owner origin"))?;
    if parsed.origin().ascii_serialization() != origin
        || parsed.username() != ""
        || parsed.password().is_some()
        || !(parsed.scheme() == "https"
            || (parsed.scheme() == "http"
                && parsed.host_str() == Some("localhost")
                && rp_id == "localhost"))
    {
        return reject("exact HTTPS origin required; HTTP allowed only for localhost development");
    }
    Ok(parsed)
}
/// Checks the operator-chosen owner settings that do not depend on keys or storage,
/// using the same rules as [`OwnerService::open`], so callers can refuse them before
/// creating any files.
pub fn validate_settings<'a>(
    rp_id: &str,
    origin: &str,
    display_name: &str,
    agent_labels: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    if !valid_label(display_name) || agent_labels.into_iter().any(|name| !valid_label(name)) {
        return reject("owner configuration or signer mismatch");
    }
    let parsed = check_origin(rp_id, origin)?;
    WebauthnBuilder::new(rp_id, &parsed).map_err(webauthn_error)?;
    Ok(())
}
fn bump_epoch(tx: &Transaction<'_>) -> Result<u64> {
    let next = epoch(tx)?
        .checked_add(1)
        .ok_or(AuthorityError::Rejected("owner epoch overflow"))?;
    tx.execute(
        "UPDATE owner_meta SET value=?1 WHERE key='epoch'",
        [next.to_string()],
    )?;
    let revision = revision(tx)?
        .checked_add(1)
        .filter(|r| *r <= i64::MAX as u64)
        .ok_or(AuthorityError::Rejected("revision overflow"))?;
    tx.execute(
        "UPDATE meta SET value=?1 WHERE key='revision'",
        [revision.to_string()],
    )?;
    Ok(next)
}
fn active_passkeys(conn: &Connection) -> Result<Vec<Passkey>> {
    let mut stmt =
        conn.prepare("SELECT passkey FROM owner_credentials WHERE revoked=0 ORDER BY id")?;
    let values = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    values
        .into_iter()
        .map(|v| serde_json::from_str(&v).map_err(Into::into))
        .collect()
}
/// Why a request can't be opened: it never waited here, or it no longer does.
const UNKNOWN: &str = "unknown proposal";
const NOT_WAITING: &str = "proposal expired, changed, or already handled";
const DECLINE_EFFECT: &str =
    "Each agent gets a no. You can undo this for a moment. Nothing is approved.";
/// A decline that found nothing left to decline changed nothing, so it fails.
fn declined(outcome: Option<Value>) -> Result<Value> {
    outcome.ok_or(AuthorityError::Rejected(NOT_WAITING))
}
fn proposal(conn: &Connection, id: &str) -> Result<Value> {
    let row: Option<(String, u64, i64, String, String, String)> = conn
        .query_row(
            "SELECT client,revision,expires,action,review,state FROM owner_proposals WHERE id=?1",
            [id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional()?;
    let (client, revision, expires, action, review, state) =
        row.ok_or(AuthorityError::Rejected(UNKNOWN))?;
    Ok(
        json!({"proposal_id":id,"client_key":client,"policy_revision":revision,"expires_at":expires,"action":serde_json::from_str::<Value>(&action)?,"review":serde_json::from_str::<Value>(&review)?,"state":state}),
    )
}
/// The owner's own name for a registered agent.
fn agent_label<'a>(config: &'a OwnerConfig, client: &str) -> &'a str {
    config
        .agent_labels
        .get(client)
        .map_or("Connected agent", String::as_str)
}
/// Add the owner's name for the agent that `entry` is about.
fn name_agent(entry: &mut Value, config: &OwnerConfig) {
    let label = agent_label(config, entry["client_key"].as_str().unwrap_or_default());
    entry["agent_label"] = json!(label);
}
/// One page of the inbox list, with the owner's names for the agents.
fn named_page(
    conn: &Connection,
    config: &OwnerConfig,
    rev: u64,
    now: i64,
    before: Option<i64>,
) -> Result<Value> {
    let mut page = inbox::page(conn, rev, now, before)?;
    for request in page["requests"].as_array_mut().into_iter().flatten() {
        name_agent(request, config);
    }
    Ok(page)
}
/// The owner's controls name an agent by its key, and only a registered one.
fn registered<'a>(config: &'a AuthorityConfig, client: &str) -> Result<&'a str> {
    config
        .agent_keys
        .iter()
        .find(|key| *key == client)
        .map(String::as_str)
        .ok_or(AuthorityError::Rejected("unregistered client"))
}
/// Add the owner's name for the agent and drop the machine-readable action.
fn labeled(mut request: Value, config: &OwnerConfig) -> Value {
    name_agent(&mut request, config);
    if let Some(fields) = request.as_object_mut() {
        fields.remove("action");
    }
    request
}
fn proposal_digest(value: &Value) -> String {
    hex::encode(Sha256::digest(value.to_string().as_bytes()))
}
fn live_proposal(conn: &Connection, id: &str, rev: u64, time: i64) -> Result<Value> {
    let value = proposal(conn, id)?;
    if value["state"] != "pending"
        || value["expires_at"].as_i64().unwrap_or(0) <= time
        || value["policy_revision"] != rev
    {
        return reject(NOT_WAITING);
    }
    Ok(value)
}

/// The owner's decision, signed in the exact form that the authority checks.
struct Decision {
    claims: OwnerApproval,
    signed: SignedMessage,
}
fn decide(
    signer: &dyn Signer,
    config: &AuthorityConfig,
    client: &str,
    action: ApprovedAction,
    until: i64,
    rev: u64,
) -> Result<Decision> {
    // One clock read: expiry is measured from the exact signed issuance time.
    let issued_at = now();
    let claims = OwnerApproval {
        authority_id: config.authority_id.clone(),
        client_key: client.into(),
        nonce: id(),
        issued_at,
        expires_at: until.min(issued_at + decision_lifetime(&action)),
        policy_revision: rev,
        action,
    };
    let bytes = serde_json::to_vec(&claims)?;
    let signature = signer
        .sign_ed25519(&signing_bytes(OWNER_DOMAIN, &bytes))
        .map_err(|_| AuthorityError::Rejected("isolated owner signer unavailable"))?;
    let signed = SignedMessage {
        payload: URL_SAFE_NO_PAD.encode(&bytes),
        signature: hex::encode(signature),
    };
    Ok(Decision { claims, signed })
}

/// The rule in words that the owner can read, where its exact text is still there.
fn rule_for_review(tx: &Transaction<'_>, rule: &Rule) -> Result<Option<Value>> {
    let documents = proposals::saved_documents(tx, rule)?;
    Ok(proposals::rule_review(tx, rule, &documents).ok())
}

/// Operator only: pin one more agent, under the owner's name for it, to an existing owner
/// database. The same agent under the same name changes nothing. `prepare` gets the new
/// configurations before anything is saved, and an error from it saves nothing. A service
/// that is running keeps its old configuration, and refuses the new agent, until it restarts.
pub fn add_agent(
    database: &Path,
    client_key: &str,
    label: &str,
    prepare: impl FnOnce(&AuthorityConfig, &OwnerConfig) -> Result<()>,
) -> Result<()> {
    check_parent(database)?;
    let mut connection = connect(database)?;
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (mut trust, mut config) = pinned(&tx)?;
    if !valid_label(label) {
        return reject("invalid agent name");
    }
    if config.agent_labels.get(client_key).map(String::as_str) != Some(label) {
        if config.agent_labels.values().any(|name| name == label) {
            return reject("another agent has this name");
        }
        trust.agent_keys.push(client_key.into());
        trust.validate()?;
        config.agent_labels.insert(client_key.into(), label.into());
        for (table, value) in [
            ("meta", serde_json::to_string(&trust)?),
            ("owner_meta", serde_json::to_string(&config)?),
        ] {
            let sql = format!("UPDATE {table} SET value=?1 WHERE key='config'");
            tx.execute(&sql, [value])?;
        }
        let added = json!({"client_key":client_key,"agent_label":label});
        audit(&tx, "agent_added", &added, now())?;
    }
    prepare(&trust, &config)?;
    tx.commit()?;
    Ok(())
}

/// Read what the store holds, and use it while no other process can write to the store.
pub fn with_configuration(
    database: &Path,
    publish: impl FnOnce(&AuthorityConfig, &OwnerConfig) -> Result<()>,
) -> Result<()> {
    check_parent(database)?;
    let mut connection = connect(database)?;
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (trust, config) = pinned(&tx)?;
    publish(&trust, &config)?;
    tx.commit()?;
    Ok(())
}

fn pinned(tx: &rusqlite::Transaction<'_>) -> Result<(AuthorityConfig, OwnerConfig)> {
    let value = |table: &str| -> Result<String> {
        let sql = format!("SELECT value FROM {table} WHERE key='config'");
        Ok(tx.query_row(&sql, [], |r| r.get(0))?)
    };
    Ok((
        serde_json::from_str(&value("meta")?)?,
        serde_json::from_str(&value("owner_meta")?)?,
    ))
}

impl OwnerService {
    /// Operator-only construction. Config and signer public key are pinned to the protected store.
    pub fn open(
        mut authority: Authority,
        signer: Box<dyn Signer>,
        config: OwnerConfig,
    ) -> Result<Self> {
        if hex::encode(signer.public_key_ed25519()) != authority.config.owner_key
            || !valid_label(&config.display_name)
            || !digest(&config.enrollment_token_hash)
            || config
                .agent_labels
                .iter()
                .any(|(key, name)| !authority.config.agent_keys.contains(key) || !valid_label(name))
        {
            return reject("owner configuration or signer mismatch");
        }
        let origin = check_origin(&config.rp_id, &config.origin)?;
        let webauthn = WebauthnBuilder::new(&config.rp_id, &origin)
            .map_err(webauthn_error)?
            .rp_name("Signet")
            .allow_subdomains(false)
            .allow_any_port(false)
            .timeout(Duration::from_secs(CHALLENGE_TTL as u64))
            .build()
            .map_err(webauthn_error)?;
        let tx = authority
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS owner_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS owner_credentials(id TEXT PRIMARY KEY,passkey TEXT NOT NULL,label TEXT NOT NULL,counter INTEGER NOT NULL DEFAULT 0,revoked INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL,last_used INTEGER);")?;
        let saved: Option<String> = tx
            .query_row("SELECT value FROM owner_meta WHERE key='config'", [], |r| {
                r.get(0)
            })
            .optional()?;
        let encoded = serde_json::to_string(&config)?;
        if let Some(saved) = saved {
            if saved != encoded {
                return reject("owner relying-party configuration is pinned");
            }
        } else {
            if config.enrollment_expires_at <= now() || config.enrollment_expires_at > now() + 900 {
                return reject("initial enrollment invitation must expire within 15 minutes");
            }
            tx.execute(
                "INSERT INTO owner_meta VALUES ('config',?1),('epoch','0'),('initialized','0')",
                [encoded],
            )?;
        }
        tx.commit()?;
        Ok(Self {
            authority,
            signer,
            config,
            webauthn,
            sessions: HashMap::new(),
            pending: HashMap::new(),
            withdrawn: None,
        })
    }
    pub fn origin(&self) -> &str {
        &self.config.origin
    }
    pub fn agent_request(&mut self, message: &SignedMessage) -> Result<Value> {
        let value = self.authority.handle(message)?;
        let (request, _): (Request, _) = decode(message)?;
        match request.command {
            Command::ApprovalStatus { proposal_id } if value["collected"] == false => {
                self.collect(&proposal_id, &request.client_key)
            }
            _ => Ok(value),
        }
    }
    /// Signs what the owner approved, now that the agent is here to use it. The time to use
    /// it starts here, so an agent that comes back after an hour has as long as one that
    /// waited. Asking again gets the same answer and no more time.
    fn collect(&mut self, proposal_id: &str, client: &str) -> Result<Value> {
        let config = &self.authority.config;
        let tx = self
            .authority
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rev = revision(&tx)?;
        let time = now();
        let found: Option<(String, i64)> = tx
            .query_row(
                "SELECT action,expires FROM owner_proposals
                 WHERE id=?1 AND client=?2 AND state='allowed' AND expires>?3 AND revision=?4",
                params![proposal_id, client, time, rev],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((action, until)) = found {
            let action = serde_json::from_str(&action)?;
            if let ApprovedAction::Pass { pass } = &action {
                let signed = pass::mint(&*self.signer, proposal_id, pass)?;
                pass::issued(&tx, proposal_id, client, pass, &signed, time)?;
                tx.execute(
                    "UPDATE owner_proposals SET state='approved' WHERE id=?1",
                    [proposal_id],
                )?;
                let issued = json!({"proposal_id":proposal_id,"pass":signed});
                audit(&tx, "owner_pass_collected", &issued, time)?;
                let value = proposals::status(&tx, proposal_id, client, rev, now())?;
                tx.commit()?;
                return Ok(value);
            }
            let approval = decide(&*self.signer, config, client, action, until, rev)?;
            let grant = if let ApprovedAction::External {
                issuer,
                request_digest,
                ..
            } = &approval.claims.action
            {
                let facts = verify_external_approval(
                    &approval.signed,
                    &config.owner_key,
                    &config.authority_id,
                    client,
                    issuer,
                    request_digest,
                    now(),
                )?;
                spend_owner_nonce(&tx, &facts.nonce)?;
                tx.execute(
                    "INSERT INTO external_approvals(proposal_id,signed) VALUES (?1,?2)",
                    params![proposal_id, serde_json::to_string(&approval.signed)?],
                )?;
                None
            } else {
                let issued = submit_owner_grant(&tx, config, client, &approval.signed, rev, now())?;
                issued["grant_id"].as_str().map(str::to_owned)
            };
            tx.execute(
                "UPDATE owner_proposals SET state='approved',grant_id=?1 WHERE id=?2",
                params![grant, proposal_id],
            )?;
            audit(
                &tx,
                "owner_approval_collected",
                &json!({"proposal_id":proposal_id,"approval":approval.signed}),
                time,
            )?;
        }
        let value = proposals::status(&tx, proposal_id, client, rev, now())?;
        tx.commit()?;
        Ok(value)
    }
    /// The signed list of the passes that the owner took back. It holds random names and
    /// nothing about them, so anyone may read it: a checker has no key that Signet knows.
    pub fn withdrawn_passes(&mut self) -> Result<Value> {
        let config = &self.authority.config;
        let list = pass::withdrawn(&self.authority.connection, &config.authority_id, now())?;
        if let Some((last, signed)) = &self.withdrawn {
            let age = list.issued_at - last.issued_at;
            if last.passes == list.passes && (0..LIST_AGE).contains(&age) {
                return Ok(serde_json::to_value(signed)?);
            }
        }
        let bytes = serde_json::to_vec(&list)?;
        let signature = self
            .signer
            .sign_ed25519(&signing_bytes(WITHDRAWN_DOMAIN, &bytes))
            .map_err(|_| AuthorityError::Rejected("isolated owner signer unavailable"))?;
        let signed = SignedMessage {
            payload: URL_SAFE_NO_PAD.encode(&bytes),
            signature: hex::encode(signature),
        };
        let value = serde_json::to_value(&signed)?;
        self.withdrawn = Some((list, signed));
        Ok(value)
    }
    fn cleanup(&mut self) {
        let time = now();
        self.sessions.retain(|_, v| v.expires > time);
        self.pending.retain(|_, v| v.expires > time);
    }
    /// Session cookies authenticate nothing until a completed passkey assertion.
    pub fn session(&mut self, existing: Option<&str>) -> Result<(String, Value)> {
        self.cleanup();
        let sid = existing
            .filter(|id| self.sessions.contains_key(*id))
            .map(str::to_owned)
            .unwrap_or_else(id);
        if !self.sessions.contains_key(&sid) {
            if self.sessions.len() >= 256 {
                return reject("session capacity reached");
            }
            self.sessions.insert(
                sid.clone(),
                Session {
                    csrf: id(),
                    expires: now() + SESSION_TTL,
                    authenticated_epoch: None,
                },
            );
        }
        let epoch = epoch(&self.authority.connection)?;
        let session = &self.sessions[&sid];
        let authenticated = session.authenticated_epoch == Some(epoch);
        Ok((
            sid.clone(),
            json!({"csrf":session.csrf,"authenticated":authenticated,"enrolled":owner_meta(&self.authority.connection,"initialized")?=="1","display_name":if authenticated{Some(&self.config.display_name)}else{None}}),
        ))
    }
    pub fn check_session(&self, sid: &str, csrf: &str, authenticated: bool) -> Result<()> {
        let session = self
            .sessions
            .get(sid)
            .ok_or(AuthorityError::Rejected("session expired"))?;
        if session.expires <= now() || !bool::from(session.csrf.as_bytes().ct_eq(csrf.as_bytes())) {
            return reject("invalid session or CSRF token");
        }
        if authenticated && session.authenticated_epoch != Some(epoch(&self.authority.connection)?)
        {
            return reject("sign in with your passkey");
        }
        Ok(())
    }
    pub fn logout(&mut self, sid: &str, csrf: &str) -> Result<Value> {
        self.check_session(sid, csrf, false)?;
        self.sessions.remove(sid);
        self.pending.retain(|_, p| p.session != sid);
        Ok(json!({"signed_out":true}))
    }
    fn put_pending(
        &mut self,
        sid: &str,
        epoch: u64,
        expires: i64,
        ceremony: Ceremony,
    ) -> Result<String> {
        self.cleanup();
        if self.pending.len() >= 256
            || self.pending.values().filter(|p| p.session == sid).count() >= 4
        {
            return reject("too many active passkey prompts");
        }
        let id = id();
        self.pending.insert(
            id.clone(),
            Pending {
                session: sid.to_owned(),
                expires,
                epoch,
                ceremony,
            },
        );
        Ok(id)
    }
    fn take_pending(&mut self, sid: &str, challenge: &str) -> Result<Pending> {
        let pending = self.pending.get(challenge).ok_or(AuthorityError::Rejected(
            "passkey challenge expired or already used",
        ))?;
        if pending.session != sid {
            return reject("passkey challenge belongs to another session");
        }
        let pending = self
            .pending
            .remove(challenge)
            .ok_or(AuthorityError::Rejected("challenge unavailable"))?;
        if pending.expires <= now() || pending.epoch != epoch(&self.authority.connection)? {
            return reject("passkey challenge expired or revoked");
        }
        Ok(pending)
    }
    fn registration(
        &mut self,
        sid: &str,
        label: String,
        authorization: Option<(u64, String)>,
    ) -> Result<Value> {
        let (authorized_epoch, authorized_by) = match authorization {
            Some((epoch, credential)) => (epoch, Some(credential)),
            None => (epoch(&self.authority.connection)?, None),
        };
        let bootstrap = authorized_by.is_none();
        let credentials = active_passkeys(&self.authority.connection)?;
        if !valid_label(&label) || credentials.len() >= 8 {
            return reject("valid passkey name and fewer than eight keys required");
        }
        let exclude = credentials.iter().map(|c| c.cred_id().clone()).collect();
        let (options, state) = self
            .webauthn
            .start_passkey_registration(
                self.config.user_id,
                &self.config.display_name,
                &self.config.display_name,
                Some(exclude),
            )
            .map_err(webauthn_error)?;
        let challenge_id = self.put_pending(
            sid,
            authorized_epoch,
            now() + CHALLENGE_TTL,
            Ceremony::Register {
                state,
                label,
                bootstrap,
                authorized_by,
            },
        )?;
        Ok(
            json!({"challenge_id":challenge_id,"options":options,"expires_at":now()+CHALLENGE_TTL,"ceremony":"registration"}),
        )
    }
    pub fn begin_enrollment(
        &mut self,
        sid: &str,
        csrf: &str,
        token: &str,
        label: String,
    ) -> Result<Value> {
        self.check_session(sid, csrf, false)?;
        let hash = hex::encode(Sha256::digest(token.as_bytes()));
        if owner_meta(&self.authority.connection, "initialized")? != "0"
            || self.config.enrollment_expires_at <= now()
            || !bool::from(
                hash.as_bytes()
                    .ct_eq(self.config.enrollment_token_hash.as_bytes()),
            )
        {
            return reject("enrollment invitation invalid, expired or already used");
        }
        self.registration(sid, label, None)
    }
    pub fn finish_registration(
        &mut self,
        sid: &str,
        csrf: &str,
        challenge_id: &str,
        response: &RegisterPublicKeyCredential,
    ) -> Result<Value> {
        self.check_session(sid, csrf, false)?;
        let pending = self.take_pending(sid, challenge_id)?;
        let Ceremony::Register {
            state,
            label,
            bootstrap,
            authorized_by,
        } = pending.ceremony
        else {
            return reject("wrong passkey ceremony");
        };
        let passkey = self
            .webauthn
            .finish_passkey_registration(response, &state)
            .map_err(webauthn_error)?;
        let tx = self
            .authority
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if epoch(&tx)? != pending.epoch
            || (bootstrap
                && (owner_meta(&tx, "initialized")? != "0"
                    || self.config.enrollment_expires_at <= now()))
        {
            return reject("enrollment changed or expired");
        }
        if let Some(credential) = authorized_by {
            if tx
                .query_row(
                    "SELECT 1 FROM owner_credentials WHERE id=?1 AND revoked=0",
                    [&credential],
                    |_| Ok(()),
                )
                .optional()?
                .is_none()
            {
                return reject("enrollment authorizing passkey revoked");
            }
        }
        let count: u64 = tx.query_row(
            "SELECT COUNT(*) FROM owner_credentials WHERE revoked=0",
            [],
            |r| r.get(0),
        )?;
        if count >= 8 || (!bootstrap && count == 0) {
            return reject("passkey enrollment state changed");
        }
        let cid = credential_id(passkey.cred_id());
        if tx
            .query_row(
                "SELECT 1 FROM owner_credentials WHERE id=?1",
                [&cid],
                |_| Ok(()),
            )
            .optional()?
            .is_some()
        {
            return reject("credential already registered or revoked");
        }
        tx.execute(
            "INSERT INTO owner_credentials(id,passkey,label,created) VALUES (?1,?2,?3,?4)",
            params![cid, serde_json::to_string(&passkey)?, label, now()],
        )?;
        tx.execute(
            "UPDATE owner_meta SET value='1' WHERE key='initialized'",
            [],
        )?;
        let old = revision(&tx)?;
        let new_epoch = bump_epoch(&tx)?;
        waits::keep(&tx, None, old, revision(&tx)?, now())?;
        audit(
            &tx,
            "owner_passkey_added",
            &json!({"credential_id":cid,"label":label,"bootstrap":bootstrap}),
            now(),
        )?;
        tx.commit()?;
        self.sessions
            .get_mut(sid)
            .ok_or(AuthorityError::Rejected("session lost"))?
            .authenticated_epoch = Some(new_epoch);
        self.pending.clear();
        Ok(json!({"state":"enrolled","credential_id":cid}))
    }
    pub fn begin_authentication(
        &mut self,
        sid: &str,
        csrf: &str,
        intent: OwnerIntent,
    ) -> Result<Value> {
        self.check_session(sid, csrf, !matches!(intent, OwnerIntent::Login))?;
        let credentials = active_passkeys(&self.authority.connection)?;
        if credentials.is_empty() {
            return reject("no active passkey; recovery cannot bypass enrollment");
        }
        let tx = self
            .authority
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)?;
        let rev = revision(&tx)?;
        let ep = epoch(&tx)?;
        let time = now();
        let mut fingerprint = None;
        let mut expires = time + CHALLENGE_TTL;
        let mut declines = Vec::new();
        let review = match &intent {
            OwnerIntent::ManageRings { .. } => return reject("use the native rings owner service"),
            OwnerIntent::Approve { proposal_id } | OwnerIntent::Reject { proposal_id } => {
                let p = live_proposal(&tx, proposal_id, rev, time)?;
                fingerprint = Some(proposal_digest(&p));
                expires = expires.min(p["expires_at"].as_i64().unwrap_or(time));
                p["review"].clone()
            }
            OwnerIntent::RejectSelected { proposal_ids } => {
                if !(1..=SELECTED_LIMIT).contains(&proposal_ids.len()) {
                    return reject("pick 1 to 500 requests to decline together");
                }
                declines = proposal_ids.clone();
                json!({"title":"Decline these requests","requests":declines.len(),"effect":DECLINE_EFFECT})
            }
            OwnerIntent::RejectWaiting {
                client_key,
                topic,
                through,
                list,
            } => {
                let client = client_key.as_deref();
                if let Some(client) = client {
                    registered(&self.authority.config, client)?;
                }
                let topic = topic.as_deref();
                declines = queue::waiting(&tx, client, topic, *through, list, rev, time)?;
                if declines.is_empty() {
                    return reject(NOT_WAITING);
                }
                json!({"title":"Decline these requests","requests":declines.len(),
                    "agent_label":client.map(|client| agent_label(&self.config, client)),"topic":topic,"effect":DECLINE_EFFECT})
            }
            OwnerIntent::RejectAlways {
                proposal_id,
                exact,
                days,
            } => {
                if days.is_some_and(|days| !(1..=REFUSAL_DAYS).contains(&days)) {
                    return reject("choose 1 to 365 days, or no end");
                }
                let p = live_proposal(&tx, proposal_id, rev, time)?;
                fingerprint = Some(proposal_digest(&p));
                expires = expires.min(p["expires_at"].as_i64().unwrap_or(time));
                let client = p["client_key"].as_str().unwrap_or_default();
                json!({"title":"Decline this every time","request":p["review"]["title"],"exact":exact,"days":days,
                    "agent_label":agent_label(&self.config, client),"effect":"The agent gets a no without you being asked. Nothing is approved."})
            }
            OwnerIntent::AcceptAgain { .. } => {
                json!({"title":"Let this be asked again","effect":"It can come back to your list. This approves nothing."})
            }
            OwnerIntent::SetWait { topic, seconds } => {
                if seconds.is_some_and(|s| !(waits::SHORTEST..=waits::LONGEST).contains(&s)) {
                    return reject("choose 60 seconds to 30 days");
                }
                if topic
                    .as_ref()
                    .is_some_and(|t| t.is_empty() || t.len() > 128)
                {
                    return reject("unknown type of request");
                }
                json!({"title":"Change how long requests wait","topic":topic,"seconds":seconds,"effect":"Requests of this type end after that if you don't answer. This approves nothing."})
            }
            OwnerIntent::PutRuleBack {
                rule_id,
                version,
                to,
            } => {
                let was = changes::seen(&tx, rule_id, *version, *to, time)?;
                let was = was.map(|rule| rule_for_review(&tx, &rule)).transpose()?;
                json!({"title":"Put this rule back","rule_id":rule_id,"after":was.flatten(),"effect":"The rule is again as it was before the change, at once. This approves nothing."})
            }
            OwnerIntent::SetRuleDelay { seconds } => {
                if !(0..=changes::LONGEST).contains(seconds) {
                    return reject("choose up to 30 days");
                }
                json!({"title":"Change when a rule may allow more","seconds":seconds,"effect":"What a changed rule takes away always counts at once. A shorter time starts only after the time that counts now."})
            }
            OwnerIntent::ResumeRequests => {
                json!({"title":"Accept new requests again","effect":"Your agents can ask you again. This approves nothing."})
            }
            OwnerIntent::UnmuteAgent { client_key } => {
                let client = registered(&self.authority.config, client_key)?;
                json!({"title":"Show this agent’s requests again","agent_label":agent_label(&self.config, client),"effect":"What it has waiting comes back to your list. This approves nothing."})
            }
            OwnerIntent::UnblockAgent { client_key } => {
                let client = registered(&self.authority.config, client_key)?;
                json!({"title":"Unblock this agent","agent_label":agent_label(&self.config, client),"effect":"It can ask you again, and your standing rules apply to it again. The requests that the block declined stay declined."})
            }
            OwnerIntent::ForgetDeclined { proposal_id } => {
                let title = if proposal_id.is_some() {
                    "Let this request be asked again"
                } else {
                    "Let every declined request be asked again"
                };
                json!({"title":title,"effect":"It can come back to your list. This approves nothing."})
            }
            OwnerIntent::AddPasskey { label: name } => {
                if !valid_label(name) || credentials.len() >= 8 {
                    return reject("invalid passkey name or capacity");
                }
                json!({"title":"Add a backup passkey","label":name})
            }
            OwnerIntent::RevokePasskey { credential_id } => {
                if credentials.len() < 2 {
                    return reject("add and verify a backup passkey before removing this one");
                }
                let name: Option<String> = tx
                    .query_row(
                        "SELECT label FROM owner_credentials WHERE id=?1 AND revoked=0",
                        [credential_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                json!({"title":"Remove this passkey","label":name.ok_or(AuthorityError::Rejected("unknown active passkey"))?,"effect":"Use a different passkey to confirm. Pending approvals will expire. A pass that an agent already carries stays, so take back any that you doubt."})
            }
            OwnerIntent::Login => json!({"title":"Sign in to your Signet"}),
        };
        tx.commit()?;
        let allowed = if let OwnerIntent::RevokePasskey {
            credential_id: target,
        } = &intent
        {
            credentials
                .into_iter()
                .filter(|c| credential_id(c.cred_id()) != *target)
                .collect()
        } else {
            credentials
        };
        let (options, state) = self
            .webauthn
            .start_passkey_authentication(&allowed)
            .map_err(webauthn_error)?;
        let challenge_id = self.put_pending(
            sid,
            ep,
            expires,
            Ceremony::Authenticate {
                state,
                intent,
                revision: rev,
                proposal_digest: fingerprint,
                declines,
            },
        )?;
        Ok(
            json!({"challenge_id":challenge_id,"options":options,"review":review,"expires_at":expires,"ceremony":"authentication"}),
        )
    }
    pub fn finish_authentication(
        &mut self,
        sid: &str,
        csrf: &str,
        challenge_id: &str,
        response: &PublicKeyCredential,
    ) -> Result<Value> {
        self.check_session(sid, csrf, false)?;
        let pending = self.take_pending(sid, challenge_id)?;
        let Ceremony::Authenticate {
            state,
            intent,
            revision: expected_revision,
            proposal_digest: expected_digest,
            declines,
        } = pending.ceremony
        else {
            return reject("wrong passkey ceremony");
        };
        let result = self
            .webauthn
            .finish_passkey_authentication(response, &state)
            .map_err(webauthn_error)?;
        if !result.user_verified() {
            return reject("passkey user verification required");
        }
        let cid = credential_id(result.cred_id());
        let tx = self
            .authority
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if epoch(&tx)? != pending.epoch || pending.expires <= now() {
            return reject("passkey challenge expired or revoked");
        }
        let row: Option<(String, u32)> = tx
            .query_row(
                "SELECT passkey,counter FROM owner_credentials WHERE id=?1 AND revoked=0",
                [&cid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (saved, counter) = row.ok_or(AuthorityError::Rejected("passkey revoked"))?;
        if (counter > 0 || result.counter() > 0) && result.counter() <= counter {
            return reject("passkey counter replay or regression");
        }
        let mut passkey: Passkey = serde_json::from_str(&saved)?;
        passkey
            .update_credential(&result)
            .ok_or(AuthorityError::Rejected("passkey mismatch"))?;
        tx.execute(
            "UPDATE owner_credentials SET passkey=?1,counter=?2,last_used=?3 WHERE id=?4",
            params![
                serde_json::to_string(&passkey)?,
                result.counter(),
                now(),
                cid
            ],
        )?;
        let rev = revision(&tx)?;
        let mut new_epoch = pending.epoch;
        if !matches!(intent, OwnerIntent::Login) && rev != expected_revision {
            return reject("policy changed; review the request again");
        }
        let value = match &intent {
            OwnerIntent::ManageRings { .. } => return reject("use the native rings owner service"),
            OwnerIntent::Login => json!({"state":"signed_in"}),
            OwnerIntent::Approve { proposal_id } | OwnerIntent::Reject { proposal_id } => {
                let p = live_proposal(&tx, proposal_id, rev, now())?;
                if expected_digest.as_deref() != Some(&proposal_digest(&p)) {
                    return reject("reviewed proposal changed");
                }
                if matches!(intent, OwnerIntent::Reject { .. }) {
                    declined(queue::decline(
                        &tx,
                        std::slice::from_ref(proposal_id),
                        rev,
                        now(),
                    )?)?
                } else {
                    let client = p["client_key"]
                        .as_str()
                        .ok_or(AuthorityError::Rejected("proposal client"))?;
                    let action: ApprovedAction = serde_json::from_value(p["action"].clone())?;
                    let until = p["expires_at"].as_i64().unwrap_or(0);
                    let mut record = json!({"proposal_id":proposal_id,"credential_id":cid});
                    let value = if matches!(action, ApprovedAction::RuleMutation { .. }) {
                        let config = &self.authority.config;
                        let approval = decide(&*self.signer, config, client, action, until, rev)?;
                        let grant =
                            submit_owner_grant(&tx, config, client, &approval.signed, rev, now())?;
                        let grant_id = grant["grant_id"]
                            .as_str()
                            .ok_or(AuthorityError::Rejected("grant unavailable"))?;
                        let value = commit_rule_grant(&tx, client, grant_id, rev, now())?;
                        tx.execute(
                            "UPDATE owner_proposals SET state='committed',grant_id=?1 WHERE id=?2",
                            params![grant_id, proposal_id],
                        )?;
                        record["approval"] = json!(approval.signed);
                        value
                    } else {
                        // Signed when the agent comes for it, because that lasts only minutes.
                        tx.execute(
                            "UPDATE owner_proposals SET state='allowed' WHERE id=?1",
                            [proposal_id],
                        )?;
                        record["proposal_digest"] = json!(proposal_digest(&p));
                        json!({"state":"approved","kind":p["action"]["kind"],"executed":false,
                            "collect_by":until})
                    };
                    audit(&tx, "passkey_owner_approval", &record, now())?;
                    value
                }
            }
            OwnerIntent::RejectSelected { .. } | OwnerIntent::RejectWaiting { .. } => {
                declined(queue::decline(&tx, &declines, rev, now())?)?
            }
            OwnerIntent::RejectAlways {
                proposal_id,
                exact,
                days,
            } => {
                let time = now();
                let p = live_proposal(&tx, proposal_id, rev, time)?;
                if expected_digest.as_deref() != Some(&proposal_digest(&p)) {
                    return reject("reviewed proposal changed");
                }
                let until = days.map(|days| time + i64::from(days) * 86_400);
                declined(queue::refuse(&tx, proposal_id, *exact, until, rev, time)?)?
            }
            OwnerIntent::AcceptAgain { id } => {
                queue::accept_again(&tx, *id)?;
                json!({"state":"accepted_again"})
            }
            OwnerIntent::SetWait { topic, seconds } => {
                let changed = waits::set(&tx, topic.as_deref(), *seconds, rev, now())?;
                json!({"state":"wait_set","changed":changed})
            }
            OwnerIntent::PutRuleBack {
                rule_id,
                version,
                to,
            } => {
                changes::put_back(&tx, rule_id, *version, *to, now())?;
                let revision = next_revision(&tx, Some(rule_id), rev, now())?;
                json!({"state":"put_back","policy_revision":revision})
            }
            OwnerIntent::SetRuleDelay { seconds } => {
                let from = changes::set_delay(&tx, *seconds, now())?;
                json!({"state":"rule_delay_set","from":from})
            }
            OwnerIntent::ResumeRequests => {
                queue::resume(&tx)?;
                json!({"state":"resumed"})
            }
            OwnerIntent::UnmuteAgent { client_key } => {
                queue::unmute(&tx, client_key, now())?;
                json!({"state":"unmuted"})
            }
            OwnerIntent::UnblockAgent { client_key } => {
                queue::unblock(&tx, client_key)?;
                json!({"state":"unblocked"})
            }
            OwnerIntent::ForgetDeclined { proposal_id } => {
                let forgotten = queue::forget(&tx, proposal_id.as_deref(), rev, now())?;
                json!({"state":"forgotten","forgotten":forgotten})
            }
            OwnerIntent::AddPasskey { .. } => json!({"state":"registration_authorized"}),
            OwnerIntent::RevokePasskey {
                credential_id: target,
            } => {
                if target == &cid {
                    return reject("use a different passkey to revoke this credential");
                }
                let count: u64 = tx.query_row(
                    "SELECT COUNT(*) FROM owner_credentials WHERE revoked=0",
                    [],
                    |r| r.get(0),
                )?;
                if count < 2
                    || tx.execute(
                        "UPDATE owner_credentials SET revoked=1 WHERE id=?1 AND revoked=0",
                        [target],
                    )? != 1
                {
                    return reject("cannot revoke last or unknown passkey");
                }
                new_epoch = bump_epoch(&tx)?;
                audit(
                    &tx,
                    "owner_passkey_revoked",
                    &json!({"credential_id":target,"confirmed_by":cid}),
                    now(),
                )?;
                json!({"state":"revoked"})
            }
        };
        audit(
            &tx,
            "owner_verified",
            &json!({"credential_id":cid,"intent":intent}),
            now(),
        )?;
        tx.commit()?;
        self.sessions
            .get_mut(sid)
            .ok_or(AuthorityError::Rejected("session lost"))?
            .authenticated_epoch = Some(new_epoch);
        if new_epoch != pending.epoch {
            self.pending.clear();
        }
        if let OwnerIntent::AddPasskey { label } = intent {
            self.registration(sid, label, Some((pending.epoch, cid)))
        } else {
            Ok(value)
        }
    }
    /// Stop, mute, block or undo at once, from the signed-in page.
    pub fn control(&mut self, sid: &str, csrf: &str, control: &OwnerControl) -> Result<Value> {
        self.check_session(sid, csrf, true)?;
        let tx = self
            .authority
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let time = now();
        let value = match control {
            OwnerControl::StopRequests => {
                queue::stop(&tx)?;
                json!({"state":"stopped"})
            }
            OwnerControl::MuteAgent {
                client_key,
                seconds,
            } => {
                let client = registered(&self.authority.config, client_key)?;
                json!({"state":"muted","muted_until":queue::mute(&tx, client, *seconds, time)?})
            }
            OwnerControl::BlockAgent { client_key } => {
                let client = registered(&self.authority.config, client_key)?;
                json!({"state":"blocked","declined":queue::block(&tx, client, revision(&tx)?, time)?})
            }
            OwnerControl::UndoDecline { batch } => {
                json!({"state":"undone","restored":queue::undo(&tx, batch, revision(&tx)?, time)?})
            }
            OwnerControl::TakeBack { proposal_id } => {
                queue::take_back(&tx, proposal_id, revision(&tx)?, time)?;
                json!({"state":"taken_back"})
            }
            OwnerControl::WithdrawPass { proposal_id } => {
                pass::withdraw(&tx, proposal_id, time)?;
                json!({"state":"withdrawn"})
            }
        };
        audit(&tx, "owner_control", control, time)?;
        tx.commit()?;
        Ok(value)
    }
    /// The next page of the inbox list, from the `next` of the page before it.
    pub fn requests(&mut self, sid: &str, csrf: &str, before: i64) -> Result<Value> {
        self.check_session(sid, csrf, true)?;
        let tx = self
            .authority
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)?;
        let rev = revision(&tx)?;
        let time = now();
        let mut page = named_page(&tx, &self.config, rev, time, Some(before))?;
        page["list"] = json!(queue::list_name(&tx, time)?);
        tx.commit()?;
        page["policy_revision"] = json!(rev);
        Ok(page)
    }
    /// The waiting requests that fit what the owner looks for, some at a time.
    pub fn find(&mut self, sid: &str, csrf: &str, find: &Find) -> Result<Value> {
        self.check_session(sid, csrf, true)?;
        let tx = self
            .authority
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)?;
        let rev = revision(&tx)?;
        let time = now();
        let config = &self.config;
        let mut found = inbox::find(&tx, find, |client| agent_label(config, client), rev, time)?;
        for request in found["requests"].as_array_mut().into_iter().flatten() {
            name_agent(request, config);
        }
        found["list"] = json!(queue::list_name(&tx, time)?);
        tx.commit()?;
        found["policy_revision"] = json!(rev);
        Ok(found)
    }
    /// One waiting request with its complete review, for the owner to decide.
    pub fn request(&mut self, sid: &str, csrf: &str, proposal_id: &str) -> Result<Value> {
        self.check_session(sid, csrf, true)?;
        let tx = self
            .authority
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)?;
        let time = now();
        let request = live_proposal(&tx, proposal_id, revision(&tx)?, time)?;
        let client = request["client_key"].as_str().unwrap_or_default();
        if queue::muted(&tx, client, time)? {
            return reject(NOT_WAITING);
        }
        tx.commit()?;
        Ok(labeled(request, &self.config))
    }
    pub fn dashboard(&mut self, sid: &str, csrf: &str) -> Result<Value> {
        self.check_session(sid, csrf, true)?;
        let tx = self
            .authority
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)?;
        let rev = revision(&tx)?;
        let time = now();
        let page = named_page(&tx, &self.config, rev, time, None)?;
        let mut agents =
            queue::agents(&tx, &self.authority.config, self.authority.share, rev, time)?;
        for agent in &mut agents {
            name_agent(agent, &self.config);
        }
        let mut groups = inbox::groups(&tx, rev, time)?;
        for group in groups["groups"].as_array_mut().into_iter().flatten() {
            name_agent(group, &self.config);
        }
        let stopped = queue::stopped(&tx)?;
        let undo = queue::undoable_batches(&tx, rev, time)?;
        let mut remembered = queue::remembered(&tx, rev, time)?;
        for request in remembered["requests"].as_array_mut().into_iter().flatten() {
            name_agent(request, &self.config);
        }
        let mut uncollected = queue::uncollected(&tx, rev, time)?;
        for request in uncollected["requests"].as_array_mut().into_iter().flatten() {
            name_agent(request, &self.config);
        }
        let mut passes = pass::out(&tx, time)?;
        for pass in &mut passes {
            name_agent(pass, &self.config);
        }
        let waits = waits::all(&tx)?;
        let rule_delay = changes::delay(&tx, time)?;
        let mut refusals = queue::refusals(&tx, time)?;
        for refusal in &mut refusals {
            name_agent(refusal, &self.config);
        }
        let credentials=tx.prepare("SELECT id,label,created,last_used FROM owner_credentials WHERE revoked=0 ORDER BY created,id")?.query_map([],|r|Ok(json!({"id":r.get::<_,String>(0)?,"label":r.get::<_,String>(1)?,"created_at":r.get::<_,i64>(2)?,"last_used":r.get::<_,Option<i64>>(3)?})))?.collect::<std::result::Result<Vec<_>,_>>()?;
        let starts = changes::starts(&tx, time)?;
        // A removed rule stays in view while what its removal allows waits.
        let rules = tx
            .prepare(
                "SELECT id,version,body FROM rules WHERE body IS NOT NULL OR id IN
                     (SELECT rule_id FROM earlier_rules WHERE until>?1) ORDER BY id",
            )?
            .query_map([time], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, u64>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?
            .into_iter()
            .map(|(id, version, body)| {
                let change = match starts.get(&id) {
                    Some(from) => {
                        let (to, was) = changes::before(&tx, &id, time)?;
                        let new = was.is_none();
                        let was = was.map(|rule| rule_for_review(&tx, &rule)).transpose()?;
                        json!({"from":from,"new":new,"before":was.flatten(),"to":to})
                    }
                    None => Value::Null,
                };
                let Some(body) = body else {
                    return Ok(json!({"id":id,"version":version,"rule":null,"review":null,"change":change}));
                };
                let rule: Rule = serde_json::from_str(&body)?;
                let review = rule_for_review(&tx, &rule)?;
                let mut rule_json = serde_json::to_value(&rule)?;
                if let Rule::SpendLimit {
                    max_total_minor, ..
                } = rule
                {
                    rule_json["max_total_minor"] = json!(max_total_minor.to_string());
                }
                Ok(json!({"id":id,"version":version,"rule":rule_json,"review":review,"change":change}))
            })
            .collect::<Result<Vec<_>>>()?;
        let list = queue::list_name(&tx, time)?;
        tx.commit()?;
        Ok(
            json!({"display_name":self.config.display_name,"waiting":page["waiting"],"requests":page["requests"],"next":page["next"],"newest":page["newest"],"list":list,"time":time,"agents":agents,"groups":groups,"refusals":refusals,"waits":waits,"rule_delay":rule_delay,"stopped":stopped,"undo":undo,"remembered":remembered,"uncollected":uncollected,"passes":passes,"passkeys":credentials,"rules":rules,"policy_revision":rev,"recovery":"Use a separately enrolled backup passkey. Losing every passkey requires an operator-reviewed new authority and ledger reconciliation; there is no email or agent reset."}),
        )
    }
}
