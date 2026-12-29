//! SQLite owner tools. No legacy configuration, vault or owner key for verification.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use clap::{Args, Subcommand};
use rand::{rngs::OsRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use signet::authority::{
    owner::{self, file_signer, OwnerConfig, OwnerService},
    *,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

#[derive(Debug, Args)]
pub struct Scope {
    #[arg(long)]
    trust_config: PathBuf,
    #[arg(long)]
    issuer: String,
    #[arg(long)]
    request_digest: String,
}

#[derive(Debug, Args)]
pub struct Agent {
    #[command(flatten)]
    scope: Scope,
    #[arg(long)]
    endpoint: String,
    /// Send the pinned Host header to a loopback endpoint
    #[arg(long, value_name = "HOSTNAME[:PORT]")]
    host: Option<String>,
    #[arg(long)]
    agent_key_file: PathBuf,
}

#[derive(Debug, Subcommand)]
pub enum ExternalCommand {
    /// Verify a signed external approval offline against independent expectations
    ExternalVerify {
        #[command(flatten)]
        scope: Scope,
        #[arg(long)]
        approval: String,
        /// Required if more than one agent is registered
        #[arg(long)]
        client_key: Option<String>,
        /// Check a recorded decision at this Unix timestamp (defaults to now)
        #[arg(long, value_name = "UNIX_SECONDS")]
        at: Option<i64>,
    },
    /// Propose a readable action outside Signet with a registered agent key
    AgentProposeExternal {
        #[command(flatten)]
        agent: Agent,
        #[arg(long)]
        document: String,
        /// The longest that the answer is useful, from 60 seconds to 30 days. The owner can
        /// allow less. Without it, the request waits as long as the owner allows.
        #[arg(long, value_name="SECONDS", value_parser=clap::value_parser!(i64).range(60..=2_592_000))]
        valid_for: Option<i64>,
    },
    /// Poll the requesting agent's proposal and verify any approval. The first poll after
    /// the owner's yes collects it, and starts the two minutes that it is good for.
    AgentApprovalStatus {
        #[command(flatten)]
        agent: Agent,
        #[arg(long)]
        proposal_id: String,
        /// Retrieve the stored signed approval for audit, even after it expired.
        /// The result is marked audit-only and must never be used for execution.
        /// This never collects an approval, so it doesn't start its two minutes.
        #[arg(long)]
        audit: bool,
    },
    /// Create a private SQLite owner directory and print a single enrollment invitation
    OwnerBootstrap {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        rp_id: String,
        #[arg(long)]
        origin: String,
        #[arg(long)]
        display_name: String,
        #[arg(long)]
        agent_label: String,
    },
    /// Register one more agent with an existing SQLite owner service, so that it has its own
    /// place in the queue. Restart the service afterwards. Running this again is safe.
    OwnerAddAgent {
        #[arg(long)]
        database: PathBuf,
        #[arg(long)]
        trust_config: PathBuf,
        #[arg(long)]
        owner_config: PathBuf,
        /// The owner's name for this agent, which no other agent has
        #[arg(long)]
        agent_label: String,
        /// The agent's key. Created if it isn't there, in a 0700 directory
        #[arg(long)]
        agent_key_file: PathBuf,
    },
}

use AuthorityError::Rejected;

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn random_id() -> String {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn read(mut source: impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    source
        .by_ref()
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(Rejected("input exceeds size limit"));
    }
    Ok(bytes)
}

fn input(arg: &str, limit: usize) -> Result<Vec<u8>> {
    if arg == "-" {
        read(io::stdin().lock(), limit)
    } else {
        let path = arg
            .strip_prefix('@')
            .ok_or(Rejected("expected @FILE or -"))?;
        read(fs::File::open(path)?, limit)
    }
}

impl Scope {
    fn trust(&self) -> Result<AuthorityConfig> {
        let trust: AuthorityConfig =
            serde_json::from_slice(&read(fs::File::open(&self.trust_config)?, MAX_MESSAGE)?)?;
        trust.validate()?;
        Ok(trust)
    }

    fn verify(
        &self,
        trust: &AuthorityConfig,
        client: &str,
        approval: &SignedMessage,
        at: i64,
    ) -> Result<ExternalApprovalFacts> {
        if !trust.agent_keys.iter().any(|k| k == client) {
            return Err(Rejected("unregistered client"));
        }
        verify_external_approval(
            approval,
            &trust.owner_key,
            &trust.authority_id,
            client,
            &self.issuer,
            &self.request_digest,
            at,
        )
    }
}

/// An external command failure. Its message is the `error` of the JSON result.
#[derive(Debug, thiserror::Error)]
pub enum ExternalError {
    #[error(transparent)]
    Authority(#[from] AuthorityError),
    /// A failed bootstrap whose own rollback also failed: both are reported, so
    /// the operator knows the path still holds partial files to remove by hand.
    #[error(
        "{original}; cleanup of the incomplete directory {} also failed ({cleanup}): remove it before retrying",
        dir.display()
    )]
    Cleanup {
        original: AuthorityError,
        dir: PathBuf,
        cleanup: io::Error,
    },
    /// The store has the new agent, and a file that should name it could not be written.
    #[error(
        "the agent is registered, but {} is not up to date ({error}): run the same command again before a restart",
        file.display()
    )]
    Unpublished { file: PathBuf, error: io::Error },
}

impl From<serde_json::Error> for ExternalError {
    fn from(error: serde_json::Error) -> Self {
        AuthorityError::from(error).into()
    }
}

impl From<io::Error> for ExternalError {
    fn from(error: io::Error) -> Self {
        AuthorityError::from(error).into()
    }
}

impl ExternalCommand {
    pub async fn run(self) -> std::result::Result<Value, ExternalError> {
        match self {
            Self::OwnerBootstrap {
                dir,
                rp_id,
                origin,
                display_name,
                agent_label,
            } => bootstrap(&dir, rp_id, origin, display_name, agent_label),
            Self::OwnerAddAgent {
                database,
                trust_config,
                owner_config,
                agent_label,
                agent_key_file,
            } => Ok(add_agent(
                &database,
                &trust_config,
                &owner_config,
                &agent_label,
                &agent_key_file,
            )?),
            Self::ExternalVerify {
                scope,
                approval,
                client_key,
                at,
            } => {
                let trust = scope.trust()?;
                let client = match (client_key.as_deref(), trust.agent_keys.as_slice()) {
                    (Some(key), _) => key,
                    (None, [key]) => key,
                    _ => return Err(Rejected("specify --client-key for multiple agents").into()),
                };
                let signed = serde_json::from_slice(&input(&approval, MAX_MESSAGE)?)?;
                let mut facts = serde_json::to_value(scope.verify(
                    &trust,
                    client,
                    &signed,
                    at.unwrap_or_else(now),
                )?)?;
                facts["ok"] = json!(true);
                Ok(facts)
            }
            Self::AgentProposeExternal {
                agent,
                document,
                valid_for,
            } => {
                let body = String::from_utf8(input(&document, 8192)?)
                    .map_err(|_| Rejected("document must be UTF-8"))?;
                if let Some(problem) = external_document_problem(&body) {
                    return Err(Rejected(problem).into());
                }
                let document = hex::encode(Sha256::digest(body.as_bytes()));
                let action = ApprovedAction::External {
                    issuer: agent.scope.issuer.clone(),
                    request_digest: agent.scope.request_digest.clone(),
                    document: document.clone(),
                };
                let command = Command::ProposeApproval {
                    valid_for,
                    action,
                    documents: BTreeMap::from([(document, body)]),
                };
                Ok(agent.send(command, false).await?)
            }
            Self::AgentApprovalStatus {
                agent,
                proposal_id,
                audit,
            } => {
                // Only the agent that is about to use the approval collects it.
                let command = if audit {
                    Command::ApprovalRecord { proposal_id }
                } else {
                    Command::ApprovalStatus { proposal_id }
                };
                Ok(agent.send(command, audit).await?)
            }
        }
    }
}

#[cfg(unix)]
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn new_seed() -> (Zeroizing<[u8; 32]>, String) {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    OsRng.fill_bytes(&mut *bytes);
    let public = ed25519_dalek::SigningKey::from_bytes(&bytes).verifying_key();
    (bytes, hex::encode(public.to_bytes()))
}

#[cfg(unix)]
fn seed(path: &Path) -> Result<String> {
    let (bytes, public) = new_seed();
    write_private(path, &*bytes)?;
    Ok(public)
}

#[cfg(unix)]
fn bootstrap(
    dir: &Path,
    rp_id: String,
    origin: String,
    display_name: String,
    agent_label: String,
) -> std::result::Result<Value, ExternalError> {
    use std::os::unix::fs::DirBuilderExt;
    // Refuse invalid owner settings before anything is created.
    owner::validate_settings(&rp_id, &origin, &display_name, [agent_label.as_str()])?;
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    fill_new_dir(dir, |dir| {
        populate(dir, rp_id, origin, display_name, agent_label)
    })
}

/// Fill a directory this command has just created. The directory is new and
/// ours: on any failure remove it so nothing is left behind and a retry can
/// reuse the path. If that removal fails too, report it with the original error.
#[cfg(unix)]
fn fill_new_dir<T>(
    dir: &Path,
    fill: impl FnOnce(&Path) -> Result<T>,
) -> std::result::Result<T, ExternalError> {
    fill(dir).map_err(|original| match fs::remove_dir_all(dir) {
        Ok(()) => original.into(),
        Err(cleanup) => ExternalError::Cleanup {
            original,
            dir: dir.to_owned(),
            cleanup,
        },
    })
}

#[cfg(unix)]
fn populate(
    dir: &Path,
    rp_id: String,
    origin: String,
    display_name: String,
    agent_label: String,
) -> Result<Value> {
    let owner = dir.join("owner.seed");
    let agent = seed(&dir.join("agent.seed"))?;
    let trust = AuthorityConfig {
        authority_id: random_id(),
        owner_key: seed(&owner)?,
        executor_key: seed(&dir.join("executor.seed"))?,
        agent_keys: vec![agent.clone()],
    };
    let invitation = Zeroizing::new(random_id());
    let config = OwnerConfig {
        rp_id,
        origin,
        display_name,
        user_id: uuid::Uuid::new_v4(),
        agent_labels: BTreeMap::from([(agent, agent_label)]),
        enrollment_token_hash: hex::encode(Sha256::digest(invitation.as_bytes())),
        enrollment_expires_at: now() + 900,
    };
    let authority = Authority::create(&dir.join("authority.sqlite"), trust.clone())?;
    OwnerService::open(authority, file_signer::load(&owner)?, config.clone())?;
    write_private(&dir.join("trust.json"), &serde_json::to_vec_pretty(&trust)?)?;
    write_private(
        &dir.join("owner.json"),
        &serde_json::to_vec_pretty(&config)?,
    )?;
    Ok(
        json!({"ok":true,"invitation":invitation.as_str(),"expires_at":config.enrollment_expires_at}),
    )
}

/// Read a configuration file, and check that it is this service's by a value that never
/// changes, and that every agent it names is registered. A wrong path must not be
/// overwritten, nor the files of a live service from an older copy of its database.
#[cfg(unix)]
fn same_service(path: &Path, id: &str, agents: &str, expected: &Value) -> Result<()> {
    let found: Value = serde_json::from_slice(&read(fs::File::open(path)?, MAX_MESSAGE)?)?;
    if found[id] != expected[id] {
        return Err(Rejected("configuration file is for another service"));
    }
    let named = |config: &Value| -> BTreeSet<String> {
        match &config[agents] {
            Value::Object(labels) => labels.keys().cloned().collect(),
            Value::Array(keys) => keys
                .iter()
                .filter_map(|key| Some(key.as_str()?.to_owned()))
                .collect(),
            _ => BTreeSet::new(),
        }
    };
    if !named(&found).is_subset(&named(expected)) {
        return Err(Rejected(
            "configuration file has an agent that the database does not",
        ));
    }
    Ok(())
}

/// The new content of `path` in a private file beside it, which goes away unless it is
/// put in place. It belongs to whoever owns `like`, so a run as root doesn't lock the
/// service out of its own files.
#[cfg(unix)]
fn staged(path: &Path, data: &[u8], like: &Path) -> Result<tempfile::NamedTempFile> {
    use std::os::unix::fs::{fchown, MetadataExt};
    let mut file = tempfile::NamedTempFile::new_in(directory(path))?;
    let (owner, ours) = (fs::metadata(like)?, file.as_file().metadata()?);
    if (owner.uid(), owner.gid()) != (ours.uid(), ours.gid()) {
        fchown(file.as_file(), Some(owner.uid()), Some(owner.gid()))?;
    }
    file.write_all(data)?;
    file.as_file().sync_all()?;
    Ok(file)
}

#[cfg(unix)]
fn directory(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if parent != Path::new("") => parent,
        _ => Path::new("."),
    }
}

#[cfg(unix)]
fn add_agent(
    database: &Path,
    trust_path: &Path,
    owner_path: &Path,
    label: &str,
    key_file: &Path,
) -> std::result::Result<Value, ExternalError> {
    let same_files = |trust: &AuthorityConfig, config: &OwnerConfig| {
        same_service(trust_path, "authority_id", "agent_keys", &json!(trust))?;
        same_service(owner_path, "user_id", "agent_labels", &json!(config))
    };
    // Before a key is made, and while the new agent isn't in the store: files that name it
    // already come from a newer copy of the store.
    owner::with_configuration(database, same_files)?;
    let created = !key_file.try_exists()?;
    if created {
        // Whole or not at all, and never over a key that came in the meantime.
        let (bytes, _) = new_seed();
        staged(key_file, &*bytes, directory(key_file))?
            .persist_noclobber(key_file)
            .map_err(|failed| failed.error)?;
    }
    // Also for a key that an earlier run made and may not have got this far with.
    fs::File::open(directory(key_file))?.sync_all()?;
    let files = |trust: &AuthorityConfig, config: &OwnerConfig| -> Result<_> {
        Ok([
            (trust_path, serde_json::to_vec_pretty(trust)?),
            (owner_path, serde_json::to_vec_pretty(config)?),
        ])
    };
    let public_key = || -> Result<String> {
        let agent = file_signer::load_agent(key_file)?;
        Ok(hex::encode(agent.public_key_ed25519()))
    };
    let register = || -> Result<Value> {
        let client = public_key()?;
        owner::add_agent(database, &client, label, |trust, config| {
            // A run that was refused may have taken the key away since it was read.
            if public_key()? != client {
                return Err(Rejected("agent key file changed while registering"));
            }
            same_files(trust, config)?;
            // Find out that the files can't be written while nothing is registered yet.
            for (path, bytes) in files(trust, config)? {
                staged(path, &bytes, path)?;
            }
            Ok(())
        })?;
        Ok(json!({"ok":true,"client_key":client,"agent_label":label}))
    };
    let registered = match register() {
        Ok(registered) => registered,
        Err(refused) => {
            // Nothing was registered, so leave nothing that this run made, unless another
            // run has registered this very key since.
            if created {
                let _ = owner::with_configuration(database, |trust, _| match public_key() {
                    Ok(client) if trust.agent_keys.contains(&client) => Ok(()),
                    _ => Ok(fs::remove_file(key_file)?),
                });
            }
            return Err(refused.into());
        }
    };
    // The database has decided. What it holds now goes to the files while nothing else can
    // write to it, so the last of several runs at once leaves every agent in them.
    let mut unpublished = database;
    owner::with_configuration(database, |trust, config| {
        for (path, bytes) in files(trust, config)? {
            unpublished = path;
            staged(path, &bytes, path)?
                .persist(path)
                .map_err(|failed| failed.error)?;
            fs::File::open(directory(path))?.sync_all()?;
        }
        Ok(())
    })
    .map_err(|failed| ExternalError::Unpublished {
        file: unpublished.to_owned(),
        error: match failed {
            AuthorityError::Io(error) => error,
            other => io::Error::other(other),
        },
    })?;
    Ok(registered)
}

#[cfg(not(unix))]
fn add_agent(
    _: &Path,
    _: &Path,
    _: &Path,
    _: &str,
    _: &Path,
) -> std::result::Result<Value, ExternalError> {
    Err(Rejected("private file backend unavailable").into())
}

#[cfg(not(unix))]
fn bootstrap(
    _: &Path,
    _: String,
    _: String,
    _: String,
    _: String,
) -> std::result::Result<Value, ExternalError> {
    Err(Rejected("private file backend unavailable").into())
}

fn endpoint(value: &str) -> Result<reqwest::Url> {
    let invalid = || Rejected("expected HTTPS or explicit loopback HTTP /api/agent endpoint");
    let url = reqwest::Url::parse(value).map_err(|_| invalid())?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/api/agent"
        || value.contains(['\\', '@'])
        || value.chars().any(char::is_whitespace)
    {
        return Err(invalid());
    }
    if url.scheme() == "https" && value.starts_with("https://") && url.host().is_some() {
        return Ok(url);
    }
    for host in ["localhost", "127.0.0.1"] {
        if let Some(port) = value
            .strip_prefix(&format!("http://{host}:"))
            .and_then(|s| s.strip_suffix("/api/agent"))
        {
            if port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|n| n > 0)
            {
                return Ok(url);
            }
        }
    }
    Err(invalid())
}

fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Verify a stored approval as of its own issue time, so an expired approval can
/// still be checked for audit. Never use the result to authorize execution.
fn audit(
    scope: &Scope,
    trust: &AuthorityConfig,
    client: &str,
    approval: &SignedMessage,
) -> Result<Value> {
    let claimed: OwnerApproval = URL_SAFE_NO_PAD
        .decode(&approval.payload)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or(Rejected("invalid approval payload"))?;
    // Signature, authority, client, issuer and digest are all still checked.
    let facts = scope.verify(trust, client, approval, claimed.issued_at)?;
    Ok(json!({
        "ok":true,
        "state":"approved",
        "audit_only":true,
        "usable_for_execution":false,
        "expired":facts.expires_at <= now(),
        "approval":approval,
        "facts":facts,
    }))
}

impl Agent {
    async fn send(&self, command: Command, audit_only: bool) -> Result<Value> {
        let url = endpoint(&self.endpoint)?;
        let trust = self.scope.trust()?;
        let key = file_signer::load_agent(&self.agent_key_file)?;
        let client = hex::encode(key.public_key_ed25519());
        if !trust.agent_keys.contains(&client) {
            return Err(Rejected("unregistered agent key"));
        }
        let expected = match &command {
            Command::ApprovalStatus { proposal_id } | Command::ApprovalRecord { proposal_id }
                if digest(proposal_id) =>
            {
                Some(proposal_id.clone())
            }
            Command::ProposeApproval { .. } => None,
            _ => return Err(Rejected("invalid proposal ID")),
        };
        let issued_at = now();
        let bytes = serde_json::to_vec(&Request {
            authority_id: trust.authority_id.clone(),
            client_key: client.clone(),
            nonce: random_id(),
            issued_at,
            expires_at: issued_at + 120,
            command,
        })?;
        let signed = SignedMessage {
            payload: URL_SAFE_NO_PAD.encode(&bytes),
            signature: hex::encode(
                key.sign_ed25519(&signing_bytes(CLIENT_DOMAIN, &bytes))
                    .map_err(|_| Rejected("agent signing failed"))?,
            ),
        };
        drop(key);
        let result = post(url, self.host.as_deref(), &signed).await?;
        let id = result["proposal_id"]
            .as_str()
            .filter(|s| digest(s))
            .ok_or(Rejected("missing proposal ID"))?;
        let state = result["state"]
            .as_str()
            .ok_or(Rejected("missing proposal state"))?;
        let Some(expected) = expected else {
            // A repeat gets the answer that is there: a yes to collect, or a no for a while.
            if !["pending", "approved", "rejected"].contains(&state) {
                return Err(Rejected("unexpected proposal state"));
            }
            // The offline check needs to know which agent asked, once there are several.
            return Ok(json!({"ok":true,"proposal_id":id,"state":state,
                "expires_at":result["expires_at"],"client_key":client}));
        };
        if id != expected {
            return Err(Rejected("wrong proposal ID"));
        }
        // Purchase and rule proposals never end with a signed external approval, so
        // refuse them in every state and not only once they are decided.
        if result["kind"] != "external" {
            return Err(Rejected("proposal is not an external approval"));
        }
        match state {
            "approved" if audit_only && result["collected"] == false => Ok(json!({"ok":true,
                "state":state,"expires_at":result["expires_at"],"collected":false,"audit_only":true,
                "usable_for_execution":false})),
            "approved" if audit_only => {
                let approval: SignedMessage = serde_json::from_value(result["approval"].clone())?;
                audit(&self.scope, &trust, &client, &approval)
            }
            "pending" | "expired" | "rejected" if audit_only => Ok(
                json!({"ok":true,"state":state,"expires_at":result["expires_at"],
                    "audit_only":true,"usable_for_execution":false}),
            ),
            "approved" => {
                let approval: SignedMessage = serde_json::from_value(result["approval"].clone())?;
                let verified = self.scope.verify(&trust, &client, &approval, now())?;
                Ok(json!({"ok":true,"state":state,"approval":approval,"verified":verified}))
            }
            // The owner can change how long a request waits, so say when it ends each time.
            "pending" | "expired" | "rejected" => {
                Ok(json!({"ok":true,"state":state,"expires_at":result["expires_at"]}))
            }
            _ => Err(Rejected("unexpected proposal state")),
        }
    }
}

fn request_host(url: &reqwest::Url, value: &str) -> Result<reqwest::header::HeaderValue> {
    if !matches!(url.host_str(), Some("127.0.0.1" | "localhost")) {
        return Err(Rejected("--host requires a loopback endpoint"));
    }
    let invalid = Rejected("invalid request host");
    let hostname = match value.split_once(':') {
        Some((name, port))
            if port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|n| n > 0) =>
        {
            name
        }
        Some(_) => return Err(invalid),
        None => value,
    };
    if hostname.len() > 253
        || hostname.split('.').any(|label| {
            !(1..=63).contains(&label.len())
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(invalid);
    }
    reqwest::header::HeaderValue::from_str(value).map_err(|_| invalid)
}

async fn post(url: reqwest::Url, host: Option<&str>, signed: &SignedMessage) -> Result<Value> {
    let failed = |_| Rejected("agent HTTP request failed");
    let host = host.map(|h| request_host(&url, h)).transpose()?;
    let mut request = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(failed)?
        .post(url);
    if let Some(host) = host {
        request = request.header(reqwest::header::HOST, host);
    }
    let mut response = request.json(signed).send().await.map_err(failed)?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(failed)? {
        if bytes.len() + chunk.len() > MAX_MESSAGE {
            return Err(Rejected("agent response too large"));
        }
        bytes.extend_from_slice(&chunk);
    }
    if !response.status().is_success() {
        // Recognize only two exact errors of the service. Never echo a response body.
        // Anything else, an array say, has no error to read.
        let body: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        let error = body.get("error").and_then(Value::as_str).unwrap_or("");
        if response.status() == reqwest::StatusCode::FORBIDDEN
            && error == Rejected("unexpected host").to_string()
        {
            return Err(Rejected("service refused the request host"));
        }
        // The owner's answer to this very request: the agent needs no other, and can stop asking.
        if error == Rejected(DECLINED_EVERY_TIME).to_string() {
            return Err(Rejected(DECLINED_EVERY_TIME));
        }
        return Err(Rejected("agent request rejected by service"));
    }
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::{endpoint, request_host};

    #[test]
    fn host_header_requires_loopback_and_a_hostname_with_optional_port() {
        let local = endpoint("http://localhost:4399/api/agent").unwrap();
        let remote = endpoint("https://owner.example.test/api/agent").unwrap();
        assert!(request_host(&remote, "localhost").is_err());
        assert!(request_host(&local, "owner.example.test").is_ok());
        assert!(request_host(&local, "localhost:4399").is_ok());
        for host in [
            "", "a:0", "a:65536", "a:", "a:b", "a..b", "a/b", "x@y", "a\r\nb",
        ] {
            assert!(request_host(&local, host).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn failed_bootstrap_cleanup_is_reported_with_the_original_error() {
        use super::{fill_new_dir, ExternalError, Rejected};
        use std::{fs, os::unix::fs::PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        // A clean rollback leaves nothing behind and keeps the original error alone.
        let dir = tmp.path().join("clean");
        fs::create_dir(&dir).unwrap();
        let error = fill_new_dir::<()>(&dir, |dir| {
            fs::write(dir.join("partial"), b"x")?;
            Err(Rejected("later step failed"))
        })
        .unwrap_err();
        assert!(matches!(error, ExternalError::Authority(_)), "{error}");
        assert!(!dir.exists());
        // A later step fails and the partial files cannot be removed: say both.
        let dir = tmp.path().join("stuck");
        fs::create_dir(&dir).unwrap();
        let locked = dir.join("locked");
        let error = fill_new_dir::<()>(&dir, |_| {
            fs::create_dir(&locked)?;
            fs::write(locked.join("partial"), b"x")?;
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o500))?;
            Err(Rejected("later step failed"))
        })
        .unwrap_err();
        let removed = !dir.exists();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).ok();
        if removed {
            // Only a superuser can remove files from a read-only directory.
            eprintln!("skipped: permissions do not restrict this user");
            return;
        }
        let message = error.to_string();
        assert!(matches!(error, ExternalError::Cleanup { .. }), "{message}");
        assert!(message.contains("later step failed"), "{message}");
        assert!(message.contains("cleanup"), "{message}");
        assert!(message.contains(&dir.display().to_string()), "{message}");
    }

    #[test]
    fn agent_endpoint_is_https_or_explicit_loopback_only() {
        for url in [
            "http://localhost:4322/api/agent",
            "http://127.0.0.1:4322/api/agent",
            "https://owner.example.test/api/agent",
        ] {
            assert!(endpoint(url).is_ok());
        }
        for url in [
            "http://localhost/api/agent",
            "http://localhost.example.test:4322/api/agent",
            "http://127.1:4322/api/agent",
            "http://127.0.0.1:4322@other.test/api/agent",
            "http://localhost:4322/api/agent?x=1",
            "https://owner.example.test/api/session",
            "file:///api/agent",
        ] {
            assert!(endpoint(url).is_err());
        }
    }
}
