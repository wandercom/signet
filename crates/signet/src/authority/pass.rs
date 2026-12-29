//! A pass is a yes that one agent carries with it. A checker on another machine needs only
//! the owner's public key and the list of passes that the owner took back.
//!
//! It is an agent-safe token. Everything that the owner reads and that limits the pass is
//! in the token's own policy, so the signature covers it and no other field has to be
//! believed. The checker counts the uses.
use super::*;
use agent_safe_spl::{
    canonical_request, signing_payload, verify_token, Node, Token, VerifyOptions,
};
use sha2::{Digest, Sha256};
use signet_core::Signer;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write;

pub const WITHDRAWN_DOMAIN: &str = "signet.withdrawn-passes.v1";
/// How far the clocks of two machines may be apart.
const CLOCKS: i64 = 30;
/// The largest whole number that a policy compares exactly.
const LARGEST: u64 = 9_007_199_254_740_991;
/// What the owner can still read in one sitting.
const LONGEST_TEXT: usize = 8192;
/// What the signed policy may take, so that a pass still fits in one message.
const LONGEST_POLICY: usize = 48 * 1024;
/// Passes that have not ended. The list of those taken back has to fit in one message.
const MOST: u64 = 500;

/// A pass as the agent carries it. `pass` only names it: the policy has to say the same.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPass {
    pub pass: String,
    pub token: Token,
}
/// One step that a checker is asked about. The checker makes it: the agent signs it with
/// its own key, to show that the pass is its own and that it asks now.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassRequest {
    pub pass: String,
    pub checker: String,
    pub action: String,
    pub parameters: BTreeMap<String, Value>,
    /// Which use this is, from 1. The checker counts, and records it before it says yes.
    #[serde(rename = "use")]
    pub nth: u32,
    pub now: i64,
    /// 64 random hex digits, new each time.
    pub challenge: String,
}
/// The passes that the owner took back and that would otherwise still count.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WithdrawnPasses {
    pub authority_id: String,
    pub issued_at: i64,
    pub passes: BTreeSet<String>,
}

pub(super) fn schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS passes (id TEXT PRIMARY KEY REFERENCES owner_proposals(id),
            client TEXT NOT NULL, holder TEXT NOT NULL, ends INTEGER NOT NULL,
            withdrawn INTEGER NOT NULL DEFAULT 0);
        CREATE INDEX IF NOT EXISTS passes_ends ON passes(ends);",
    )?;
    Ok(())
}

/// A name that a checker goes by, as an external issuer has one.
fn name(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
/// Whether the owner sees all of a text. JSON already spells out a line break or a quote.
fn visible(json: &str) -> bool {
    !json.chars().any(|c| {
        c.is_control()
            || matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
    })
}
/// Whether the owner's page shows this number as it is. A browser rounds a longer one.
fn shown_exactly(value: &Value) -> bool {
    match value {
        Value::Number(n) => {
            !(n.is_i64() || n.is_u64())
                || n.as_i64()
                    .is_some_and(|whole| whole.unsigned_abs() <= LARGEST)
        }
        Value::Array(values) => values.iter().all(shown_exactly),
        Value::Object(fields) => fields.values().all(shown_exactly),
        _ => true,
    }
}
pub(super) fn validate(pass: &Pass, owner_key: &str, now: i64) -> Result<()> {
    key(&pass.holder)?;
    if pass.holder == owner_key {
        return reject("a pass is for an agent, not for the owner's own key");
    }
    if !name(&pass.checker) {
        return reject("invalid checker name");
    }
    if ![&pass.holder_name, &pass.purpose, &pass.action]
        .iter()
        .all(|s| text(s))
        || pass.holder_name.len() > 60
    {
        return reject("a pass needs a readable agent name, purpose and action");
    }
    let sound = |allowed: &Allowed| match allowed {
        Allowed::OneOf(values) => !values.is_empty(),
        Allowed::UpTo(most) => (1..=LARGEST).contains(most),
        Allowed::Any => true,
    };
    if !pass
        .parameters
        .iter()
        .all(|(name, allowed)| text(name) && sound(allowed))
    {
        return reject("invalid limit on a parameter");
    }
    if pass.uses == 0 {
        return reject("a pass needs at least one use");
    }
    if pass.starts_at < 0
        || pass.ends_at <= now
        || pass.ends_at <= pass.starts_at
        || pass.ends_at.saturating_sub(now) > waits::LONGEST
    {
        return reject("a pass has to end after it starts, and within 30 days");
    }
    if !pass.parameters.values().all(|allowed| match allowed {
        Allowed::OneOf(values) => values.iter().all(shown_exactly),
        _ => true,
    }) {
        return reject("this pass has a number that the owner's page would round");
    }
    let json = serde_json::to_string(pass)?;
    if !visible(&json) {
        return reject("this pass has a character that the owner can't see");
    }
    // Many small limits, or text that a policy spells out, make a long policy.
    let signed = serde_json::to_string(&policy(&"0".repeat(64), pass))?;
    if json.len() > LONGEST_TEXT || signed.len() > LONGEST_POLICY {
        return reject("this pass is too long to read");
    }
    Ok(())
}
/// What the owner reads. The policy is made from the same fields.
pub(super) fn review(pass: &Pass) -> Value {
    json!({"kind":"pass","title":format!("A pass for {}",pass.holder_name),
        "purpose":pass.purpose,"holder":pass.holder,"holder_name":pass.holder_name,
        "checker":pass.checker,"action":pass.action,"parameters":pass.parameters,
        "uses":pass.uses,"starts_at":pass.starts_at,"expires_at":pass.ends_at,
        "effect":"This agent can then do this without asking you, on a machine that can't reach Signet, until the pass ends, is used up, or you take it back."})
}
/// What the pass would allow, without the words about it or the hour it was asked for.
pub(super) fn effect(pass: &Pass) -> Value {
    json!([
        "pass",
        pass.holder,
        pass.checker,
        pass.action,
        pass.parameters,
        pass.uses,
        pass.ends_at.saturating_sub(pass.starts_at)
    ])
}
pub(super) fn has_room(conn: &Connection, now: i64) -> Result<()> {
    let out: u64 = conn.query_row("SELECT COUNT(*) FROM passes WHERE ends>?1", [now], |r| {
        r.get(0)
    })?;
    if out >= MOST {
        return reject("too many passes are out; wait until some end");
    }
    Ok(())
}

/// Text for a policy, where a quote or a line break would end it early.
fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '%' | '"' | '\\' => write!(out, "%{:02X}", c as u32),
            c if c.is_control() => write!(out, "%{:02X}", c as u32),
            c => write!(out, "{c}"),
        }
        .expect("a string takes any text");
    }
    out
}
/// One value as text that no other value has: a text in single quotes, anything else as
/// JSON. So the number 5, the text "5" and a value that isn't there are three things.
fn exact(value: &Value) -> String {
    match value {
        Value::String(text) => format!("'{}'", plain(text)),
        other => plain(&other.to_string()),
    }
}
fn exact_text(text: &str) -> String {
    format!("'{}'", plain(text))
}
/// The names of every parameter. A step with one more or one fewer is another step.
fn names<'a>(parameters: impl Iterator<Item = &'a String>) -> String {
    exact(&json!(parameters.collect::<Vec<_>>()))
}
fn policy(id: &str, pass: &Pass) -> String {
    let get = |field: &str| format!("(get req \"{field}\")");
    let is = |field: &str, value: &str| format!("(= {} \"{value}\")", get(field));
    let mut all = vec![
        is("pass", id),
        is("checker", &pass.checker),
        format!("(>= {} {})", get("now"), pass.starts_at),
        format!("(< {} {})", get("now"), pass.ends_at),
        format!("(>= {} 1)", get("use")),
        format!("(<= {} {})", get("use"), pass.uses),
        is("action", &exact_text(&pass.action)),
        is("parameters", &names(pass.parameters.keys())),
    ];
    for (name, allowed) in &pass.parameters {
        let field = parameter(name);
        match allowed {
            Allowed::OneOf(values) => {
                let values: Vec<_> = values.iter().map(|v| format!("\"{}\"", exact(v))).collect();
                all.push(format!(
                    "(member {} (tuple {}))",
                    get(&field),
                    values.join(" ")
                ));
            }
            // From 1, because the policy reads anything that isn't a number as 0.
            Allowed::UpTo(most) => {
                all.push(format!("(>= {} 1)", get(&field)));
                all.push(format!("(<= {} {most})", get(&field)));
            }
            Allowed::Any => {}
        }
    }
    format!("(and {})", all.join(" "))
}
fn parameter(name: &str) -> String {
    format!("with.{}", plain(name))
}
/// The step in the words that the policy compares.
fn facts(request: &PassRequest) -> HashMap<String, Node> {
    let mut facts = HashMap::from([
        ("pass".to_owned(), Node::Str(request.pass.clone())),
        ("checker".to_owned(), Node::Str(request.checker.clone())),
        ("now".to_owned(), Node::Number(request.now as f64)),
        ("use".to_owned(), Node::Number(f64::from(request.nth))),
        ("action".to_owned(), Node::Str(exact_text(&request.action))),
        (
            "parameters".to_owned(),
            Node::Str(names(request.parameters.keys())),
        ),
    ]);
    for (name, value) in &request.parameters {
        let node = match value.as_u64() {
            Some(number) if number <= LARGEST => Node::Number(number as f64),
            _ => Node::Str(exact(value)),
        };
        facts.insert(parameter(name), node);
    }
    facts
}
/// What the owner's key signs. The holder's key is in it, so nobody else can use the pass.
fn payload(token: &Token) -> Result<Vec<u8>> {
    let payload = signing_payload(
        &token.policy,
        &token.merkle_root,
        &token.hash_chain_commitment,
        token.sealed,
        &token.expires,
        &token.pop_key,
    );
    if payload.is_empty() {
        return reject("invalid pass");
    }
    Ok(payload)
}
pub(super) fn mint(signer: &dyn Signer, id: &str, pass: &Pass) -> Result<SignedPass> {
    let ends = chrono::DateTime::from_timestamp(pass.ends_at, 0)
        .ok_or(AuthorityError::Rejected("invalid end of a pass"))?;
    let mut token = Token {
        version: "0.3.0".into(),
        policy: policy(id, pass),
        merkle_root: None,
        hash_chain_commitment: None,
        sealed: true,
        expires: Some(ends.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        public_key: hex::encode(signer.public_key_ed25519()),
        signature: String::new(),
        pop_key: Some(pass.holder.clone()),
    };
    let signature = signer
        .sign_ed25519(&payload(&token)?)
        .map_err(|_| AuthorityError::Rejected("isolated owner signer unavailable"))?;
    token.signature = hex::encode(signature);
    Ok(SignedPass {
        pass: id.into(),
        token,
    })
}

/// The agent shows with its own key that the pass is its own, for this one step.
pub fn present_pass(
    signed: &SignedPass,
    request: &PassRequest,
    holder: &dyn Signer,
) -> Result<String> {
    if signed.token.pop_key.as_deref() != Some(&hex::encode(holder.public_key_ed25519())) {
        return reject("this pass is for another agent");
    }
    let step =
        canonical_request(&facts(request)).map_err(|_| AuthorityError::Rejected("invalid step"))?;
    let hash = |bytes: &[u8]| hex::encode(Sha256::digest(bytes));
    let (payload, step) = (hash(&payload(&signed.token)?), hash(&step));
    // What agent-safe calls a presentation.
    let shown = [
        "agent-safe-pop",
        "0.3.0",
        &payload,
        &step,
        &request.challenge,
    ]
    .join("\0");
    let signature = holder
        .sign_ed25519(&Sha256::digest(shown.as_bytes()))
        .map_err(|_| AuthorityError::Rejected("agent signing failed"))?;
    Ok(hex::encode(signature))
}

/// What a checker knows by itself, without asking Signet or the agent.
pub struct PassChecker<'a> {
    pub owner_key: &'a str,
    pub authority_id: &'a str,
    /// The name that the owner reads as the place where the pass counts.
    pub checker: &'a str,
    pub withdrawn: &'a SignedMessage,
    /// How old that list may be. Until a newer one comes, a pass taken back still works.
    pub withdrawn_max_age: i64,
    pub now: i64,
}
/// Whether this pass allows this step now. The checker recorded the use before it asks, so
/// a crash costs a use and never adds one. Any error is a no.
pub fn check_pass(
    signed: &SignedPass,
    request: &PassRequest,
    presentation: &str,
    by: &PassChecker<'_>,
) -> Result<()> {
    if !name(by.checker) || request.checker != by.checker {
        return reject("wrong checker");
    }
    if !digest(&signed.pass) || request.pass != signed.pass {
        return reject("the step names another pass");
    }
    if !digest(&request.challenge) || request.now.abs_diff(by.now) > CLOCKS as u64 {
        return reject("the step was not asked now");
    }
    let withdrawn = verify_withdrawn(by.withdrawn, by.owner_key, by.authority_id, by.now)?;
    if by.now.saturating_sub(withdrawn.issued_at) > by.withdrawn_max_age {
        return reject("the list of withdrawn passes is too old");
    }
    if withdrawn.passes.contains(&signed.pass) {
        return reject("the owner took this pass back");
    }
    key(by.owner_key)?;
    if key(signed.token.pop_key.as_deref().unwrap_or_default()).is_err() {
        return reject("the pass names no agent");
    }
    let result = verify_token(
        &signed.token,
        facts(request),
        HashMap::new(),
        &VerifyOptions {
            trusted_keys: vec![by.owner_key.into()],
            presentation_signature: Some(presentation.into()),
            challenge: Some(request.challenge.clone()),
            allow_legacy_bearer: false,
        },
    );
    match result.error.as_deref() {
        // The step's own time can be a little behind, and the end is by the checker's clock.
        None if result.allow && ends(&signed.token)? <= by.now => reject("this pass has ended"),
        None if result.allow => Ok(()),
        None => reject("the pass doesn't allow this"),
        Some("invalid presentation signature" | "PoP binding requires presentation signature") => {
            reject("another agent shows this pass")
        }
        Some(_) => reject("the owner didn't sign this pass"),
    }
}
/// The end that the owner signed.
fn ends(token: &Token) -> Result<i64> {
    token
        .expires
        .as_deref()
        .and_then(|end| chrono::DateTime::parse_from_rfc3339(end).ok())
        .map(|end| end.timestamp())
        .ok_or(AuthorityError::Rejected("the pass has no end"))
}
/// Checks that the list is the owner's own. How old it may be is the checker's choice.
pub fn verify_withdrawn(
    signed: &SignedMessage,
    owner_key: &str,
    authority_id: &str,
    now: i64,
) -> Result<WithdrawnPasses> {
    let list: WithdrawnPasses = verify(signed, owner_key, WITHDRAWN_DOMAIN)?;
    if list.authority_id != authority_id {
        return reject("wrong authority");
    }
    if list.issued_at > now + CLOCKS {
        return reject("the list of withdrawn passes is from the future");
    }
    Ok(list)
}

/// Records a pass that the agent is about to get. Several can wait for their agent, so what
/// held when they were asked for has to hold again now.
pub(super) fn issued(
    tx: &Transaction<'_>,
    id: &str,
    client: &str,
    pass: &Pass,
    signed: &SignedPass,
    now: i64,
) -> Result<()> {
    queue::not_blocked(tx, &pass.holder)?;
    has_room(tx, now)?;
    tx.execute(
        "INSERT INTO external_approvals(proposal_id,signed) VALUES (?1,?2)",
        params![id, serde_json::to_string(signed)?],
    )?;
    tx.execute(
        "INSERT INTO passes(id,client,holder,ends) VALUES (?1,?2,?3,?4)",
        params![id, client, pass.holder, pass.ends_at],
    )?;
    Ok(())
}
/// When a collected pass ends, and whether the owner took it back.
pub(super) fn standing(conn: &Connection, id: &str) -> Result<(i64, bool)> {
    Ok(
        conn.query_row("SELECT ends,withdrawn FROM passes WHERE id=?1", [id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?,
    )
}
pub(super) fn withdraw(tx: &Transaction<'_>, id: &str, now: i64) -> Result<()> {
    if tx.execute(
        "UPDATE passes SET withdrawn=1 WHERE id=?1 AND withdrawn=0 AND ends>?2",
        params![id, now],
    )? != 1
    {
        return reject("this pass has already ended or been taken back");
    }
    Ok(())
}
/// Takes back every pass that this agent asked for or carries.
pub(super) fn withdraw_all(tx: &Transaction<'_>, client: &str, now: i64) -> Result<usize> {
    Ok(tx.execute(
        "UPDATE passes SET withdrawn=1
         WHERE (client=?1 OR holder=?1) AND withdrawn=0 AND ends>?2",
        params![client, now],
    )?)
}
/// The passes that the owner has to take back. One that ended says no by itself.
pub(super) fn withdrawn(
    conn: &Connection,
    authority_id: &str,
    now: i64,
) -> Result<WithdrawnPasses> {
    // A checker's clock can be a little behind.
    let passes = conn
        .prepare("SELECT id FROM passes WHERE withdrawn=1 AND ends>?1")?
        .query_map([now - 2 * CLOCKS], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    Ok(WithdrawnPasses {
        authority_id: authority_id.into(),
        issued_at: now,
        passes,
    })
}
/// The passes that agents carry now, the first to end first.
pub(super) fn out(conn: &Connection, now: i64) -> Result<Vec<Value>> {
    conn.prepare(&format!(
        "SELECT p.id,p.client,p.ends,{},substr(json_extract(review,'$.parameters'),1,201)
         FROM passes p
         JOIN owner_proposals USING (id) WHERE withdrawn=0 AND ends>?1 ORDER BY ends",
        inbox::SUMMARY
    ))?
    .query_map([now], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
        ))
    })?
    .map(|row| {
        let (id, client, ends, review, limits) = row?;
        let mut review = inbox::summary_review(serde_json::from_str(&review)?);
        // Two passes for the same agent can differ in nothing but these.
        review["limits"] = json!(limits);
        Ok(json!({"proposal_id":id,"client_key":client,"ends":ends,"review":review}))
    })
    .collect()
}
