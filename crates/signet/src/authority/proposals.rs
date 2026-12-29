//! Agent proposals are immutable, client-authenticated data, never owner approval.
use super::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Pending proposals per client and revision, counted separately for external
/// proposals and for purchases and rule changes.
const PENDING_LIMIT: u64 = 32;

pub(crate) fn schema(connection: &Connection) -> Result<()> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS owner_proposals (
        id TEXT PRIMARY KEY, client TEXT NOT NULL, revision INTEGER NOT NULL,
        expires INTEGER NOT NULL, action TEXT NOT NULL, review TEXT NOT NULL,
        state TEXT NOT NULL DEFAULT 'pending', grant_id TEXT);
        CREATE INDEX IF NOT EXISTS owner_proposals_waiting
            ON owner_proposals(state,revision,expires,client);
        CREATE TABLE IF NOT EXISTS external_approvals (
            proposal_id TEXT PRIMARY KEY REFERENCES owner_proposals(id), signed TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS owner_documents(digest TEXT PRIMARY KEY,body TEXT NOT NULL);",
    )?;
    Ok(())
}

/// Why signet refuses an external approval document, if it does. Agents check
/// before signing so the refusal names the problem.
pub fn external_document_problem(body: &str) -> Option<&'static str> {
    review_text_problem(body, true)
}

/// External documents may hold newlines and up to 8192 bytes; other review
/// texts are single lines of up to 4096 bytes.
fn review_text_problem(body: &str, external: bool) -> Option<&'static str> {
    if body.trim().is_empty() {
        Some("document is empty or only whitespace")
    } else if body.len() > if external { 8192 } else { 4096 } {
        Some("document is too long")
    } else if body
        .chars()
        .any(|c| c.is_control() && !(external && c == '\n'))
    {
        Some("document contains a control character other than a newline")
    } else if body
        .chars()
        .any(|c| ('\u{202a}'..='\u{202e}').contains(&c) || ('\u{2066}'..='\u{2069}').contains(&c))
    {
        Some("document contains a bidirectional formatting character")
    } else {
        None
    }
}
pub(crate) fn review(
    tx: &Transaction<'_>,
    config: &AuthorityConfig,
    client: &str,
    action: &ApprovedAction,
    documents: &BTreeMap<String, String>,
    now: i64,
) -> Result<Value> {
    if documents.len() > 12 {
        return reject("too many review documents");
    }
    for (hash, body) in documents {
        let external_text =
            matches!(action, ApprovedAction::External { document, .. } if document == hash);
        if review_text_problem(body, external_text).is_some()
            || hex::encode(Sha256::digest(body.as_bytes())) != *hash
        {
            return reject("review text does not match signed digest");
        }
    }
    match action {
        ApprovedAction::External {
            issuer,
            request_digest,
            document: hash,
        } => {
            external::validate(issuer, request_digest, hash)?;
            let body = document(documents, hash)?;
            Ok(json!({
                "kind":"external", "title":"Approve an external action?",
                "issuer":issuer, "request_digest":request_digest, "document":body,
                "effect":"Signet will send your signed approval to this agent. The external system handles the action. Your Signet rules stay the same."
            }))
        }
        ApprovedAction::Purchase { quote: signed } => {
            let q = quote(config, signed, client, now)?;
            Ok(
                json!({"kind":"purchase","title":q.purchase.description,"purchase":purchase_review(&q.purchase,documents)?,
                "effect":"One exact purchase. Your standing rules and reorder baselines stay unchanged.","expires_at":q.expires_at}),
            )
        }
        ApprovedAction::RuleMutation { mutation } => {
            validate_mutation(tx, mutation)?;
            match mutation {
                Mutation::Add { rule_id, rule } => Ok(
                    json!({"kind":"rule_add","title":"Add a rule","rule_id":rule_id,"before":Value::Null,"after":rule_review(tx,rule,documents)?,"effect":"Add this exact rule once. This does not approve a purchase."}),
                ),
                Mutation::Edit {
                    rule_id,
                    expected_version,
                    rule,
                } => Ok(
                    json!({"kind":"rule_edit","title":"Change a rule","rule_id":rule_id,"expected_version":expected_version,"before":current_rule(tx,rule_id,documents)?,"after":rule_review(tx,rule,documents)?,"effect":"Replace only this rule at the displayed version. This does not approve a purchase."}),
                ),
                Mutation::Remove {
                    rule_id,
                    expected_version,
                } => Ok(
                    json!({"kind":"rule_remove","title":"Remove a rule","rule_id":rule_id,"expected_version":expected_version,"before":current_rule(tx,rule_id,documents)?,"after":Value::Null,"effect":"Remove this rule once. Other rules stay in place. This may allow more actions without asking."}),
                ),
                Mutation::RevokeGrant { grant_id } => {
                    let body: String =
                        tx.query_row("SELECT body FROM grants WHERE id=?1", [grant_id], |r| {
                            r.get(0)
                        })?;
                    let grant: StoredGrant = serde_json::from_str(&body)?;
                    let target = match &grant.action {
                        ApprovedAction::External { .. } => return reject("invalid grant action"),
                        ApprovedAction::Purchase { quote: signed } => {
                            let (q, _): (Quote, _) = decode(signed)?;
                            purchase_review(&q.purchase, documents)?
                        }
                        ApprovedAction::RuleMutation { mutation } => {
                            serde_json::to_value(mutation)?
                        }
                    };
                    Ok(
                        json!({"kind":"grant_revoke","title":"Revoke a permission","grant_id":grant_id,"target":target,"effect":"Revoke this grant and invalidate older unspent approvals. A purchase already reserved cannot be undone here."}),
                    )
                }
            }
        }
    }
}
fn document<'a>(documents: &'a BTreeMap<String, String>, hash: &str) -> Result<&'a str> {
    documents
        .get(hash)
        .map(String::as_str)
        .ok_or(AuthorityError::Rejected(
            "readable signed terms required before approval",
        ))
}
fn purchase_review(p: &Purchase, docs: &BTreeMap<String, String>) -> Result<Value> {
    Ok(
        json!({"merchant":p.merchant,"currency":p.currency,"total_minor":p.total_minor.to_string(),"item":p.description,
        "item_id":p.item_id,"quantity":p.quantity,"category":p.category,
        "requirements":document(docs,&p.requirements_digest)?,"terms":document(docs,&p.terms_digest)?,"fulfillment":document(docs,&p.fulfillment_digest)?}),
    )
}
pub(crate) fn rule_review(
    tx: &Transaction<'_>,
    rule: &Rule,
    docs: &BTreeMap<String, String>,
) -> Result<Value> {
    match rule {
        Rule::SpendLimit {
            merchant,
            currency,
            requirements_digest,
            max_total_minor,
        } => Ok(
            json!({"kind":"spend_limit","merchant":merchant,"currency":currency,"total_minor":max_total_minor.to_string(),"requirements":document(docs,requirements_digest)?,"meaning":"Per purchase, including mandatory charges. Not a daily budget."}),
        ),
        Rule::RequireConfirmation { category } => Ok(
            json!({"kind":"require_confirmation","category":category,"meaning":"Always ask before matching purchases, even inside a spending limit."}),
        ),
        Rule::Reorder { receipt_id } => Ok(
            json!({"kind":"reorder","receipt_id":receipt_id,"baseline":purchase_review(&receipt(tx,receipt_id)?,docs)?,"meaning":"Same order at or below this completed receipt total. This separate allowance can exceed a general spending limit; confirmation rules still apply. No automatic price increases."}),
        ),
    }
}
fn current_rule(tx: &Transaction<'_>, id: &str, docs: &BTreeMap<String, String>) -> Result<Value> {
    let body: String = tx.query_row("SELECT body FROM rules WHERE id=?1", [id], |r| r.get(0))?;
    rule_review(tx, &serde_json::from_str(&body)?, docs)
}
pub(crate) fn create(
    tx: &Transaction<'_>,
    c: &AuthorityConfig,
    request: &Request,
    rev: u64,
    now: i64,
) -> Result<Value> {
    let Command::ProposeApproval {
        action,
        documents,
        valid_for,
    } = &request.command
    else {
        return reject("expected proposal");
    };
    queue::accepting(tx)?;
    let client = &request.client_key;
    let wait = if matches!(action, ApprovedAction::External { .. }) {
        let seconds = valid_for.unwrap_or(300);
        if !(60..=86_400).contains(&seconds) {
            return reject("external proposal lifetime must be 60 to 86400 seconds");
        }
        seconds
    } else {
        MAX_TTL
    };
    // External proposals can wait up to a day, so they have their own pending
    // limit: filling it never blocks this client's purchases or rule changes. A declined
    // one counts until its undo ends, so an undo never puts a queue above the limit.
    let external = matches!(action, ApprovedAction::External { .. });
    let count: u64 = tx.query_row(
        "SELECT COUNT(*) FROM owner_proposals
         WHERE client=?1 AND expires>?2 AND revision=?3
           AND (state='pending' OR EXISTS(SELECT 1 FROM queue_declines
                WHERE proposal_id=id AND undo_until>?2))
           AND (json_extract(action,'$.kind')='external')=?4",
        params![client, now, rev, external],
        |r| r.get(0),
    )?;
    if count >= PENDING_LIMIT {
        return reject("pending proposal limit");
    }
    let review = review(tx, c, client, action, documents, now)?;
    // External text lives only with its immutable review, never in the rule terms cache.
    if !matches!(action, ApprovedAction::External { .. }) {
        for (hash, body) in documents {
            tx.execute(
                "INSERT OR IGNORE INTO owner_documents(digest,body) VALUES (?1,?2)",
                params![hash, body],
            )?;
        }
    }
    let expires = review
        .get("expires_at")
        .and_then(Value::as_i64)
        .unwrap_or(now + wait)
        .min(now + wait);
    let id = id();
    tx.execute("INSERT INTO owner_proposals(id,client,revision,expires,action,review) VALUES (?1,?2,?3,?4,?5,?6)",params![id,client,rev,expires,serde_json::to_string(action)?,serde_json::to_string(&review)?])?;
    Ok(
        json!({"proposal_id":id,"state":"pending","expires_at":expires,"policy_revision":rev,"review":review}),
    )
}
pub(crate) fn status(
    tx: &Transaction<'_>,
    id: &str,
    client: &str,
    rev: u64,
    now: i64,
) -> Result<Value> {
    let row: Option<(String, Option<String>, i64, u64, String)> = tx
        .query_row(
            "SELECT state,grant_id,expires,revision,json_extract(action,'$.kind')
             FROM owner_proposals WHERE id=?1 AND client=?2",
            params![id, client],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    let (state, grant, expires, revision, kind) =
        row.ok_or(AuthorityError::Rejected("unknown proposal"))?;
    let state = if state == "pending" && (expires <= now || revision != rev) {
        "expired"
    } else if state == "rejected"
        && expires > now
        && revision == rev
        && queue::undoable(tx, id, now)?
    {
        // The owner can still undo it, so this is not an answer yet.
        "pending"
    } else {
        &state
    };
    let mut result =
        json!({"proposal_id":id,"kind":kind,"state":state,"grant_id":grant,"expires_at":expires});
    if state == "approved" && grant.is_none() {
        let signed: String = tx.query_row(
            "SELECT signed FROM external_approvals WHERE proposal_id=?1",
            [id],
            |row| row.get(0),
        )?;
        result["approval"] = serde_json::from_str(&signed)?;
    }
    Ok(result)
}

pub(crate) fn saved_documents(
    tx: &Transaction<'_>,
    rule: &Rule,
) -> Result<BTreeMap<String, String>> {
    let hashes = match rule {
        Rule::SpendLimit {
            requirements_digest,
            ..
        } => vec![requirements_digest.clone()],
        Rule::Reorder { receipt_id } => {
            let p = receipt(tx, receipt_id)?;
            vec![p.requirements_digest, p.terms_digest, p.fulfillment_digest]
        }
        Rule::RequireConfirmation { .. } => Vec::new(),
    };
    let mut documents = BTreeMap::new();
    for hash in hashes {
        let body: Option<String> = tx
            .query_row(
                "SELECT body FROM owner_documents WHERE digest=?1",
                [&hash],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(body) = body {
            documents.insert(hash, body);
        }
    }
    Ok(documents)
}
