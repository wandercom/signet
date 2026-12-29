//! Portable owner decisions. External effects and one-time consumption belong to the issuer.
use super::*;

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ExternalApprovalFacts {
    pub nonce: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub policy_revision: u64,
    pub document: String,
}

pub(super) fn validate(issuer: &str, request_digest: &str, document: &str) -> Result<()> {
    if !(1..=64).contains(&issuer.len())
        || !issuer
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return reject("invalid external issuer");
    }
    if !digest(request_digest) {
        return reject("invalid external request digest");
    }
    if !digest(document) {
        return reject("invalid external document digest");
    }
    Ok(())
}

/// Check the original signed bytes against independently supplied expectations.
/// Compare the returned document digest with the intended review and consume the
/// nonce atomically with the external action. This offline check has no replay store.
pub fn verify_external_approval(
    signed: &SignedMessage,
    owner_key: &str,
    authority_id: &str,
    client_key: &str,
    issuer: &str,
    request_digest: &str,
    now: i64,
) -> Result<ExternalApprovalFacts> {
    let a: OwnerApproval = verify(signed, owner_key, OWNER_DOMAIN)?;
    let ApprovedAction::External {
        issuer: claimed,
        request_digest: request,
        document,
    } = a.action
    else {
        return reject("expected external approval");
    };
    validate(&claimed, &request, &document)?;
    if !text(authority_id) || a.authority_id != authority_id {
        return reject("wrong authority");
    }
    key(client_key)?;
    if client_key == owner_key || a.client_key != client_key {
        return reject("wrong client");
    }
    if claimed != issuer {
        return reject("wrong external issuer");
    }
    if request != request_digest {
        return reject("wrong external request digest");
    }
    if !digest(&a.nonce) {
        return reject("invalid owner nonce");
    }
    lifetime(a.issued_at, a.expires_at, now)?;
    if a.expires_at.saturating_sub(a.issued_at) > EXTERNAL_DECISION_TTL {
        return reject("external decision lifetime exceeds limit");
    }
    Ok(ExternalApprovalFacts {
        nonce: a.nonce,
        issued_at: a.issued_at,
        expires_at: a.expires_at,
        policy_revision: a.policy_revision,
        document,
    })
}
