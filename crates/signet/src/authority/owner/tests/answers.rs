//! A yes is there until the agent comes for it, and only then does its short time start.
use super::controls::*;
use super::repeats::name;
use super::waits::confirming;
use super::*;

impl Inbox {
    fn poll(&mut self, request: &Value) -> Value {
        self.call(Command::ApprovalStatus {
            proposal_id: name(request),
        })
    }
    fn look(&mut self, request: &Value) -> Value {
        self.call(Command::ApprovalRecord {
            proposal_id: name(request),
        })
    }
    fn take_back(&mut self, request: &Value) -> Result<Value> {
        self.control(OwnerControl::TakeBack {
            proposal_id: name(request),
        })
    }
    /// What the owner's page shows as approved and not collected.
    fn uncollected(&mut self) -> Vec<String> {
        let page = self.dashboard()["uncollected"].take();
        assert_eq!(page["more"], false);
        let requests = page["requests"].as_array().unwrap();
        requests.iter().map(name).collect()
    }
    /// How many decisions were signed, and how many grants were given.
    fn signed(&self) -> (i64, i64) {
        let sql = "SELECT (SELECT COUNT(*) FROM owner_nonces),(SELECT COUNT(*) FROM grants)";
        let connection = &self.service.authority.connection;
        connection
            .query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
    }
    /// What the audit record keeps of one kind of event, the newest first.
    fn audited(&self, event: &str) -> Vec<Value> {
        let connection = &self.service.authority.connection;
        connection
            .prepare("SELECT body FROM audit WHERE event=?1 ORDER BY rowid DESC")
            .unwrap()
            .query_map([event], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|body| serde_json::from_str(&body.unwrap()).unwrap())
            .collect()
    }
    fn ends(&self, request: &Value, at: i64) {
        self.sql(&format!(
            "UPDATE owner_proposals SET expires={at} WHERE id='{}'",
            name(request)
        ));
    }
}
fn claims(status: &Value) -> OwnerApproval {
    let approval: SignedMessage = serde_json::from_value(status["approval"].clone()).unwrap();
    decode(&approval).unwrap().0
}
struct Unavailable;
impl Signer for Unavailable {
    fn sign_ed25519(&self, _: &[u8]) -> signet_core::SignetResult<[u8; 64]> {
        Err(signet_core::SignetError::Internal("away".into()))
    }
    fn public_key_ed25519(&self) -> [u8; 32] {
        unreachable!()
    }
}

#[test]
fn a_yes_is_signed_only_when_the_agent_comes_for_it() {
    let mut i = Inbox::new();
    let deploy = i.ask_for("deploys", None);
    let yes = i.approve(&deploy);
    assert_eq!(
        yes,
        json!({"state":"approved","kind":"external","executed":false,
            "collect_by":deploy["expires_at"]})
    );
    // Looking at it collects nothing, however often.
    for _ in 0..2 {
        assert_eq!(
            i.look(&deploy),
            json!({"proposal_id":name(&deploy),"kind":"external","state":"approved",
                "collected":false,"grant_id":null,"expires_at":deploy["expires_at"]})
        );
    }
    assert!(i.listed().is_empty());
    let page = i.dashboard()["uncollected"]["requests"][0].take();
    assert_eq!(name(&page), name(&deploy));
    assert_eq!(page["until"], deploy["expires_at"]);
    assert_eq!(
        page["agent_label"],
        i.dashboard()["agents"][0]["agent_label"]
    );
    // Nobody else gets it.
    i.swap();
    let theirs = Command::ApprovalStatus {
        proposal_id: name(&deploy),
    };
    refused(i.send(theirs), "unknown proposal");
    i.swap();
    assert_eq!(i.signed(), (0, 0));

    let before = now();
    let collected = i.poll(&deploy);
    assert_eq!(collected["state"], "approved");
    let claims = claims(&collected);
    assert!((before..=now()).contains(&claims.issued_at));
    assert_eq!(claims.expires_at, claims.issued_at + EXTERNAL_DECISION_TTL);
    // The record has who said yes to exactly what, and what was signed for it later.
    let yes = i.audited("passkey_owner_approval").remove(0);
    assert_eq!(name(&yes), name(&deploy));
    assert_eq!(yes["credential_id"], i.dashboard()["passkeys"][0]["id"]);
    assert_eq!(yes["proposal_digest"].as_str().unwrap().len(), 64);
    let signed = json!([{"proposal_id":name(&deploy),"approval":collected["approval"].clone()}]);
    assert_eq!(json!(i.audited("owner_approval_collected")), signed);
    // The same one from then on, with no more time.
    assert_eq!(i.poll(&deploy), collected);
    assert_eq!(i.look(&deploy), collected);
    assert_eq!(i.signed(), (1, 0));
    assert!(i.uncollected().is_empty());
}

#[test]
fn a_purchase_gets_its_grant_only_when_the_agent_comes_for_it() {
    let mut i = Inbox::new();
    let (lamp, purchase) = i.purchase();
    assert_eq!(i.approve(&lamp)["kind"], "purchase");
    assert_eq!(i.look(&lamp)["collected"], false);
    assert!(i.look(&lamp)["grant_id"].is_null());
    assert_eq!(i.uncollected(), [name(&lamp)]);
    assert_eq!(i.signed(), (0, 0));

    let collected = i.poll(&lamp);
    assert_eq!(i.poll(&lamp), collected);
    assert_eq!(i.look(&lamp), collected);
    assert_eq!(i.signed(), (1, 1));
    assert!(i.uncollected().is_empty());
    let consume = i.executor_message(Command::ConsumePurchase {
        grant_id: collected["grant_id"].as_str().unwrap().into(),
        purchase,
    });
    assert_eq!(
        i.service.agent_request(&consume).unwrap()["state"],
        "reserved"
    );
}

#[test]
fn a_yes_ends_when_the_request_would_have() {
    let mut i = Inbox::new();
    let soon = i.ask_for("deploys", None);
    let over = i.ask_for("deploys", None);
    i.approve(&soon);
    i.approve(&over);
    assert_eq!(i.uncollected().len(), 2);
    let end = now() + 30;
    i.ends(&soon, end);
    i.ends(&over, end + 1);
    assert_eq!(i.uncollected(), [name(&soon), name(&over)]);
    i.ends(&over, now());
    assert_eq!(i.uncollected(), [name(&soon)]);
    for status in [i.poll(&over), i.look(&over)] {
        assert_eq!(status["state"], "expired");
        assert!(status.get("approval").is_none());
    }
    refused(i.take_back(&over), "too late to take back");
    assert_eq!(i.signed(), (0, 0));
    // One that comes just before the end has no longer than that.
    assert_eq!(claims(&i.poll(&soon)).expires_at, end);
}

#[test]
fn a_rule_change_keeps_a_yes_that_no_rule_has_a_part_in() {
    let mut i = Inbox::new();
    let deploy = i.ask_for("deploys", None);
    let over = i.ask_for("deploys", None);
    let (lamp, _) = i.purchase();
    for request in [&deploy, &over, &lamp] {
        i.approve(request);
    }
    i.ends(&over, now());
    let rule = i.proposed(confirming("books", "books"));
    i.approve(&rule);
    assert_eq!(i.uncollected(), [name(&deploy)]);
    refused(i.take_back(&lamp), "too late to take back");
    let changed = i.audited("passkey_owner_approval").remove(0);
    assert!(
        changed["approval"].is_object(),
        "a rule change counts at once"
    );
    // The purchase ends like a grant that was given and not spent.
    assert_eq!(i.poll(&lamp)["state"], "expired");
    assert_eq!(i.poll(&over)["state"], "expired");
    let revision = i.dashboard()["policy_revision"].as_u64().unwrap();
    assert_eq!(claims(&i.poll(&deploy)).policy_revision, revision);
    assert_eq!(i.signed().1, 1, "only the rule's own grant");
}

#[test]
fn removing_a_passkey_ends_every_yes_that_waits() {
    let mut i = Inbox::new();
    let deploy = i.ask_for("deploys", None);
    let first = i.dashboard()["passkeys"][0]["id"].as_str().unwrap().into();
    i.approve(&deploy);
    let mut backup = authenticator();
    i.add_passkey(&mut backup);
    assert_eq!(i.uncollected(), [name(&deploy)]);
    let revoke = OwnerIntent::RevokePasskey {
        credential_id: first,
    };
    i.f.authenticate(&mut backup, revoke);
    assert_eq!(i.poll(&deploy)["state"], "expired");
    assert!(i.uncollected().is_empty());
    assert_eq!(i.signed(), (0, 0));
}

#[test]
fn the_owner_can_take_a_yes_back_until_it_is_collected() {
    let mut i = Inbox::new();
    let deploy = i.ask_for("deploys", None);
    let (lamp, _) = i.purchase();
    for request in [&deploy, &lamp] {
        refused(i.take_back(request), "too late to take back");
        i.approve(request);
        let list = i.list();
        assert_eq!(i.take_back(request).unwrap(), json!({"state":"taken_back"}));
        assert_ne!(i.list(), list, "a request came back to the list");
        assert_eq!(i.poll(request)["state"], "pending");
        assert!(i.listed().contains(&name(request)));
        assert!(i.uncollected().is_empty());
        refused(i.take_back(request), "too late to take back");
        assert_eq!(i.signed().1, 0);
        // It is an open question again, for a yes or a no.
        i.approve(request);
        i.poll(request);
        refused(i.take_back(request), "too late to take back");
        assert_eq!(i.poll(request)["state"], "approved");
    }
    assert_eq!(i.signed(), (2, 1));
}

#[test]
fn a_repeat_gets_the_yes_that_waits() {
    let mut i = Inbox::new();
    let first = i.deploy();
    i.approve(&first);
    let again = i.deploy();
    assert_eq!(name(&again), name(&first));
    assert_eq!(again["state"], "approved");
    assert_eq!(again["expires_at"], first["expires_at"]);
    assert!(again.get("approval").is_none());
    assert_eq!(i.signed(), (0, 0));
    assert!(i.listed().is_empty());
    assert!(i.poll(&again)["approval"].is_object());
    // One yes is for one time.
    let next = i.deploy();
    assert_eq!(next["state"], "pending");
    assert_ne!(name(&next), name(&first));
}

#[test]
fn a_signer_that_is_away_costs_the_agent_nothing() {
    let mut i = Inbox::new();
    let deploy = i.ask_for("deploys", None);
    let (lamp, _) = i.purchase();
    i.approve(&deploy);
    i.approve(&lamp);
    let signer = std::mem::replace(&mut i.service.signer, Box::new(Unavailable));
    for request in [&deploy, &lamp] {
        let ask = Command::ApprovalStatus {
            proposal_id: name(request),
        };
        refused(i.send(ask), "isolated owner signer unavailable");
        assert_eq!(i.look(request)["collected"], false);
    }
    assert_eq!(i.signed(), (0, 0));
    i.service.signer = signer;
    assert!(i.poll(&deploy)["approval"].is_object());
    assert!(i.poll(&lamp)["grant_id"].is_string());
}

#[test]
fn an_agent_that_asks_over_mcp_collects_its_yes_too() {
    use super::super::api::OwnerApi;
    let mut i = Inbox::new();
    let deploy = i.deploy();
    i.approve(&deploy);
    let mut ask = |command: Command| {
        let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
            "name":"authority_request","arguments":i.agent_message(command)}});
        i.service.mcp(&call).unwrap().unwrap()["result"].clone()
    };
    let proposal_id = name(&deploy);
    let look = ask(Command::ApprovalRecord {
        proposal_id: proposal_id.clone(),
    });
    assert_eq!(look["structuredContent"]["collected"], false);
    let status = ask(Command::ApprovalStatus { proposal_id });
    assert_eq!(status["isError"], false);
    assert_eq!(status["structuredContent"]["state"], "approved");
    let signed = claims(&status["structuredContent"]);
    assert!(matches!(signed.action, ApprovedAction::External { .. }));
    assert_eq!(i.signed().0, 1);
}
