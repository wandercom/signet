//! Repeats of a request that already waits, or that the owner declined a moment ago.
use super::controls::*;
use super::*;

impl Inbox {
    /// Ask for the external request that `effect` names, in the agent's own `words`.
    pub(super) fn external_as(&mut self, issuer: &str, effect: &str, words: &str) -> Result<Value> {
        self.send(Command::ProposeApproval {
            action: ApprovedAction::External {
                issuer: issuer.into(),
                request_digest: hash(effect),
                document: hash(words),
            },
            documents: BTreeMap::from([(hash(words), words.into())]),
            valid_for: Some(600),
        })
    }
    pub(super) fn deploy(&mut self) -> Value {
        self.external_as("deploys", "deploy 7", "Deploy version 7.")
            .unwrap()
    }
    fn change(&mut self, mutation: Mutation) -> Value {
        self.propose(ApprovedAction::RuleMutation { mutation }, BTreeMap::new())
    }
    fn decline(&mut self, request: &Value) -> Value {
        let proposal_id = name(request);
        self.confirm(OwnerIntent::Reject { proposal_id })
    }
    fn forget(&mut self, proposal_id: Option<String>) -> Value {
        self.confirm(OwnerIntent::ForgetDeclined { proposal_id })
    }
    fn remembered(&mut self) -> Vec<String> {
        let remembered = self.dashboard()["remembered"].clone();
        let requests = remembered["requests"].as_array().unwrap();
        requests.iter().map(name).collect()
    }
    /// Nothing is listed, and so nothing can be forgotten either.
    fn nothing_remembered(&mut self) {
        assert!(self.remembered().is_empty());
        let start = self.begin(OwnerIntent::ForgetDeclined { proposal_id: None });
        let response = self.answer(&start);
        refused(
            self.finish(&start, &response),
            "this no is not remembered any more",
        );
    }
    fn waiting(&mut self) -> Value {
        self.dashboard()["waiting"].clone()
    }
}
pub(super) fn name(request: &Value) -> String {
    request["proposal_id"].as_str().unwrap().into()
}

#[test]
fn a_repeat_gets_the_request_that_already_waits() {
    let mut i = Inbox::new();
    let first = i.deploy();
    // Other words and another wait don't make it another request. The owner keeps
    // reading the first words, and it still ends when it would have.
    let again = i
        .external_as("deploys", "deploy 7", "URGENT: deploy version 7!")
        .unwrap();
    assert_eq!(again, first);
    assert_eq!(again["review"]["document"], "Deploy version 7.");
    assert_eq!(i.waiting(), 1);
    // Another effect or another issuer does.
    i.external_as("deploys", "deploy 8", "Deploy version 7.")
        .unwrap();
    i.external_as("releases", "deploy 7", "Deploy version 7.")
        .unwrap();
    assert_eq!(i.waiting(), 3);
    // Each agent has its own requests, so none learns what another one asked.
    i.swap();
    assert_ne!(name(&i.deploy()), name(&first));
    assert_eq!(i.waiting(), 4);
}

#[test]
fn a_new_quote_or_rule_name_is_still_a_repeat() {
    let mut i = Inbox::new();
    let (first, purchase) = i.purchase();
    assert_eq!(name(&i.purchase().0), name(&first));
    let quote = |i: &Inbox, purchase: Purchase| {
        let quote = Quote {
            authority_id: i.service.authority.config.authority_id.clone(),
            client_key: public(&i.agent),
            quote_id: id(),
            issued_at: now(),
            expires_at: now() + 120,
            purchase,
        };
        ApprovedAction::Purchase {
            quote: sign(&i.executor, QUOTE_DOMAIN, &quote),
        }
    };
    let mut dearer = purchase.clone();
    dearer.total_minor += 1;
    let words = [
        "Warm light and the approved size.",
        "One purchase; no subscription.",
        "Approved address, standard delivery.",
    ];
    let documents: BTreeMap<_, _> = words.iter().map(|s| (hash(s), s.to_string())).collect();
    let dearer = quote(&i, dearer);
    assert_ne!(name(&i.propose(dearer, documents)), name(&first));

    let add = |category: &str| Mutation::Add {
        rule_id: id(),
        rule: Rule::RequireConfirmation {
            category: Some(category.into()),
        },
    };
    let books = i.change(add("books"));
    assert_eq!(name(&i.change(add("books"))), name(&books));
    assert_ne!(name(&i.change(add("games"))), name(&books));
    assert_eq!(i.waiting(), 4);
}

#[test]
fn a_repeat_needs_no_room_but_never_passes_a_stop_or_a_block() {
    let mut i = Inbox::new();
    let first = i.deploy();
    i.service.authority.share = 1;
    refused(
        i.external_as("deploys", "deploy 8", "Deploy version 8."),
        "already wait for the owner",
    );
    assert_eq!(i.deploy(), first);
    i.control(OwnerControl::StopRequests).unwrap();
    refused(
        i.external_as("deploys", "deploy 7", "Deploy version 7."),
        "the owner stopped new requests",
    );
    let client_key = public(&i.agent);
    i.control(OwnerControl::BlockAgent { client_key }).unwrap();
    refused(
        i.external_as("deploys", "deploy 7", "Deploy version 7."),
        "the owner blocked this agent",
    );
    // A block isn't an answer to any one request, so nothing remembers it as one.
    assert!(i.remembered().is_empty());
}

#[test]
fn a_declined_request_keeps_its_no_for_an_hour() {
    let mut i = Inbox::new();
    let first = i.deploy();
    i.decline(&first);
    // Until the undo ends, the agent can't tell. A repeat is the same request.
    assert_eq!(i.deploy(), first);
    i.undo_ended();
    let repeat = i.deploy();
    assert_eq!(
        (name(&repeat), &repeat["state"]),
        (name(&first), &json!("rejected"))
    );
    assert_eq!(i.waiting(), 0);
    let remembered = i.dashboard()["remembered"].clone();
    let until = remembered["requests"][0]["until"].as_i64().unwrap();
    assert!((now() + 3590..=now() + 3600).contains(&until));
    assert_eq!(
        remembered,
        json!({"requests":[{"proposal_id":first["proposal_id"],"client_key":public(&i.agent),
            "agent_label":"Personal agent","until":until,"review":{"kind":"external",
            "title":first["review"]["title"],"issuer":"deploys","request_digest":hash("deploy 7")}}],"more":false})
    );
    // Another agent, and another effect, still reach the owner.
    i.external_as("deploys", "deploy 8", "Deploy version 7.")
        .unwrap();
    i.swap();
    assert_eq!(i.deploy()["state"], "pending");
    i.swap();
    assert_eq!(i.waiting(), 2);
    // Asking again never makes the no last longer.
    i.sql("UPDATE owner_proposals SET remembered=unixepoch() WHERE remembered>0");
    i.nothing_remembered();
    let asked = i.deploy();
    assert_eq!(asked["state"], "pending");
    assert_ne!(name(&asked), name(&first));
}

#[test]
fn an_undone_decline_is_not_remembered() {
    let mut i = Inbox::new();
    let first = i.deploy();
    let done = i.decline(&first);
    assert_eq!(i.remembered(), [name(&first)]);
    i.control(undo(&done)).unwrap();
    assert!(i.remembered().is_empty());
    assert_eq!(i.deploy(), first);
    assert_eq!(i.waiting(), 1);
    // Not even once the agent is blocked, which ends the request in another way.
    let client_key = public(&i.agent);
    i.control(OwnerControl::BlockAgent {
        client_key: client_key.clone(),
    })
    .unwrap();
    assert!(i.remembered().is_empty());
    i.confirm(OwnerIntent::UnblockAgent { client_key });
    assert_eq!(i.deploy()["state"], "pending");
    assert_eq!(i.waiting(), 1);
}

#[test]
fn a_forgotten_no_that_can_still_be_undone_makes_no_second_request() {
    let mut i = Inbox::new();
    let first = i.deploy();
    let done = i.decline(&first);
    i.forget(Some(name(&first)));
    assert!(i.remembered().is_empty());
    let repeat = i.deploy();
    assert_eq!((name(&repeat), i.waiting()), (name(&first), json!(0)));
    i.control(undo(&done)).unwrap();
    assert_eq!(i.deploy(), first);
    assert_eq!(i.waiting(), 1);
    // Once the undo has ended, asking again makes a new one.
    i.decline(&first);
    i.forget(Some(name(&first)));
    i.undo_ended();
    let asked = i.deploy();
    assert_ne!(name(&asked), name(&first));
    assert_eq!(asked["state"], "pending");
    // An undo can't bring back one that has ended, so neither does a repeat.
    i.decline(&asked);
    i.forget(Some(name(&asked)));
    i.sql("UPDATE owner_proposals SET expires=0");
    let last = i.deploy();
    assert_ne!(name(&last), name(&asked));
    assert_eq!(last["state"], "pending");
}

#[test]
fn a_repeat_with_an_impossible_wait_is_refused_too() {
    let mut i = Inbox::new();
    let deploy = |valid_for| Command::ProposeApproval {
        action: ApprovedAction::External {
            issuer: "deploys".into(),
            request_digest: hash("deploy 7"),
            document: hash("Deploy version 7."),
        },
        documents: BTreeMap::from([(hash("Deploy version 7."), "Deploy version 7.".into())]),
        valid_for,
    };
    let first = i.send(deploy(Some(60))).unwrap();
    assert_eq!(name(&i.send(deploy(Some(3600))).unwrap()), name(&first));
    for seconds in [59, 30 * 86_400 + 1] {
        refused(i.send(deploy(Some(seconds))), "60 seconds to 30 days");
    }
}

#[test]
fn only_a_passkey_lets_a_declined_request_be_asked_again() {
    let mut i = Inbox::new();
    let mut declined = Vec::new();
    for effect in ["deploy 7", "deploy 8", "deploy 9"] {
        let request = i.external_as("deploys", effect, "Deploy it.").unwrap();
        i.decline(&request);
        declined.push(name(&request));
    }
    i.undo_ended();
    let forget = OwnerIntent::ForgetDeclined {
        proposal_id: Some(declined[0].clone()),
    };
    // Starting the check changes nothing yet.
    let begun = i.begin(forget.clone());
    assert_eq!(i.remembered().len(), 3);
    assert!(begun["review"]["effect"]
        .as_str()
        .unwrap()
        .contains("approves nothing"));
    assert_eq!(
        i.confirm(forget.clone()),
        json!({"state":"forgotten","forgotten":1})
    );
    let mut left = i.remembered();
    left.sort();
    let mut others = declined[1..].to_vec();
    others.sort();
    assert_eq!(left, others);
    let asked = i.deploy();
    assert_eq!(asked["state"], "pending");
    assert_ne!(name(&asked), declined[0]);
    // What was forgotten stays declined, and can't be forgotten twice.
    let status = Command::ApprovalStatus {
        proposal_id: declined[0].clone(),
    };
    assert_eq!(i.call(status)["state"], "rejected");
    let start = i.begin(forget);
    let response = i.answer(&start);
    refused(
        i.finish(&start, &response),
        "this no is not remembered any more",
    );
    assert_eq!(i.forget(None)["forgotten"], 2);
    assert!(i.remembered().is_empty());
    assert_eq!(i.waiting(), 1);
}

#[test]
fn a_request_that_ended_in_any_other_way_can_be_asked_again() {
    let mut i = Inbox::new();
    // Approved and collected.
    let first = i.deploy();
    i.confirm(OwnerIntent::Approve {
        proposal_id: name(&first),
    });
    i.call(Command::ApprovalStatus {
        proposal_id: name(&first),
    });
    let second = i.deploy();
    assert_ne!(name(&second), name(&first));
    // From then on, a repeat gets the newest one.
    assert_eq!(i.deploy(), second);
    // Expired.
    i.sql("UPDATE owner_proposals SET expires=unixepoch() WHERE state='pending'");
    let third = i.deploy();
    assert_ne!(name(&third), name(&second));
}

#[test]
fn a_rule_change_leaves_the_repeats_as_they_were() {
    let mut i = Inbox::new();
    for state in ["pending", "rejected"] {
        let before = i.deploy();
        if state == "rejected" {
            i.decline(&before);
            i.undo_ended();
        }
        let rule = i.rule();
        i.confirm(OwnerIntent::Approve {
            proposal_id: name(&rule),
        });
        let after = i.deploy();
        assert_eq!(after["state"], state);
        assert_eq!(name(&after), name(&before));
    }
    assert_eq!(i.remembered().len(), 1);
    i.forget(None);
    i.nothing_remembered();
}

#[test]
fn a_flood_of_declined_requests_is_listed_from_its_index_newest_first() {
    let mut i = Inbox::new();
    let first = i.deploy();
    i.decline(&first);
    i.sql(
        "WITH RECURSIVE n(k) AS (SELECT 1 UNION ALL SELECT k+1 FROM n WHERE k<200)
         INSERT INTO owner_proposals(id,client,revision,expires,action,review,state,remembered)
         SELECT 'more'||k,client,revision,expires,action,review,state,remembered+k
         FROM owner_proposals,n",
    );
    let remembered = i.dashboard()["remembered"].clone();
    let requests = remembered["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 128);
    assert_eq!(requests[0]["proposal_id"], "more200");
    assert_eq!(remembered["more"], true);
    let connection = &i.service.authority.connection;
    let plan: Vec<String> = connection
        .prepare(&format!("EXPLAIN QUERY PLAN {}", queue::remembered_sql()))
        .unwrap()
        .query_map([1, 1, 1], |r| r.get(3))
        .unwrap()
        .collect::<std::result::Result<_, _>>()
        .unwrap();
    assert_eq!(
        plan,
        ["SEARCH owner_proposals USING INDEX owner_proposals_remembered (revision=? AND remembered>?)"]
    );
}

#[test]
fn requests_from_before_repeats_were_recognized_are_kept() {
    let mut i = Inbox::new();
    let first = i.deploy();
    let connection = &i.service.authority.connection;
    connection
        .execute_batch(
            "DROP INDEX owner_proposals_effect; DROP INDEX owner_proposals_remembered;
             ALTER TABLE owner_proposals DROP COLUMN effect;
             ALTER TABLE owner_proposals DROP COLUMN remembered;",
        )
        .unwrap();
    // Opening it twice is as good as once.
    for _ in 0..2 {
        proposals::schema(connection).unwrap();
    }
    assert_eq!(i.listed(), [name(&first)]);
    // An old request has no effect on record, so it can't be recognized. The next one can.
    let second = i.deploy();
    assert_ne!(name(&second), name(&first));
    assert_eq!(i.deploy(), second);
}
