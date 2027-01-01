//! How long requests wait, and what a change of the rules leaves waiting.
use super::controls::*;
use super::repeats::name;
use super::*;

const HOUR: i64 = 3600;
const DAY: i64 = 86_400;

impl Inbox {
    pub(super) fn ask_for(&mut self, issuer: &str, valid_for: Option<i64>) -> Value {
        let words = id();
        self.send(Command::ProposeApproval {
            action: ApprovedAction::External {
                issuer: issuer.into(),
                request_digest: hash(&words),
                document: hash(&words),
            },
            documents: BTreeMap::from([(hash(&words), words)]),
            valid_for,
        })
        .unwrap()
    }
    fn set_wait(&mut self, topic: Option<&str>, seconds: Option<i64>) -> Value {
        self.confirm(OwnerIntent::SetWait {
            topic: topic.map(Into::into),
            seconds,
        })
    }
    /// How long a request waits from its arrival, as the agent gets it.
    pub(super) fn wait_of(&mut self, request: &Value) -> i64 {
        let (expires, arrived): (i64, i64) = self
            .service
            .authority
            .connection
            .query_row(
                "SELECT expires,arrived FROM owner_proposals WHERE id=?1",
                [name(request)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let status = self.call(Command::ApprovalStatus {
            proposal_id: name(request),
        });
        assert_eq!(status["expires_at"], expires);
        expires - arrived
    }
    fn grant_ends(&self, grant_id: &str) -> i64 {
        let connection = &self.service.authority.connection;
        let ends = "SELECT json_extract(body,'$.expires_at') FROM grants WHERE id=?1";
        connection
            .query_row(ends, [grant_id], |r| r.get(0))
            .unwrap()
    }
    pub(super) fn state_of(&mut self, request: &Value) -> Value {
        self.call(Command::ApprovalStatus {
            proposal_id: name(request),
        })["state"]
            .clone()
    }
    pub(super) fn approve(&mut self, request: &Value) -> Value {
        self.confirm(OwnerIntent::Approve {
            proposal_id: name(request),
        })
    }
    pub(super) fn add_passkey(&mut self, key: &mut Authenticator) {
        let start = self.confirm(OwnerIntent::AddPasskey {
            label: "Backup".into(),
        });
        let options = serde_json::from_value(start["options"].clone()).unwrap();
        let response = key.do_registration(self.f.origin(), options).unwrap();
        let Fixture {
            service, sid, csrf, ..
        } = &mut self.f;
        let challenge = start["challenge_id"].as_str().unwrap();
        service
            .finish_registration(sid, csrf, challenge, &response)
            .unwrap();
    }
    pub(super) fn proposed(&mut self, mutation: Mutation) -> Value {
        self.propose(ApprovedAction::RuleMutation { mutation }, BTreeMap::new())
    }
}
pub(super) fn confirming(rule_id: &str, category: &str) -> Mutation {
    Mutation::Add {
        rule_id: rule_id.into(),
        rule: Rule::RequireConfirmation {
            category: Some(category.into()),
        },
    }
}

#[test]
fn the_owner_sets_how_long_each_topic_waits() {
    let mut i = Inbox::new();
    assert_eq!(i.dashboard()["waits"], json!({"others":DAY,"topics":[]}));
    let done = i.set_wait(Some("external:deploys"), Some(HOUR));
    assert_eq!(done, json!({"state":"wait_set","changed":0}));
    i.set_wait(None, Some(3 * DAY));
    assert_eq!(
        i.dashboard()["waits"],
        json!({"others":3*DAY,"topics":[{"topic":"external:deploys","seconds":HOUR}]})
    );
    let deploy = i.ask_for("deploys", None);
    let release = i.ask_for("releases", None);
    let rule = i.rule();
    assert_eq!(i.wait_of(&deploy), HOUR);
    assert_eq!(i.wait_of(&release), 3 * DAY);
    assert_eq!(i.wait_of(&rule), 3 * DAY);
    // The agent can ask for less, and gets no more than the owner allows.
    for (asked, waits) in [(60, 60), (HOUR, HOUR), (DAY, HOUR)] {
        let request = i.ask_for("deploys", Some(asked));
        assert_eq!(i.wait_of(&request), waits);
    }
    // Without a wait of its own, a topic waits as long as the others.
    i.set_wait(Some("external:deploys"), None);
    let deploy = i.ask_for("deploys", None);
    assert_eq!(i.wait_of(&deploy), 3 * DAY);
    i.set_wait(None, None);
    assert_eq!(i.dashboard()["waits"], json!({"others":DAY,"topics":[]}));
}

#[test]
fn a_new_wait_reaches_what_already_waits() {
    let mut i = Inbox::new();
    let short = i.ask_for("deploys", Some(2 * HOUR));
    let long = i.ask_for("deploys", None);
    let more = i.ask_for("deploys", Some(7 * DAY));
    let other = i.ask_for("releases", None);
    let (lamp, _) = i.purchase();
    let price = i.wait_of(&lamp);
    let done = i.set_wait(Some("external:deploys"), Some(3 * DAY));
    assert_eq!(done["changed"], 2);
    // What the agent asked for stays the most that a request waits.
    let waits = [&short, &long, &more, &other].map(|r| i.wait_of(r));
    assert_eq!(waits, [2 * HOUR, 3 * DAY, 3 * DAY, DAY]);
    // The wait for the others leaves alone each topic that has its own.
    assert_eq!(i.set_wait(None, Some(30 * DAY))["changed"], 1);
    let waits = [&short, &long, &more, &other].map(|r| i.wait_of(r));
    assert_eq!(waits, [2 * HOUR, 3 * DAY, 3 * DAY, 30 * DAY]);
    // A purchase can't outlast its price.
    assert_eq!(i.wait_of(&lamp), price);
    i.sql("UPDATE owner_proposals SET asked=86400 WHERE topic='purchase'");
    i.set_wait(Some("purchase"), Some(60));
    assert_eq!(i.wait_of(&lamp), 60);
    i.set_wait(Some("purchase"), None);
    assert_eq!(i.wait_of(&lamp), price);

    // A shorter one ends what waited longer than that already, and nothing brings it back.
    i.sql("UPDATE owner_proposals SET arrived=arrived-7200,expires=expires-7200");
    i.set_wait(Some("external:deploys"), Some(HOUR));
    assert_eq!(i.state_of(&long), "expired");
    assert_eq!(i.state_of(&other), "pending");
    i.set_wait(Some("external:deploys"), Some(3 * DAY));
    assert_eq!(i.state_of(&long), "expired");
}

#[test]
fn a_new_wait_leaves_what_no_longer_waits_and_what_is_older_than_waits() {
    let mut i = Inbox::new();
    let declined = i.ask_for("deploys", None);
    i.confirm(OwnerIntent::Reject {
        proposal_id: name(&declined),
    });
    let old = i.ask_for("deploys", None);
    i.sql(&format!(
        "UPDATE owner_proposals SET arrived=NULL WHERE id='{}'",
        name(&old)
    ));
    assert_eq!(i.set_wait(None, Some(HOUR))["changed"], 0);
    assert_eq!(i.wait_of(&declined), DAY);
    assert_eq!(i.state_of(&old), "pending");
}

#[test]
fn a_wait_needs_a_passkey_and_a_sensible_length() {
    let mut i = Inbox::new();
    for (topic, seconds, reason) in [
        (None, Some(59), "choose 60 seconds to 30 days"),
        (None, Some(30 * DAY + 1), "choose 60 seconds to 30 days"),
        (None, Some(-1), "choose 60 seconds to 30 days"),
        (Some(String::new()), Some(HOUR), "unknown type of request"),
        (Some("a".repeat(129)), Some(HOUR), "unknown type of request"),
    ] {
        let Fixture {
            service, sid, csrf, ..
        } = &mut i.f;
        let intent = OwnerIntent::SetWait { topic, seconds };
        refused(service.begin_authentication(sid, csrf, intent), reason);
    }
    for seconds in [60, 30 * DAY] {
        assert_eq!(i.set_wait(None, Some(seconds))["state"], "wait_set");
        assert_eq!(i.dashboard()["waits"]["others"], seconds);
    }
    // Starting the check changes nothing. Its answer does, and it is on record.
    let start = i.begin(OwnerIntent::SetWait {
        topic: None,
        seconds: Some(HOUR),
    });
    assert_eq!(i.dashboard()["waits"]["others"], 30 * DAY);
    let response = i.answer(&start);
    i.finish(&start, &response).unwrap();
    assert_eq!(i.dashboard()["waits"]["others"], HOUR);
    let connection = &i.service.authority.connection;
    let last: String = connection
        .query_row(
            "SELECT body FROM audit ORDER BY rowid DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(last.contains("set_wait") && last.contains("3600"), "{last}");
}

#[test]
fn a_question_outlives_a_change_of_the_rules() {
    let mut i = Inbox::new();
    let deploy = i.ask_for("deploys", None);
    let (lamp, _) = i.purchase();
    let other = i.proposed(confirming("books", "books"));
    let same = i.proposed(confirming("music", "vinyl"));
    let change = i.proposed(confirming("music", "music"));
    let ended = i.ask_for("deploys", Some(60));
    i.sql(&format!(
        "UPDATE owner_proposals SET expires=1 WHERE id='{}'",
        name(&ended)
    ));
    assert_eq!(i.approve(&change)["state"], "committed");
    // Only the one about that very rule ends with it.
    let states = [&deploy, &lamp, &other, &same, &ended].map(|r| i.state_of(r));
    assert_eq!(
        states,
        ["pending", "pending", "pending", "expired", "expired"]
    );
    assert_eq!(i.listed().len(), 3);
    assert_eq!(i.wait_of(&deploy), DAY);
    // They can still be answered, each for exactly what it asked.
    assert_eq!(i.approve(&other)["state"], "committed");
    assert_eq!(i.approve(&lamp)["executed"], false);
    assert_eq!(i.approve(&deploy)["kind"], "external");
    assert!(i.listed().is_empty());
}

#[test]
fn revoking_a_grant_ends_the_other_requests_to_revoke_one() {
    let mut i = Inbox::new();
    let mut grants = Vec::new();
    for _ in 0..2 {
        let (lamp, _) = i.purchase();
        i.approve(&lamp);
        grants.push(
            i.call(Command::ApprovalStatus {
                proposal_id: name(&lamp),
            })["grant_id"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    let [first, second] = [0, 1].map(|n| {
        let grant_id = grants[n].clone();
        let mutation = Mutation::RevokeGrant { grant_id };
        let documents = LAMP_WORDS.map(|words| (hash(words), words.into())).into();
        i.propose(ApprovedAction::RuleMutation { mutation }, documents)
    });
    // Neither waits longer than its grant lasts, however long the owner allows.
    for (request, grant) in [(&first, &grants[0]), (&second, &grants[1])] {
        let ends = i.grant_ends(grant);
        assert!(ends <= now() + 300);
        assert_eq!(request["expires_at"], ends);
        assert_eq!(request["review"]["expires_at"], ends);
    }
    // The list says which grant each one is about.
    let requests = i.dashboard()["requests"].take();
    let listed: Vec<_> = requests.as_array().unwrap().iter().rev().collect();
    let about: Vec<_> = listed.iter().map(|r| &r["review"]["grant_id"]).collect();
    assert_eq!(json!(about), json!(grants));
    i.set_wait(None, Some(3 * DAY));
    let status = i.call(Command::ApprovalStatus {
        proposal_id: name(&first),
    });
    assert_eq!(status["expires_at"], first["expires_at"]);
    let deploy = i.ask_for("deploys", None);
    i.approve(&first);
    // The change already ended the other grant as well.
    assert_eq!(i.state_of(&second), "expired");
    assert_eq!(i.state_of(&deploy), "pending");
}

#[test]
fn a_grant_that_ended_is_not_revoked_because_that_ends_the_others() {
    let mut i = Inbox::new();
    let (lamp, _) = i.purchase();
    i.approve(&lamp);
    let status = i.call(Command::ApprovalStatus {
        proposal_id: name(&lamp),
    });
    let grant_id: String = status["grant_id"].as_str().unwrap().into();
    // The agent sees how long it can use the grant, and not how long the question waited.
    assert_eq!(status["expires_at"], i.grant_ends(&grant_id));
    i.sql("UPDATE grants SET body=json_set(body,'$.expires_at',unixepoch())");
    let status = i.call(Command::ApprovalStatus {
        proposal_id: name(&lamp),
    });
    assert_eq!(status["expires_at"], i.grant_ends(&grant_id));
    let revoke = Command::ProposeApproval {
        action: ApprovedAction::RuleMutation {
            mutation: Mutation::RevokeGrant { grant_id },
        },
        documents: LAMP_WORDS.map(|words| (hash(words), words.into())).into(),
        valid_for: None,
    };
    refused(i.send(revoke), "ended revocation target");
}

#[test]
fn a_new_wait_that_moves_a_deadline_changes_the_list() {
    let mut i = Inbox::new();
    i.ask_for("deploys", None);
    let list = i.list();
    // Nothing moves, so a page that shows the list can carry on.
    i.set_wait(Some("external:releases"), Some(HOUR));
    assert_eq!(i.list(), list);
    i.set_wait(Some("external:deploys"), Some(HOUR));
    assert_ne!(i.list(), list);
}

#[test]
fn a_new_passkey_keeps_the_questions_and_a_removed_one_ends_them() {
    let mut i = Inbox::new();
    let deploy = i.ask_for("deploys", None);
    let first = i.dashboard()["passkeys"][0]["id"].as_str().unwrap().into();
    let mut backup = authenticator();
    i.add_passkey(&mut backup);
    assert_eq!(i.state_of(&deploy), "pending");
    assert_eq!(i.listed(), [name(&deploy)]);
    i.f.authenticate(
        &mut backup,
        OwnerIntent::RevokePasskey {
            credential_id: first,
        },
    );
    assert_eq!(i.state_of(&deploy), "expired");
}
