//! What the owner sees and can do while a changed rule waits to allow more.
use super::controls::*;
use super::repeats::name;
use super::waits::confirming;
use super::*;

const DAY: i64 = 86_400;

impl Inbox {
    /// Asks to change the rule for lamps, which the owner approves. Without an amount, that
    /// removes the rule.
    fn lamps(&mut self, version: Option<u64>, up_to: Option<u64>) -> Value {
        let rule_id = String::from("lamps");
        let rule = up_to.map(|max_total_minor| Rule::SpendLimit {
            merchant: "amazon.com".into(),
            currency: "USD".into(),
            requirements_digest: hash(LAMP_WORDS[0]),
            max_total_minor,
        });
        let mutation = match (version, rule) {
            (None, rule) => Mutation::Add {
                rule_id,
                rule: rule.unwrap(),
            },
            (Some(expected_version), Some(rule)) => Mutation::Edit {
                rule_id,
                expected_version,
                rule,
            },
            (Some(expected_version), None) => Mutation::Remove {
                rule_id,
                expected_version,
            },
        };
        let words = BTreeMap::from([(hash(LAMP_WORDS[0]), LAMP_WORDS[0].into())]);
        let asked = self.propose(ApprovedAction::RuleMutation { mutation }, words);
        let done = self.approve(&asked);
        assert_eq!(done["state"], "committed");
        done
    }
    fn first_rule(&mut self) -> Value {
        self.dashboard()["rules"][0].take()
    }
    /// Puts back the first rule, as the page would from what it shows.
    fn back(&mut self) -> OwnerIntent {
        let rule = self.first_rule();
        OwnerIntent::PutRuleBack {
            rule_id: rule["id"].as_str().unwrap().into(),
            version: rule["version"].as_u64().unwrap(),
            to: rule["change"]["to"].as_u64().unwrap(),
        }
    }
    fn set_delay(&mut self, seconds: i64) -> Value {
        self.confirm(OwnerIntent::SetRuleDelay { seconds })
    }
    fn refused_check(&mut self, intent: OwnerIntent, reason: &str) {
        let Fixture {
            service, sid, csrf, ..
        } = &mut self.f;
        refused(service.begin_authentication(sid, csrf, intent), reason);
    }
    /// Lets all that waits to allow more start.
    fn all_start(&self) {
        self.sql("UPDATE earlier_rules SET until=1");
    }
}

#[test]
fn the_owner_sees_each_change_until_it_counts_in_full() {
    let mut i = Inbox::new();
    let from = i.lamps(None, Some(5000))["allows_more_from"].clone();
    assert!((now() + 2 * DAY - from.as_i64().unwrap()).abs() < 60);
    let rule = i.first_rule();
    assert_eq!(
        rule["change"],
        json!({"from":from,"new":true,"before":null,"to":0})
    );
    assert_eq!(rule["review"]["total_minor"], "5000");
    i.all_start();
    assert_eq!(i.first_rule()["change"], Value::Null);

    i.lamps(Some(1), Some(8000));
    let rule = i.first_rule();
    assert_eq!(rule["review"]["total_minor"], "8000");
    assert_eq!(rule["change"]["new"], false);
    assert_eq!(rule["change"]["before"]["total_minor"], "5000");
    assert_eq!(rule["change"]["before"]["requirements"], LAMP_WORDS[0]);
    i.all_start();

    // A removed rule stays in view for as long as what that allows waits.
    i.lamps(Some(2), None);
    let rule = i.first_rule();
    assert_eq!(
        (&rule["rule"], &rule["review"]),
        (&json!(null), &json!(null))
    );
    assert_eq!(rule["change"]["before"]["total_minor"], "8000");
    assert_eq!(i.call(Command::Snapshot)["rules"], json!([]));
    i.all_start();
    assert_eq!(i.dashboard()["rules"], json!([]));
}

#[test]
fn a_rule_can_be_put_back_until_its_change_counts() {
    let mut i = Inbox::new();
    i.lamps(None, Some(5000));
    i.all_start();
    let gone = "this change already counts in full";
    let back = OwnerIntent::PutRuleBack {
        rule_id: "lamps".into(),
        version: 1,
        to: 0,
    };
    i.refused_check(back, gone);
    i.lamps(Some(1), Some(8000));
    let back = i.back();
    let other = i.proposed(confirming("books", "books"));
    let mutation = Mutation::Remove {
        rule_id: "lamps".into(),
        expected_version: 2,
    };
    let words = BTreeMap::from([(hash(LAMP_WORDS[0]), LAMP_WORDS[0].into())]);
    let change = i.propose(ApprovedAction::RuleMutation { mutation }, words);

    // The review shows the rule that comes back, and starting it changes nothing yet.
    let start = i.begin(back);
    assert_eq!(start["review"]["after"]["total_minor"], "5000");
    assert_eq!(i.first_rule()["review"]["total_minor"], "8000");
    let answer = i.answer(&start);
    let before = i.dashboard()["policy_revision"].as_u64().unwrap();
    let done = i.finish(&start, &answer).unwrap();
    assert_eq!(
        done,
        json!({"state":"put_back","policy_revision":before + 1})
    );
    let rule = i.first_rule();
    assert_eq!(rule["review"]["total_minor"], "5000");
    assert_eq!(
        (&rule["version"], &rule["change"]),
        (&json!(3), &json!(null))
    );
    // As after any other change, only the question about that same rule ends.
    assert_eq!(i.state_of(&other), "pending");
    assert_eq!(i.state_of(&change), "expired");

    // A removed rule comes back, and one that was new goes.
    i.lamps(Some(3), None);
    let back = i.back();
    i.confirm(back);
    assert_eq!(i.first_rule()["review"]["total_minor"], "5000");
    assert_eq!(i.first_rule()["version"], 5);
    i.approve(&other);
    let rules = i.dashboard()["rules"].take();
    assert_eq!(rules[0]["id"], "books");
    let back = i.back();
    i.confirm(back);
    assert_eq!(i.first_rule()["id"], "lamps");
    assert_eq!(i.dashboard()["rules"].as_array().unwrap().len(), 1);
}

#[test]
fn a_change_that_starts_during_the_passkey_check_stays() {
    let mut i = Inbox::new();
    i.lamps(None, Some(5000));
    let back = i.back();
    let start = i.begin(back);
    i.all_start();
    let answer = i.answer(&start);
    let done = i.finish(&start, &answer);
    refused(done, "this change already counts in full");
    assert_eq!(i.first_rule()["review"]["total_minor"], "5000");
}

#[test]
fn a_page_that_is_behind_puts_nothing_back() {
    let mut i = Inbox::new();
    i.lamps(None, Some(5000));
    i.all_start();
    i.lamps(Some(1), Some(4000));
    let behind = i.back();
    i.lamps(Some(2), Some(8000));
    let again = "this rule changed again";
    i.refused_check(behind, again);
    // The rule from before both changes comes back, unless its time ends in between.
    let back = i.back();
    let start = i.begin(back.clone());
    assert_eq!(start["review"]["after"]["total_minor"], "5000");
    i.sql("UPDATE earlier_rules SET until=1 WHERE version=1");
    let answer = i.answer(&start);
    refused(i.finish(&start, &answer), again);
    i.refused_check(back, again);
    assert_eq!(i.first_rule()["change"]["before"]["total_minor"], "4000");
    let back = i.back();
    i.confirm(back);
    let rule = i.first_rule();
    assert_eq!(rule["review"]["total_minor"], "4000");
    assert_eq!(rule["change"], Value::Null);
}

#[test]
fn a_rule_request_keeps_the_time_that_it_waited_until() {
    let mut i = Inbox::new();
    let books = i.proposed(confirming("books", "books"));
    i.approve(&books);
    let status = i.call(Command::ApprovalStatus {
        proposal_id: name(&books),
    });
    assert_eq!(status["state"], "committed");
    assert_eq!(status["expires_at"], books["expires_at"]);
}

#[test]
fn a_shorter_delay_waits_as_well() {
    let mut i = Inbox::new();
    let usual = json!({"seconds":2 * DAY,"next":null});
    assert_eq!(i.dashboard()["rule_delay"], usual);
    for seconds in [-1, 30 * DAY + 1] {
        i.refused_check(
            OwnerIntent::SetRuleDelay { seconds },
            "choose up to 30 days",
        );
    }
    // Longer counts at once.
    let set = i.set_delay(3 * DAY);
    assert_eq!(set, json!({"state":"rule_delay_set","from":null}));
    let from = i.lamps(None, Some(5000))["allows_more_from"].clone();
    assert!((now() + 3 * DAY - from.as_i64().unwrap()).abs() < 60);

    let from = i.set_delay(0)["from"].as_i64().unwrap();
    assert!((now() + 3 * DAY - from).abs() < 60);
    let next = json!({"seconds":3 * DAY,"next":{"seconds":0,"from":from}});
    assert_eq!(i.dashboard()["rule_delay"], next);
    let more = i.lamps(Some(1), Some(6000))["allows_more_from"].clone();
    assert!(more.as_i64().unwrap() >= from - 60);
    // Choosing another short one starts its wait again, and the long one cancels it.
    let again = i.set_delay(DAY)["from"].as_i64().unwrap();
    assert!((now() + 3 * DAY - again).abs() < 60);
    assert_eq!(i.set_delay(3 * DAY)["from"], Value::Null);
    let set = json!({"seconds":3 * DAY,"next":null});
    assert_eq!(i.dashboard()["rule_delay"], set);

    i.set_delay(0);
    i.sql("UPDATE meta SET value=json_set(value,'$.until',1) WHERE key='rule_delay'");
    assert_eq!(
        i.dashboard()["rule_delay"],
        json!({"seconds":0,"next":null})
    );
    // What waited from before still does, also after another change of the same rule.
    let kept = i.lamps(Some(2), Some(7000))["allows_more_from"].clone();
    assert_eq!(kept, more);
    i.sql("UPDATE earlier_rules SET until=until-60 WHERE version=0");
    assert_eq!(i.first_rule()["change"]["from"], more);
    i.all_start();
    let now = i.lamps(Some(3), Some(9000));
    assert_eq!(now["allows_more_from"], Value::Null);
    assert_eq!(i.first_rule()["change"], Value::Null);
    assert_eq!(i.set_delay(30 * DAY)["from"], Value::Null);
}
