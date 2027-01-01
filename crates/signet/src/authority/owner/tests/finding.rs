//! Finding a request among many: by who sent it, what it is about and its words.
use super::controls::*;
use super::*;

impl Inbox {
    /// One external request with these words, that waits this many seconds.
    fn wait(&mut self, issuer: &str, words: &str, seconds: i64) -> String {
        let action = ApprovedAction::External {
            issuer: issuer.into(),
            request_digest: id(),
            document: hash(words),
        };
        let request = self
            .send(Command::ProposeApproval {
                action,
                documents: BTreeMap::from([(hash(words), words.into())]),
                valid_for: Some(seconds),
            })
            .unwrap();
        request["proposal_id"].as_str().unwrap().into()
    }
    fn waiting_pass(&mut self, name: &str, allowed: Allowed) -> String {
        let starts_at = now();
        let pass = Pass {
            holder: public(&self.agent),
            holder_name: "Print agent".into(),
            checker: "print-shop".into(),
            purpose: "Print a card".into(),
            action: "print".into(),
            parameters: BTreeMap::from([(name.into(), allowed)]),
            uses: 1,
            starts_at,
            ends_at: starts_at + 3600,
        };
        let request = self.propose(ApprovedAction::Pass { pass }, BTreeMap::new());
        request["proposal_id"].as_str().unwrap().into()
    }
    fn find(&mut self, find: &Find) -> Value {
        let (sid, csrf) = (self.sid.clone(), self.csrf.clone());
        self.service.find(&sid, &csrf, find).unwrap()
    }
    fn found(&mut self, find: &Find) -> Vec<String> {
        let found = self.find(find);
        assert!(found["after"].is_null());
        ids(&found)
    }
    fn words(&mut self, text: &str) -> Vec<String> {
        self.found(&Find {
            text: text.into(),
            ..Find::default()
        })
    }
    /// Each group as its agent, what it is about, and how many wait.
    fn groups(&mut self) -> Vec<(String, String, u64)> {
        let groups = self.dashboard()["groups"]["groups"].clone();
        let text = |v: &Value| v.as_str().unwrap().to_owned();
        let groups = groups.as_array().unwrap().iter();
        groups
            .map(|g| {
                let waiting = g["waiting"].as_u64().unwrap();
                (text(&g["client_key"]), text(&g["topic"]), waiting)
            })
            .collect()
    }
    /// The same request `count` times over, as a flood that went around the limit.
    fn flood(&self, count: u32) {
        self.sql(&format!(
            "WITH RECURSIVE n(k) AS (SELECT 1 UNION ALL SELECT k+1 FROM n WHERE k<{count})
             INSERT INTO owner_proposals(id,client,revision,expires,action,review,topic)
             SELECT 'flood'||k,client,revision,expires,action,review,topic
             FROM (SELECT * FROM owner_proposals ORDER BY rowid DESC LIMIT 1),n"
        ));
    }
}
fn ids(page: &Value) -> Vec<String> {
    let requests = page["requests"].as_array().unwrap().iter();
    requests
        .map(|r| r["proposal_id"].as_str().unwrap().into())
        .collect()
}

#[test]
fn words_find_a_request_by_anything_in_it() {
    let mut i = Inbox::new();
    let deploy = i.wait("deploys", "Deploy VERSION 7 to the north site.", 600);
    let refund = i.wait("shop", "Refund order 41 — crème brûlée torch.", 600);
    let lamp = i.purchase().0["proposal_id"].as_str().unwrap().to_owned();
    for (words, found) in [
        ("version", vec![&deploy]),
        // Every word has to be there, in any order.
        ("NORTH  deploy", vec![&deploy]),
        ("north refund", vec![]),
        ("BRÛLÉE", vec![&refund]),
        ("order", vec![&refund]),
        // The issuer, the shop and what the owner calls the agent.
        ("shop", vec![&refund]),
        ("amazon.com lamp", vec![&lamp]),
        ("external", vec![&refund, &deploy]),
        ("personal agent", vec![&lamp, &refund, &deploy]),
        ("  ", vec![&lamp, &refund, &deploy]),
        // The names of the fields are not part of any request.
        ("request_digest", vec![]),
        // Nor is what Signet explains in each of them.
        ("standing rules", vec![]),
        ("%", vec![]),
    ] {
        let found: Vec<String> = found.into_iter().cloned().collect();
        assert_eq!(i.words(words), found, "{words}");
    }
    let agent = public(&i.agent);
    assert_eq!(i.words(&agent[..20]).len(), 3);
    // What is found looks exactly as it does in the list.
    let listed = i.dashboard();
    let found = i.find(&Find::default());
    assert_eq!(found["requests"], listed["requests"]);
    for same in ["list", "policy_revision"] {
        assert_eq!(found[same], listed[same]);
    }
}

#[test]
fn words_find_a_waiting_pass_by_parameter_name_and_allowed_value() {
    let mut i = Inbox::new();
    let starts_at = now();
    let mut propose = |name: &str| {
        let allowed = Allowed::OneOf(vec![json!("indigo")]);
        let pass = Pass {
            holder: public(&i.agent),
            holder_name: "Print agent".into(),
            checker: "print-shop".into(),
            purpose: "Print a card".into(),
            action: "print".into(),
            parameters: BTreeMap::from([(name.into(), allowed)]),
            uses: 1,
            starts_at,
            ends_at: starts_at + 3600,
        };
        let proposal = i.propose(ApprovedAction::Pass { pass }, BTreeMap::new());
        proposal["proposal_id"].as_str().unwrap().to_owned()
    };
    let shade = propose("paperShade");
    let effect = propose("effect");
    let meaning = propose("meaning");

    // All allow indigo. Only the pass with the requested name should match.
    assert_eq!(i.words("InDiGo pApErShAdE"), [shade]);
    assert!(i.words("paperShade amber").is_empty());
    // These words count only where the user chose them as names.
    assert_eq!(i.words("effect indigo"), [effect]);
    assert_eq!(i.words("meaning"), [meaning]);
    assert!(i.words("parameters").is_empty());
}

#[test]
fn words_find_the_agents_fields_inside_an_allowed_pass_value() {
    let mut i = Inbox::new();
    let finish = json!({"layers": [{"effect": "embossed", "meaning": "proof"}]});
    let card = i.waiting_pass("paperFinish", Allowed::OneOf(vec![finish]));
    i.waiting_pass("paperFinish", Allowed::OneOf(vec![json!("satin")]));

    for words in [
        "paperFinish EMBOSSED",
        "proof paperFinish",
        "layers effect meaning",
    ] {
        assert_eq!(i.words(words), [card.clone()], "{words}");
    }
    assert!(i.words("one_of").is_empty());
    assert!(i.words("without asking").is_empty());
}

#[test]
fn words_find_non_string_choices_for_a_pass_parameter() {
    let mut i = Inbox::new();
    let choices = Allowed::OneOf(vec![json!(-12), json!(false), json!(null)]);
    let card = i.waiting_pass("offset", choices);
    for words in ["offset -12", "offset false", "offset null"] {
        assert_eq!(i.words(words), [card.clone()], "{words}");
    }
    assert!(i.words("offset true").is_empty());
}

#[test]
fn words_find_the_upper_limit_of_a_pass_parameter() {
    let mut i = Inbox::new();
    let card = i.waiting_pass("byteLimit", Allowed::UpTo(4_294_967_296));
    let found = i.find(&Find {
        text: "byteLimit 4294967296".into(),
        ..Find::default()
    });
    assert_eq!(ids(&found), [card]);
    assert!(found["after"].is_null());
    // Matching the limit still returns the ordinary summary.
    assert_eq!(found["requests"], i.dashboard()["requests"]);
    assert!(found["requests"][0]["review"].get("parameters").is_none());
    assert!(i.words("up_to").is_empty());
}

#[test]
fn a_search_keeps_to_one_agent_and_topic_and_to_the_owners_list() {
    let mut i = Inbox::new();
    let first = public(&i.agent);
    let deploy = i.wait("deploys", "Ship it.", 600);
    let shop = i.wait("shop", "Ship it.", 600);
    i.rule();
    i.swap();
    let (second, other) = (public(&i.agent), i.wait("deploys", "Ship it.", 600));
    let topic = |topic: &str, client: Option<&String>| Find {
        client_key: client.cloned(),
        topic: Some(topic.into()),
        ..Find::default()
    };
    let deploys = "external:deploys";
    assert_eq!(
        i.found(&topic(deploys, None)),
        [other.clone(), deploy.clone()]
    );
    assert_eq!(i.found(&topic(deploys, Some(&first))), [deploy.clone()]);
    assert_eq!(i.found(&topic("external:shop", None)), [shop.clone()]);
    assert_eq!(i.found(&topic("rule_add", Some(&second))).len(), 0);
    assert_eq!(i.found(&topic("rule_add", None)).len(), 1);
    // A mute hides them here too, and an answer takes them away.
    i.control(OwnerControl::MuteAgent {
        client_key: second,
        seconds: 3600,
    })
    .unwrap();
    assert_eq!(i.found(&topic(deploys, None)), [deploy.clone()]);
    i.confirm(OwnerIntent::Reject {
        proposal_id: deploy,
    });
    assert_eq!(i.words("ship"), [shop]);
}

#[test]
fn the_ones_that_end_soonest_can_come_first() {
    let mut i = Inbox::new();
    let long = i.wait("deploys", "One.", 900);
    let short = i.wait("deploys", "Two.", 60);
    let middle = i.wait("deploys", "Three.", 300);
    let find = |ending| Find {
        ending,
        ..Find::default()
    };
    assert_eq!(
        i.found(&find(false)),
        [middle.clone(), short.clone(), long.clone()]
    );
    assert_eq!(i.found(&find(true)), [short, middle, long]);
}

#[test]
fn a_search_through_a_flood_goes_on_where_it_stopped() {
    for ending in [false, true] {
        let mut i = Inbox::new();
        let needle = i.wait("deploys", "The needle.", 600);
        i.wait("noise", "Hay.", 300);
        i.flood(126);
        // A page that holds the last of them says so.
        let page = i.find(&Find::default());
        assert_eq!((ids(&page).len(), &page["after"]), (128, &Value::Null));
        i.sql("DELETE FROM owner_proposals WHERE id LIKE 'flood%'");
        i.flood(300);
        let find = |text: &str, after| Find {
            text: text.into(),
            ending,
            after,
            ..Find::default()
        };
        // Everything shows once, whatever arrives while the owner reads.
        let (mut after, mut seen) = (None, Vec::new());
        loop {
            let page = i.find(&find("", after));
            assert!(page["requests"].as_array().unwrap().len() <= 128);
            seen.extend(ids(&page));
            after = serde_json::from_value(page["after"].clone()).unwrap();
            if after.is_none() {
                break;
            }
            i.wait("late", "Later.", 60);
        }
        let mut once = seen.clone();
        once.sort();
        once.dedup();
        assert_eq!((once.len(), seen.len()), (302, 302), "ending: {ending}");
        assert!(seen.contains(&needle));
        assert_eq!(i.words("needle"), [needle]);
    }
}

#[test]
fn a_long_search_lets_other_messages_in_between() {
    let mut i = Inbox::new();
    let needle = i.wait("deploys", "The needle.", 600);
    i.wait("noise", &"Hay. ".repeat(1500), 600);
    i.flood(6000);
    let (mut steps, mut found, mut after) = (0, Vec::new(), None);
    loop {
        let start = std::time::Instant::now();
        let page = i.find(&Find {
            text: "needle".into(),
            after,
            ..Find::default()
        });
        // Far above the tenth of a second that it aims for, because tests share a machine.
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        found.extend(ids(&page));
        steps += 1;
        after = serde_json::from_value(page["after"].clone()).unwrap();
        if after.is_none() {
            break;
        }
    }
    assert_eq!(found, [needle]);
    assert!(steps > 1, "the whole flood was read in one step");
}

#[test]
fn groups_count_each_topic_and_no_agent_hides_another_ones() {
    let mut i = Inbox::new();
    let first = public(&i.agent);
    i.rule();
    for _ in 0..3 {
        i.wait("deploys", "Ship it.", 600);
    }
    i.wait("purchase", "Not really one.", 60);
    i.purchase();
    let group = |topic: &str, waiting| (first.clone(), topic.to_owned(), waiting);
    assert_eq!(
        i.groups(),
        [
            group("external:deploys", 3),
            group("external:purchase", 1),
            group("purchase", 1),
            group("rule_add", 1)
        ]
    );
    let groups = i.dashboard()["groups"].clone();
    assert_eq!(groups["more"], false);
    assert_eq!(groups["groups"][1]["agent_label"], "Personal agent");
    // Another agent makes up an issuer for every request.
    i.swap();
    i.wait("noise", "Hay.", 600);
    i.flood(400);
    i.sql("UPDATE owner_proposals SET topic='external:'||id WHERE id LIKE 'flood%'");
    let shown = i.groups();
    assert_eq!(shown.len(), 128);
    assert_eq!(i.dashboard()["groups"]["more"], true);
    for topic in [
        "external:deploys",
        "external:purchase",
        "purchase",
        "rule_add",
    ] {
        assert!(
            shown.iter().any(|g| g.0 == first && g.1 == topic),
            "{topic}"
        );
    }
    // A mute takes that agent's groups off, like its requests.
    let client_key = public(&i.agent);
    i.control(OwnerControl::MuteAgent {
        client_key,
        seconds: 3600,
    })
    .unwrap();
    assert_eq!(i.groups().len(), 4);
}

#[test]
fn one_passkey_check_declines_a_whole_group_and_nothing_else() {
    let mut i = Inbox::new();
    let shop = i.wait("shop", "Refund it.", 600);
    for _ in 0..3 {
        i.wait("deploys", "Ship it.", 600);
    }
    let client_key = Some(public(&i.agent));
    i.swap();
    let other = i.wait("deploys", "Ship it.", 600);
    let (list, through) = (i.list(), i.dashboard()["newest"].as_i64().unwrap());
    i.swap();
    let late = i.wait("deploys", "Ship it.", 600);
    let decline = |client_key| OwnerIntent::RejectWaiting {
        client_key,
        topic: Some("external:deploys".into()),
        through,
        list: list.clone(),
    };
    let begun = i.begin(decline(client_key.clone()));
    assert_eq!(begun["review"]["requests"], 3);
    assert_eq!(begun["review"]["topic"], "external:deploys");
    let done = i.confirm(decline(client_key));
    assert_eq!(done["declined"], 3);
    let mut left = vec![shop.clone(), other.clone(), late.clone()];
    left.sort();
    assert_eq!(i.listed(), left);
    // Without an agent, it covers that topic from all of them.
    assert_eq!(i.confirm(decline(None))["declined"], 1);
    let mut left = vec![shop, late];
    left.sort();
    assert_eq!(i.listed(), left);
}

#[test]
fn only_the_signed_in_owner_can_search_and_only_for_something_short() {
    let mut i = Inbox::new();
    let (sid, csrf) = (i.sid.clone(), i.csrf.clone());
    let (visitor, session) = i.service.session(None).unwrap();
    let visitor_csrf = session["csrf"].as_str().unwrap().to_owned();
    let mut find = Find::default();
    for (sid, csrf) in [(&visitor, &visitor_csrf), (&sid, &visitor_csrf)] {
        assert!(i.service.find(sid, csrf, &find).is_err());
    }
    find.text = "é".repeat(200);
    i.service.find(&sid, &csrf, &find).unwrap();
    find.text.push('x');
    refused(
        i.service.find(&sid, &csrf, &find),
        "look for something shorter",
    );
}

#[test]
fn older_requests_get_their_topic_when_the_service_opens() {
    let mut i = Inbox::new();
    i.wait("deploys", "Ship it.", 600);
    i.rule();
    let before = i.groups();
    let connection = &i.service.authority.connection;
    connection
        .execute_batch(
            "DROP INDEX owner_proposals_inbox;
             ALTER TABLE owner_proposals DROP COLUMN topic;",
        )
        .unwrap();
    proposals::schema(connection).unwrap();
    assert_eq!(i.groups(), before);
    assert_eq!(before.len(), 2);
}
