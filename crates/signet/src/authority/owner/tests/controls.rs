//! Stopping, muting and blocking agents, and declining many requests at once.
use super::*;
use queue::UNDO_SECONDS;

struct Inbox {
    f: Fixture,
    auth: Authenticator,
    other: SigningKey,
}
impl std::ops::Deref for Inbox {
    type Target = Fixture;
    fn deref(&self) -> &Fixture {
        &self.f
    }
}
impl std::ops::DerefMut for Inbox {
    fn deref_mut(&mut self) -> &mut Fixture {
        &mut self.f
    }
}
impl Inbox {
    /// A signed-in owner and two registered agents.
    fn new() -> Self {
        let mut f = Fixture::new();
        let other = SigningKey::generate(&mut UnwrapErr(SysRng));
        f.service.authority.config.agent_keys.push(public(&other));
        let mut auth = authenticator();
        f.enroll(&mut auth);
        f.authenticate(&mut auth, OwnerIntent::Login);
        Self { f, auth, other }
    }
    fn agent_key(&self) -> String {
        public(&self.f.agent)
    }
    /// Speak as the other agent.
    fn swap(&mut self) {
        std::mem::swap(&mut self.f.agent, &mut self.other);
    }
    fn confirm(&mut self, intent: OwnerIntent) -> Value {
        self.f.authenticate(&mut self.auth, intent)
    }
    fn control(&mut self, control: OwnerControl) -> Result<Value> {
        self.f.service.control(&self.f.sid, &self.f.csrf, &control)
    }
    fn dashboard(&mut self) -> Value {
        self.f.service.dashboard(&self.f.sid, &self.f.csrf).unwrap()
    }
    fn list(&mut self) -> String {
        self.dashboard()["list"].as_str().unwrap().into()
    }
    fn listed(&mut self) -> Vec<String> {
        let mut ids: Vec<String> = self.dashboard()["requests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["proposal_id"].as_str().unwrap().into())
            .collect();
        ids.sort();
        ids
    }
    fn state(&mut self, id: &str) -> Value {
        self.call(Command::ApprovalStatus {
            proposal_id: id.into(),
        })["state"]
            .clone()
    }
    fn send(&mut self, command: Command) -> Result<Value> {
        let signed = self.agent_message(command);
        self.service.agent_request(&signed)
    }
    fn undo_ended(&self) {
        self.sql("UPDATE queue_declines SET undo_until=0");
    }
    fn sql(&self, statement: &str) {
        let connection = &self.service.authority.connection;
        connection.execute(statement, []).unwrap();
    }
}
fn sorted<const N: usize>(ids: [&String; N]) -> Vec<String> {
    let mut ids = ids.map(String::clone).to_vec();
    ids.sort();
    ids
}
fn refused(result: Result<Value>, reason: &str) {
    let error = result.unwrap_err().to_string();
    assert!(error.contains(reason), "{error}");
}
fn ask() -> Command {
    Command::ProposeApproval {
        action: ApprovedAction::RuleMutation {
            mutation: Mutation::Add {
                rule_id: id(),
                rule: Rule::RequireConfirmation { category: None },
            },
        },
        documents: BTreeMap::new(),
        valid_for: None,
    }
}

#[test]
fn stopping_refuses_new_requests_until_a_passkey_resumes_them() {
    let mut i = Inbox::new();
    let waiting = i.external();
    assert_eq!(i.dashboard()["stopped"], false);
    for _ in 0..2 {
        i.control(OwnerControl::StopRequests).unwrap();
    }
    assert_eq!(i.dashboard()["stopped"], true);
    refused(i.send(ask()), "the owner stopped new requests");
    i.swap();
    refused(i.send(ask()), "the owner stopped new requests");
    i.swap();
    // What waited still does, and the owner can still answer it.
    assert_eq!(i.listed(), sorted([&waiting]));
    let approve = OwnerIntent::Approve {
        proposal_id: waiting.clone(),
    };
    i.confirm(approve);
    assert_eq!(i.state(&waiting), "approved");

    // Only a verified passkey starts them again.
    let begin = i.begin(OwnerIntent::ResumeRequests);
    refused(i.send(ask()), "the owner stopped new requests");
    let response = {
        let Inbox { f, auth, .. } = &mut i;
        f.response(auth, &begin)
    };
    i.finish(&begin, &response).unwrap();
    assert_eq!(i.dashboard()["stopped"], false);
    i.send(ask()).unwrap();
}

#[test]
fn a_muted_agent_waits_unseen_and_hides_no_one_else() {
    let mut i = Inbox::new();
    let quiet = i.external();
    i.swap();
    let noisy = [i.external(), i.external()];
    let client_key = i.agent_key();
    let mute = |seconds| OwnerControl::MuteAgent {
        client_key: client_key.clone(),
        seconds,
    };
    for seconds in [0, 59, 30 * 86_400 + 1, i64::MAX, -1] {
        refused(i.control(mute(seconds)), "one minute to 30 days");
    }
    let until = i.control(mute(3600)).unwrap()["muted_until"].clone();
    // A shorter mute would show its requests sooner, which takes a passkey.
    assert_eq!(i.control(mute(60)).unwrap()["muted_until"], until);
    assert_eq!(i.listed(), sorted([&quiet]));
    let dashboard = i.dashboard();
    assert_eq!(dashboard["waiting"], 1);
    assert_eq!(dashboard["agents"][1]["waiting"], 2);
    assert_eq!(dashboard["agents"][1]["muted_until"], until);
    let page = {
        let Fixture {
            service, sid, csrf, ..
        } = &mut i.f;
        service.requests(sid, csrf, i64::MAX).unwrap()
    };
    assert_eq!(page["waiting"], 1);
    assert_eq!(page["requests"].as_array().unwrap().len(), 1);
    // The agent isn't told, can still ask, and gets no approval by it.
    assert_eq!(i.state(&noisy[0]), "pending");
    let late = i.external();
    assert_eq!(i.listed(), sorted([&quiet]));
    i.confirm(OwnerIntent::UnmuteAgent {
        client_key: client_key.clone(),
    });
    let all = sorted([&quiet, &noisy[0], &noisy[1], &late]);
    assert_eq!(i.listed(), all);
    // A mute ends by itself.
    i.control(mute(60)).unwrap();
    assert_eq!(i.listed(), [quiet]);
    i.sql("UPDATE queue_agents SET muted_until=1");
    assert_eq!(i.listed(), all);
    assert!(i.dashboard()["agents"][1]["muted_until"].is_null());
}

#[test]
fn a_blocked_agent_is_refused_everywhere_until_a_passkey_unblocks_it() {
    let mut i = Inbox::new();
    let approved = i.external();
    i.confirm(OwnerIntent::Approve {
        proposal_id: approved.clone(),
    });
    // A purchase that the owner approved, but that the executor hasn't reserved.
    let (bought, purchase) = i.purchase();
    let bought = bought["proposal_id"].as_str().unwrap().to_owned();
    i.confirm(OwnerIntent::Approve {
        proposal_id: bought.clone(),
    });
    let status = i.call(Command::ApprovalStatus {
        proposal_id: bought,
    });
    let consume = Command::ConsumePurchase {
        grant_id: status["grant_id"].as_str().unwrap().into(),
        purchase,
    };
    let waiting = [i.external(), i.external()];
    let just_declined = i.external();
    i.confirm(OwnerIntent::Reject {
        proposal_id: just_declined,
    });
    let batch = i.dashboard()["undo"][0]["batch"].clone();
    i.swap();
    let other = i.external();
    i.swap();

    let client_key = i.agent_key();
    let block = OwnerControl::BlockAgent {
        client_key: client_key.clone(),
    };
    assert_eq!(i.control(block.clone()).unwrap()["declined"], 2);
    assert_eq!(i.control(block).unwrap()["declined"], 0);
    assert_eq!(i.listed(), sorted([&other]));
    let dashboard = i.dashboard();
    assert_eq!(dashboard["agents"][0]["blocked"], true);
    assert_eq!(dashboard["agents"][1]["blocked"], false);
    let undo = OwnerControl::UndoDecline {
        batch: batch.as_str().unwrap().into(),
    };
    refused(i.control(undo), "too late to undo");
    // Not even an approval that it never collected, or a grant that it already has.
    let answer = Command::ApprovalStatus {
        proposal_id: approved.clone(),
    };
    for command in [ask(), Command::Snapshot, answer] {
        refused(i.send(command), "the owner blocked this agent");
    }
    let signed = i.executor_message(consume.clone());
    refused(
        i.service.agent_request(&signed),
        "the owner blocked this agent",
    );
    i.swap();
    assert_eq!(i.state(&other), "pending");
    i.swap();

    i.confirm(OwnerIntent::UnblockAgent { client_key });
    for id in &waiting {
        assert_eq!(i.state(id), "rejected");
    }
    let signed = i.executor_message(consume);
    i.service.agent_request(&signed).unwrap();
    i.send(ask()).unwrap();
}

#[test]
fn one_passkey_check_declines_exactly_the_requests_that_were_picked() {
    let mut i = Inbox::new();
    let ids: Vec<String> = (0..4).map(|_| i.external()).collect();
    let rule = i.rule()["proposal_id"].as_str().unwrap().to_owned();
    // One of them ends while the owner is picking.
    i.sql(&format!(
        "UPDATE owner_proposals SET expires=1 WHERE id='{}'",
        ids[2]
    ));
    let done = i.confirm(OwnerIntent::RejectSelected {
        proposal_ids: vec![
            ids[0].clone(),
            ids[2].clone(),
            rule.clone(),
            "unknown".into(),
        ],
    });
    assert_eq!(done["state"], "rejected");
    assert_eq!(done["declined"], 2);
    assert_eq!(i.listed(), sorted([&ids[1], &ids[3]]));
    i.undo_ended();
    for (id, state) in [
        (&ids[0], "rejected"),
        (&ids[1], "pending"),
        (&ids[2], "expired"),
        (&ids[3], "pending"),
        (&rule, "rejected"),
    ] {
        assert_eq!(i.state(id), state);
    }
    // Nothing left to decline is not a success.
    let begin = i.begin(OwnerIntent::RejectSelected {
        proposal_ids: vec![ids[0].clone()],
    });
    let response = {
        let Inbox { f, auth, .. } = &mut i;
        f.response(auth, &begin)
    };
    refused(i.finish(&begin, &response), NOT_WAITING);
    for proposal_ids in [vec![], vec![id(); SELECTED_LIMIT + 1]] {
        let intent = OwnerIntent::RejectSelected { proposal_ids };
        let Fixture {
            service, sid, csrf, ..
        } = &mut i.f;
        refused(
            service.begin_authentication(sid, csrf, intent),
            "pick 1 to 500 requests",
        );
    }
}

#[test]
fn declining_everything_never_reaches_a_request_the_owner_did_not_see() {
    for one_agent in [true, false] {
        let mut i = Inbox::new();
        i.swap();
        let other = i.external();
        i.swap();
        let seen = i.external();
        let dashboard = i.dashboard();
        let after_the_page = i.external();
        let client_key = one_agent.then(|| i.agent_key());
        let through = if one_agent {
            &dashboard["agents"][0]["newest"]
        } else {
            &dashboard["newest"]
        };
        let begin = i.begin(OwnerIntent::RejectWaiting {
            client_key,
            through: through.as_i64().unwrap(),
            list: dashboard["list"].as_str().unwrap().into(),
        });
        assert_eq!(begin["review"]["requests"], if one_agent { 1 } else { 2 });
        let during_the_check = i.external();
        let response = {
            let Inbox { f, auth, .. } = &mut i;
            f.response(auth, &begin)
        };
        i.finish(&begin, &response).unwrap();
        let mut left = vec![after_the_page, during_the_check];
        if one_agent {
            left.push(other.clone());
        }
        left.sort();
        assert_eq!(i.listed(), left);
        assert!(!left.contains(&seen));
    }
    // What a mute hides was not on the list, so only naming the agent declines it.
    let mut i = Inbox::new();
    let shown = i.external();
    i.swap();
    let hidden = i.external();
    let client_key = i.agent_key();
    i.control(OwnerControl::MuteAgent {
        client_key: client_key.clone(),
        seconds: 3600,
    })
    .unwrap();
    let list = i.list();
    let everything = |client_key| OwnerIntent::RejectWaiting {
        client_key,
        through: i64::MAX,
        list: list.clone(),
    };
    // What a mute hides can't be opened from a list that still shows it either.
    let mut open = |id: &String| {
        let Fixture {
            service, sid, csrf, ..
        } = &mut i.f;
        service.request(sid, csrf, id)
    };
    open(&shown).unwrap();
    refused(open(&hidden), NOT_WAITING);
    assert_eq!(i.confirm(everything(None))["declined"], 1);
    assert_eq!(i.state(&hidden), "pending");
    assert_eq!(i.dashboard()["agents"][1]["waiting"], 1);
    assert_eq!(i.confirm(everything(Some(client_key)))["declined"], 1);
    i.undo_ended();
    assert_eq!(i.state(&hidden), "rejected");
    i.swap();
    assert_eq!(i.state(&shown), "rejected");
}

#[test]
fn a_decline_can_be_undone_only_until_the_agent_gets_it() {
    let mut i = Inbox::new();
    let ids = [i.external(), i.external(), i.external()];
    let decline = OwnerIntent::RejectSelected {
        proposal_ids: ids.to_vec(),
    };
    let done = i.confirm(decline.clone());
    let left = done["undo_until"].as_i64().unwrap() - now();
    assert!((UNDO_SECONDS - 2..=UNDO_SECONDS).contains(&left));
    assert!(i.listed().is_empty());
    let offered = i.dashboard()["undo"].clone();
    assert_eq!(offered[0]["batch"], done["batch"]);
    assert_eq!(offered[0]["declined"], 3);
    for id in &ids {
        let status = i.call(Command::ApprovalStatus {
            proposal_id: id.clone(),
        });
        assert_eq!(status["state"], "pending", "the no can still be undone");
        assert!(status.get("approval").is_none());
        // Undoing is the only way back: nothing approves it meanwhile.
        let approve = OwnerIntent::Approve {
            proposal_id: id.clone(),
        };
        let Fixture {
            service, sid, csrf, ..
        } = &mut i.f;
        refused(
            service.begin_authentication(sid, csrf, approve),
            NOT_WAITING,
        );
    }
    // One of them expires on its own. Undoing never gives it more time.
    i.sql(&format!(
        "UPDATE owner_proposals SET expires=1 WHERE id='{}'",
        ids[2]
    ));
    assert_eq!(i.state(&ids[2]), "rejected");
    let undo = |done: &Value| OwnerControl::UndoDecline {
        batch: done["batch"].as_str().unwrap().into(),
    };
    assert_eq!(i.control(undo(&done)).unwrap()["restored"], 2);
    assert_eq!(i.listed(), sorted([&ids[0], &ids[1]]));
    assert!(i.dashboard()["undo"].as_array().unwrap().is_empty());
    refused(i.control(undo(&done)), "too late to undo");

    let done = i.confirm(decline);
    i.undo_ended();
    refused(i.control(undo(&done)), "too late to undo");
    assert!(i.dashboard()["undo"].as_array().unwrap().is_empty());
    assert_eq!(i.state(&ids[0]), "rejected");
    assert!(i.listed().is_empty());

    // A rule change ends every request, declined or not.
    let last = i.external();
    let rule = i.rule()["proposal_id"].as_str().unwrap().to_owned();
    let done = i.confirm(OwnerIntent::Reject {
        proposal_id: last.clone(),
    });
    i.confirm(OwnerIntent::Approve { proposal_id: rule });
    refused(i.control(undo(&done)), "too late to undo");
    assert_eq!(i.state(&last), "rejected");
}

#[test]
fn declining_everything_never_reaches_a_request_that_came_back_to_the_list() {
    let comes_back: [fn(&mut Inbox, String); 4] = [
        // An undo in another tab.
        |i, batch| {
            i.control(OwnerControl::UndoDecline { batch }).unwrap();
        },
        // A mute that ends by itself.
        |i, _| i.sql("UPDATE queue_agents SET muted_until=1"),
        // The same, while another mute begins.
        |i, _| {
            i.sql("UPDATE queue_agents SET muted_until=1");
            let client_key = public(&i.f.executor);
            let agents = &mut i.f.service.authority.config.agent_keys;
            agents.push(client_key.clone());
            let nobody = OwnerControl::MuteAgent {
                client_key,
                seconds: 60,
            };
            i.control(nobody).unwrap();
        },
        // A mute that the owner ends in another tab.
        |i, _| {
            let client_key = public(&i.other);
            i.confirm(OwnerIntent::UnmuteAgent { client_key });
        },
    ];
    for comes_back in comes_back {
        let mut i = Inbox::new();
        let seen = i.external();
        let declined = i.external();
        let batch = i.confirm(OwnerIntent::Reject {
            proposal_id: declined,
        })["batch"]
            .as_str()
            .unwrap()
            .to_owned();
        i.swap();
        i.external();
        let client_key = i.agent_key();
        i.swap();
        i.control(OwnerControl::MuteAgent {
            client_key,
            seconds: 60,
        })
        .unwrap();
        assert_eq!(i.listed(), [seen]);
        let everything = |list| OwnerIntent::RejectWaiting {
            client_key: None,
            through: i64::MAX,
            list,
        };
        let before = i.list();
        let more = {
            let Fixture {
                service, sid, csrf, ..
            } = &mut i.f;
            service.requests(sid, csrf, i64::MAX).unwrap()
        };
        assert_eq!(more["list"], json!(before));
        let page = everything(before.clone());
        // A new request doesn't change the name: `through` already leaves it out.
        i.external();
        assert_eq!(i.list(), before);
        comes_back(&mut i, batch);
        let listed = i.listed();
        assert_eq!(listed.len(), 3);
        for id in &listed {
            let Fixture {
                service, sid, csrf, ..
            } = &mut i.f;
            service.request(sid, csrf, id).unwrap();
        }
        let begin = {
            let Fixture {
                service, sid, csrf, ..
            } = &mut i.f;
            service.begin_authentication(sid, csrf, page)
        };
        refused(begin, "your list changed");
        let list = i.list();
        assert_eq!(i.confirm(everything(list))["declined"], 3);
    }
}

#[test]
fn an_undo_never_puts_a_queue_above_its_limit() {
    let mut i = Inbox::new();
    let last = (0..32).map(|_| i.external()).last().unwrap();
    let done = i.confirm(OwnerIntent::Reject { proposal_id: last });
    let another = || {
        let text = id();
        Command::ProposeApproval {
            action: ApprovedAction::External {
                issuer: "local-agent".into(),
                request_digest: hash(&text),
                document: hash(&text),
            },
            documents: BTreeMap::from([(hash(&text), text)]),
            valid_for: None,
        }
    };
    // The declined one can still come back, so its place isn't free yet.
    refused(i.send(another()), "pending proposal limit");
    i.control(OwnerControl::UndoDecline {
        batch: done["batch"].as_str().unwrap().into(),
    })
    .unwrap();
    assert_eq!(i.listed().len(), 32);
    let list = i.list();
    i.confirm(OwnerIntent::RejectWaiting {
        client_key: None,
        through: i64::MAX,
        list,
    });
    refused(i.send(another()), "pending proposal limit");
    i.undo_ended();
    i.send(another()).unwrap();
}

#[test]
fn a_block_declines_only_what_still_waits() {
    let mut i = Inbox::new();
    let (superseded, expired) = (i.external(), i.external());
    i.sql(&format!(
        "UPDATE owner_proposals SET revision=revision-1 WHERE id='{superseded}'"
    ));
    i.sql(&format!(
        "UPDATE owner_proposals SET expires=1 WHERE id='{expired}'"
    ));
    let waiting = i.external();
    let client_key = i.agent_key();
    let block = OwnerControl::BlockAgent {
        client_key: client_key.clone(),
    };
    assert_eq!(i.control(block).unwrap()["declined"], 1);
    i.confirm(OwnerIntent::UnblockAgent { client_key });
    for (id, state) in [
        (superseded, "expired"),
        (expired, "expired"),
        (waiting, "rejected"),
    ] {
        assert_eq!(i.state(&id), state);
    }
}

#[test]
fn the_controls_need_a_signed_in_owner_and_a_registered_agent() {
    let mut i = Inbox::new();
    i.external();
    let stranger = "a".repeat(64);
    let controls = [
        OwnerControl::StopRequests,
        OwnerControl::MuteAgent {
            client_key: i.agent_key(),
            seconds: 60,
        },
        OwnerControl::BlockAgent {
            client_key: i.agent_key(),
        },
    ];
    let (visitor, session) = i.service.session(None).unwrap();
    let visitor_csrf = session["csrf"].as_str().unwrap().to_owned();
    for control in &controls {
        let (sid, csrf) = (i.sid.clone(), i.csrf.clone());
        refused(
            i.service.control(&visitor, &visitor_csrf, control),
            "sign in with your passkey",
        );
        refused(i.service.control(&sid, "wrong", control), "CSRF");
        refused(i.service.control(&visitor, &csrf, control), "CSRF");
    }
    for control in [
        OwnerControl::MuteAgent {
            client_key: stranger.clone(),
            seconds: 60,
        },
        OwnerControl::BlockAgent {
            client_key: stranger.clone(),
        },
    ] {
        refused(i.control(control), "unregistered client");
    }
    for intent in [
        OwnerIntent::RejectWaiting {
            client_key: Some(stranger.clone()),
            through: i64::MAX,
            list: i.list(),
        },
        OwnerIntent::UnmuteAgent {
            client_key: stranger.clone(),
        },
        OwnerIntent::UnblockAgent {
            client_key: stranger,
        },
    ] {
        let Fixture {
            service, sid, csrf, ..
        } = &mut i.f;
        refused(
            service.begin_authentication(sid, csrf, intent),
            "unregistered client",
        );
    }
    let dashboard = i.dashboard();
    assert_eq!(dashboard["stopped"], false);
    assert_eq!(dashboard["agents"][0]["blocked"], false);
    assert_eq!(dashboard["waiting"], 1);
}

#[test]
fn the_controls_survive_a_restart_and_leave_an_audit_record() {
    let mut i = Inbox::new();
    let client_key = i.agent_key();
    i.control(OwnerControl::StopRequests).unwrap();
    i.control(OwnerControl::BlockAgent { client_key }).unwrap();
    let path = i.f._dir.path().join("authority.sqlite");
    let config = i.service.authority.config.clone();
    // The pinned file knows only the first agent, as it did when it was created.
    let first = AuthorityConfig {
        agent_keys: config.agent_keys[..1].to_vec(),
        ..config
    };
    let mut reopened = Authority::open(&path, first).unwrap();
    let signed = i.agent_message(ask());
    refused(reopened.handle(&signed), "the owner blocked this agent");
    assert!(queue::stopped(&reopened.connection).unwrap());
    let records: Vec<String> = reopened
        .connection
        .prepare("SELECT body FROM audit WHERE event='owner_control' ORDER BY sequence")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<std::result::Result<_, _>>()
        .unwrap();
    assert_eq!(records.len(), 2);
    assert!(records[0].contains("stop_requests"));
    assert!(records[1].contains(&i.agent_key()));
}
