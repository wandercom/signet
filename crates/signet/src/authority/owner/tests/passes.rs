//! A pass works at the one place it names, for the one agent that carries it, and only as
//! the owner read it. The checker here has the owner's public key and nothing else.
use super::*;

const START: i64 = 1_800_000_000;

fn key() -> SigningKey {
    SigningKey::generate(&mut UnwrapErr(SysRng))
}
/// One owner, one agent and a pass between them, with a checker that never saw Signet.
struct Desk {
    owner: SigningKey,
    agent: SigningKey,
    authority_id: String,
    pass: Pass,
    signed: SignedPass,
}
impl Desk {
    fn new() -> Self {
        Self::with(|_| {})
    }
    fn with(change: impl FnOnce(&mut Pass)) -> Self {
        let (owner, agent) = (key(), key());
        let mut pass = Pass {
            holder: public(&agent),
            holder_name: "Agent on the other machine".into(),
            checker: "other-machine".into(),
            purpose: "Publish the notes while the owner is away".into(),
            action: "notes.publish".into(),
            parameters: BTreeMap::from([
                (
                    "place".into(),
                    Allowed::OneOf(vec![json!("staging"), json!("a \"test\" \\ place\n100%")]),
                ),
                ("copies".into(), Allowed::UpTo(3)),
                ("comment".into(), Allowed::Any),
            ]),
            uses: 2,
            starts_at: START,
            ends_at: START + 3600,
        };
        change(&mut pass);
        pass::validate(&pass, &public(&owner), START).unwrap();
        let signed = pass::mint(&TestSigner(owner.clone()), &id(), &pass).unwrap();
        Self {
            owner,
            agent,
            authority_id: id(),
            pass,
            signed,
        }
    }
    fn step(&self) -> PassRequest {
        PassRequest {
            pass: self.signed.pass.clone(),
            checker: self.pass.checker.clone(),
            action: self.pass.action.clone(),
            parameters: BTreeMap::from([
                ("place".into(), json!("staging")),
                ("copies".into(), json!(3)),
                ("comment".into(), json!("anything (at all) \" here")),
            ]),
            nth: 1,
            now: START + 60,
            challenge: id(),
        }
    }
    fn list(&self, issued_at: i64, passes: &[&str]) -> SignedMessage {
        sign(
            &self.owner,
            WITHDRAWN_DOMAIN,
            &WithdrawnPasses {
                authority_id: self.authority_id.clone(),
                issued_at,
                passes: passes.iter().map(|&s| s.into()).collect(),
            },
        )
    }
    /// Asks the checker for exactly this step, at the step's own time.
    fn check(&self, step: &PassRequest) -> Result<()> {
        let shown = present_pass(&self.signed, step, &TestSigner(self.agent.clone()))?;
        self.check_shown(step, &shown, &self.list(step.now, &[]), step.now)
    }
    fn check_shown(
        &self,
        step: &PassRequest,
        shown: &str,
        withdrawn: &SignedMessage,
        now: i64,
    ) -> Result<()> {
        check_pass(
            &self.signed,
            step,
            shown,
            &PassChecker {
                owner_key: &public(&self.owner),
                authority_id: &self.authority_id,
                checker: "other-machine",
                withdrawn,
                withdrawn_max_age: 300,
                now,
            },
        )
    }
    /// The good step passes, and this change to it doesn't.
    fn refuses(&self, change: impl FnOnce(&mut PassRequest)) -> String {
        self.check(&self.step()).unwrap();
        let mut step = self.step();
        change(&mut step);
        self.check(&step).unwrap_err().to_string()
    }
}

#[test]
fn a_good_pass_is_accepted_without_reaching_signet() {
    let desk = Desk::new();
    desk.check(&desk.step()).unwrap();
    let mut step = desk.step();
    // Every edge that the owner allowed, in values that could end a policy's text early.
    step.parameters
        .insert("place".into(), json!("a \"test\" \\ place\n100%"));
    step.parameters.insert("copies".into(), json!(1));
    step.parameters
        .insert("comment".into(), json!({"a":[null]}));
    (step.nth, step.now) = (2, START + 3599);
    desk.check(&step).unwrap();
}
#[test]
fn a_pass_that_somebody_changed_is_refused() {
    let mut desk = Desk::new();
    desk.signed.token.policy = desk.signed.token.policy.replace("staging", "real");
    let mut step = desk.step();
    step.parameters.insert("place".into(), json!("real"));
    assert!(desk.check(&step).unwrap_err().to_string().contains("sign"));
}
#[test]
fn a_pass_signed_by_a_stranger_is_refused() {
    let mut desk = Desk::new();
    let stranger = TestSigner(key());
    desk.signed = pass::mint(&stranger, &desk.signed.pass, &desk.pass).unwrap();
    let error = desk.check(&desk.step()).unwrap_err().to_string();
    assert!(error.contains("didn't sign"), "{error}");
    // Claiming the owner's key doesn't help.
    desk.signed.token.public_key = public(&desk.owner);
    assert!(desk.check(&desk.step()).is_err());
}
#[test]
fn a_pass_is_refused_from_the_moment_it_ends() {
    Desk::new().refuses(|step| step.now = START + 3600);
}
#[test]
fn an_ended_pass_is_refused_for_a_step_dated_just_before_its_end() {
    let desk = Desk::new();
    let mut step = desk.step();
    step.now = START + 3599;
    let shown = present_pass(&desk.signed, &step, &TestSigner(desk.agent.clone())).unwrap();
    let list = desk.list(START + 3590, &[]);
    desk.check_shown(&step, &shown, &list, START + 3599)
        .unwrap();
    let error = desk
        .check_shown(&step, &shown, &list, START + 3600)
        .unwrap_err()
        .to_string();
    assert!(error.contains("has ended"), "{error}");
}
#[test]
fn a_pass_is_refused_before_it_starts() {
    Desk::new().refuses(|step| step.now = START - 1);
}
#[test]
fn a_step_dated_at_another_time_is_refused() {
    let desk = Desk::new();
    let step = desk.step();
    let shown = present_pass(&desk.signed, &step, &TestSigner(desk.agent.clone())).unwrap();
    for (now, good) in [
        (0, true),
        (30, true),
        (-30, true),
        (31, false),
        (-31, false),
    ] {
        let list = desk.list(step.now + now, &[]);
        let result = desk.check_shown(&step, &shown, &list, step.now + now);
        assert_eq!(result.is_ok(), good, "{now}");
    }
}
#[test]
fn a_withdrawn_pass_is_refused() {
    let desk = Desk::new();
    let step = desk.step();
    let shown = present_pass(&desk.signed, &step, &TestSigner(desk.agent.clone())).unwrap();
    let other = desk.list(step.now, &[&id()]);
    desk.check_shown(&step, &shown, &other, step.now).unwrap();
    let list = desk.list(step.now, &[&id(), &desk.signed.pass]);
    let error = desk
        .check_shown(&step, &shown, &list, step.now)
        .unwrap_err()
        .to_string();
    assert!(error.contains("took this pass back"), "{error}");
}
#[test]
fn a_list_of_withdrawn_passes_that_cannot_be_trusted_is_a_no() {
    let mut desk = Desk::new();
    let step = desk.step();
    let shown = present_pass(&desk.signed, &step, &TestSigner(desk.agent.clone())).unwrap();
    let refused = |desk: &Desk, list: &SignedMessage| {
        desk.check_shown(&step, &shown, list, step.now)
            .unwrap_err()
            .to_string()
    };
    desk.check_shown(&step, &shown, &desk.list(step.now - 300, &[]), step.now)
        .unwrap();
    assert!(refused(&desk, &desk.list(step.now - 301, &[])).contains("too old"));
    assert!(refused(&desk, &desk.list(step.now + 31, &[])).contains("future"));
    let list = WithdrawnPasses {
        authority_id: desk.authority_id.clone(),
        issued_at: step.now,
        passes: Default::default(),
    };
    refused(&desk, &sign(&desk.agent, WITHDRAWN_DOMAIN, &list));
    // The owner's key signs other things too.
    refused(&desk, &sign(&desk.owner, OWNER_DOMAIN, &list));
    let another = desk.list(step.now, &[]);
    desk.authority_id = id();
    assert!(refused(&desk, &another).contains("authority"));
}
#[test]
fn a_used_up_pass_is_refused() {
    let desk = Desk::new();
    desk.refuses(|step| step.nth = 3);
    desk.refuses(|step| step.nth = 0);
}
#[test]
fn another_agent_cannot_use_the_pass() {
    let desk = Desk::new();
    let (step, thief) = (desk.step(), TestSigner(key()));
    assert!(present_pass(&desk.signed, &step, &thief).is_err());
    // It can still sign with its own key, as if the pass were its own.
    let mut own = desk.signed.clone();
    own.token.pop_key = Some(hex::encode(thief.public_key_ed25519()));
    let shown = present_pass(&own, &step, &thief).unwrap();
    let error = desk
        .check_shown(&step, &shown, &desk.list(step.now, &[]), step.now)
        .unwrap_err()
        .to_string();
    assert!(error.contains("another agent"), "{error}");
}
#[test]
fn a_pass_without_its_holder_is_refused() {
    let mut desk = Desk::new();
    desk.signed.token.pop_key = None;
    let step = desk.step();
    let list = desk.list(step.now, &[]);
    for shown in ["", &"0".repeat(128)] {
        assert!(desk.check_shown(&step, shown, &list, step.now).is_err());
    }
}
#[test]
fn a_pass_with_another_holder_in_it_is_refused() {
    let mut desk = Desk::new();
    desk.agent = key();
    desk.signed.token.pop_key = Some(public(&desk.agent));
    let error = desk.check(&desk.step()).unwrap_err().to_string();
    assert!(error.contains("didn't sign"), "{error}");
}
#[test]
fn a_pass_for_another_checker_is_refused() {
    let desk = Desk::with(|pass| pass.checker = "third-machine".into());
    let mut step = desk.step();
    assert!(desk.check(&step).is_err());
    // The checker always puts its own name, so what counts is what the owner signed.
    step.checker = "other-machine".into();
    let error = desk.check(&step).unwrap_err().to_string();
    assert!(error.contains("doesn't allow"), "{error}");
}
#[test]
fn a_step_outside_the_limits_is_refused() {
    let desk = Desk::new();
    desk.refuses(|step| step.action = "notes.delete".into());
    let too_much = [
        ("place", json!("real")),
        ("place", json!(null)),
        ("place", json!("'staging'")),
        ("place", json!(["staging"])),
        ("copies", json!(4)),
        ("copies", json!(0)),
        ("copies", json!(-1)),
        ("copies", json!(2.5)),
        ("copies", json!("3")),
        ("copies", json!(9_007_199_254_740_993_u64)),
        ("copies", json!(null)),
    ];
    for (name, value) in too_much {
        let error = desk.refuses(|step| {
            step.parameters.insert(name.into(), value.clone());
        });
        assert!(error.contains("doesn't allow"), "{name} {value}: {error}");
    }
}
#[test]
fn a_step_with_more_or_fewer_parameters_is_refused() {
    let desk = Desk::new();
    desk.refuses(|step| {
        step.parameters.insert("force".into(), json!(true));
    });
    for name in ["place", "copies", "comment"] {
        desk.refuses(|step| {
            step.parameters.remove(name);
        });
    }
}
#[test]
fn a_value_is_never_taken_for_another_kind_of_value() {
    let values = [
        json!("5"),
        json!("nil"),
        json!("true"),
        json!(""),
        json!("'5'"),
        json!("%275%27"),
        json!(true),
        json!(null),
        json!("5.0"),
        json!(5.5),
        json!([5]),
        json!(["5"]),
        json!({"a":5}),
        json!({"a":"5"}),
    ];
    for allowed in &values {
        let desk = Desk::with(|pass| {
            let only = Allowed::OneOf(vec![allowed.clone()]);
            pass.parameters = BTreeMap::from([("value".into(), only)]);
        });
        for value in &values {
            let mut step = desk.step();
            step.parameters = BTreeMap::from([("value".into(), value.clone())]);
            let good = desk.check(&step).is_ok();
            assert_eq!(good, value == allowed, "{value} for {allowed}");
        }
    }
}
#[test]
fn a_whole_number_can_be_one_of_the_values() {
    let desk = Desk::with(|pass| {
        let only = Allowed::OneOf(vec![json!(5), json!(-7), json!(9_007_199_254_740_991_u64)]);
        pass.parameters = BTreeMap::from([("value".into(), only)]);
    });
    for (value, good) in [
        (json!(5), true),
        (json!(-7), true),
        (json!(9_007_199_254_740_991_u64), true),
        (json!(9_007_199_254_740_990_u64), false),
        (json!(6), false),
        (json!(0), false),
        (json!("5"), false),
    ] {
        let mut step = desk.step();
        step.parameters = BTreeMap::from([("value".into(), value.clone())]);
        assert_eq!(desk.check(&step).is_ok(), good, "{value}");
    }
}
#[test]
fn names_with_quotes_in_them_stay_apart() {
    let desk = Desk::with(|pass| {
        pass.action = "say \"hi\" \\ 100%".into();
        pass.parameters = BTreeMap::from([
            ("a\"b".into(), Allowed::OneOf(vec![json!(1)])),
            ("a%22b".into(), Allowed::OneOf(vec![json!(2)])),
        ]);
    });
    let step = |first: i64, second: i64| {
        let mut step = desk.step();
        step.parameters = BTreeMap::from([
            ("a\"b".into(), json!(first)),
            ("a%22b".into(), json!(second)),
        ]);
        step
    };
    desk.check(&step(1, 2)).unwrap();
    assert!(desk.check(&step(2, 1)).is_err());
}
#[test]
fn what_the_agent_showed_works_for_that_step_alone() {
    let desk = Desk::new();
    let step = desk.step();
    let shown = present_pass(&desk.signed, &step, &TestSigner(desk.agent.clone())).unwrap();
    let list = desk.list(step.now, &[]);
    desk.check_shown(&step, &shown, &list, step.now).unwrap();
    let changes: [fn(&mut PassRequest); 4] = [
        |step| step.challenge = id(),
        |step| step.nth = 2,
        |step| step.now += 1,
        |step| {
            step.parameters.insert("copies".into(), json!(2));
        },
    ];
    for change in changes {
        let mut next = step.clone();
        change(&mut next);
        assert!(desk.check_shown(&next, &shown, &list, step.now).is_err());
    }
}
#[test]
fn the_longest_pass_that_the_owner_can_read_still_works() {
    let desk = Desk::with(|pass| {
        let names = (0..200).map(|n| {
            (
                format!("p{n}"),
                Allowed::OneOf(vec![json!(n), json!(false)]),
            )
        });
        pass.parameters = names.collect();
    });
    let mut step = desk.step();
    step.parameters = (0..200).map(|n| (format!("p{n}"), json!(n))).collect();
    desk.check(&step).unwrap();
    let desk = Desk::with(|pass| {
        let values = (0..1500).map(|n| json!(n)).collect();
        pass.parameters = BTreeMap::from([("n".into(), Allowed::OneOf(values))]);
    });
    let mut step = desk.step();
    step.parameters = BTreeMap::from([("n".into(), json!(1499))]);
    desk.check(&step).unwrap();
}
#[test]
fn a_pass_that_the_owner_cannot_judge_is_never_asked_about() {
    let desk = Desk::new();
    let owner = public(&desk.owner);
    let bad: [fn(&mut Pass); 21] = [
        |p| p.holder = "00".repeat(32),
        |p| p.holder = "nobody".into(),
        |p| p.holder_name = String::new(),
        |p| p.holder_name = "x".repeat(61),
        |p| p.purpose = "\u{202e}gnp".into(),
        |p| p.action = "a\nb".into(),
        |p| p.checker = "Other Machine".into(),
        |p| p.checker = String::new(),
        |p| p.uses = 0,
        |p| p.ends_at = p.starts_at,
        |p| p.ends_at = START,
        |p| p.ends_at = START + 30 * 86_400 + 1,
        |p| p.starts_at = -1,
        |p| {
            p.parameters.insert("n".into(), Allowed::OneOf(Vec::new()));
        },
        |p| {
            p.parameters.insert("n".into(), Allowed::UpTo(0));
        },
        |p| {
            p.parameters.insert("n".into(), Allowed::UpTo(u64::MAX));
        },
        |p| {
            let hidden = json!({"a":["\u{200b}"]});
            p.parameters
                .insert("n".into(), Allowed::OneOf(vec![hidden]));
        },
        |p| {
            let long = json!("x".repeat(8192));
            p.parameters.insert("n".into(), Allowed::OneOf(vec![long]));
        },
        // A browser would show the owner 9007199254740992.
        |p| {
            let rounded = json!(9_007_199_254_740_993_u64);
            p.parameters
                .insert("n".into(), Allowed::OneOf(vec![rounded]));
        },
        |p| {
            let rounded = json!([{"a":-9_007_199_254_740_993_i64}]);
            p.parameters
                .insert("n".into(), Allowed::OneOf(vec![rounded]));
        },
        // Short to read, and too long once every limit is written out as a policy.
        |p| {
            p.parameters = (0..500)
                .map(|n| (n.to_string(), Allowed::UpTo(1)))
                .collect();
        },
    ];
    for (n, change) in bad.iter().enumerate() {
        let mut pass = desk.pass.clone();
        change(&mut pass);
        assert!(pass::validate(&pass, &owner, START).is_err(), "case {n}");
    }
    let mut own = desk.pass.clone();
    own.holder = owner.clone();
    assert!(pass::validate(&own, &owner, START).is_err());
}

impl Fixture {
    fn pass(&self) -> Pass {
        Pass {
            holder: public(&self.agent),
            holder_name: "Desk".into(),
            checker: "other-machine".into(),
            purpose: "Publish while the owner is away".into(),
            action: "notes.publish".into(),
            parameters: BTreeMap::from([("place".into(), Allowed::OneOf(vec![json!("staging")]))]),
            uses: 1,
            starts_at: now(),
            ends_at: now() + 3600,
        }
    }
    fn ask_pass(&mut self, pass: Pass) -> String {
        let answer = self.propose(ApprovedAction::Pass { pass }, BTreeMap::new());
        answer["proposal_id"].as_str().unwrap().into()
    }
    fn state(&mut self, id: &str) -> Value {
        self.call(Command::ApprovalStatus {
            proposal_id: id.into(),
        })
    }
    fn yes(&mut self, auth: &mut Authenticator, id: &str) {
        let proposal_id = id.into();
        self.authenticate(auth, OwnerIntent::Approve { proposal_id });
    }
    fn withdrawn(&mut self) -> WithdrawnPasses {
        let list = serde_json::from_value(self.service.withdrawn_passes().unwrap()).unwrap();
        let config = &self.service.authority.config;
        verify_withdrawn(&list, &config.owner_key, &config.authority_id, now()).unwrap()
    }
    fn change(&mut self, change: OwnerControl) -> Result<Value> {
        let (sid, csrf) = (self.sid.clone(), self.csrf.clone());
        self.service.control(&sid, &csrf, &change)
    }
    fn page(&mut self) -> Value {
        let (sid, csrf) = (self.sid.clone(), self.csrf.clone());
        self.service.dashboard(&sid, &csrf).unwrap()
    }
}

#[test]
fn the_owner_reads_a_pass_approves_it_and_takes_it_back() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    f.authenticate(&mut auth, OwnerIntent::Login);
    let asked = f.pass();
    let id = f.ask_pass(asked.clone());
    assert_eq!(f.state(&id)["state"], "pending");
    assert!(f.state(&id).get("pass").is_none());
    let begin = f.begin(OwnerIntent::Approve {
        proposal_id: id.clone(),
    });
    let review = &begin["review"];
    for (shown, asked) in [
        (&review["holder"], json!(asked.holder)),
        (&review["checker"], json!(asked.checker)),
        (&review["action"], json!(asked.action)),
        (&review["parameters"], json!(asked.parameters)),
        (&review["uses"], json!(asked.uses)),
        (&review["starts_at"], json!(asked.starts_at)),
        (&review["expires_at"], json!(asked.ends_at)),
        (&review["purpose"], json!(asked.purpose)),
    ] {
        assert_eq!(*shown, asked);
    }
    let response = f.response(&mut auth, &begin);
    f.finish(&begin, &response).unwrap();
    assert_eq!(f.page()["passes"], json!([]), "nobody collected it yet");
    let got = f.state(&id);
    assert_eq!(got["state"], "approved");
    assert_eq!(got["expires_at"], asked.ends_at);
    assert_eq!(got, f.state(&id), "the agent can ask for the same again");
    let signed: SignedPass = serde_json::from_value(got["pass"].clone()).unwrap();
    let step = PassRequest {
        pass: id.clone(),
        checker: "other-machine".into(),
        action: "notes.publish".into(),
        parameters: BTreeMap::from([("place".into(), json!("staging"))]),
        nth: 1,
        now: now(),
        challenge: super::id(),
    };
    let shown = present_pass(&signed, &step, &TestSigner(f.agent.clone())).unwrap();
    let config = f.service.authority.config.clone();
    let check = |withdrawn: Value| {
        check_pass(
            &signed,
            &step,
            &shown,
            &PassChecker {
                owner_key: &config.owner_key,
                authority_id: &config.authority_id,
                checker: "other-machine",
                withdrawn: &serde_json::from_value(withdrawn).unwrap(),
                withdrawn_max_age: 60,
                now: step.now,
            },
        )
    };
    check(f.service.withdrawn_passes().unwrap()).unwrap();
    let page = f.page();
    assert_eq!(page["passes"][0]["proposal_id"], id);
    assert_eq!(page["passes"][0]["agent_label"], "Personal agent");
    let review = &page["passes"][0]["review"];
    assert_eq!(review["checker"], "other-machine");
    assert_eq!(review["holder"], asked.holder);
    assert_eq!(review["uses"], 1);
    assert_eq!(review["limits"], r#"{"place":{"one_of":["staging"]}}"#);
    let take_back = OwnerControl::WithdrawPass {
        proposal_id: id.clone(),
    };
    f.change(take_back.clone()).unwrap();
    assert!(f.change(take_back).is_err(), "it is already back");
    check(f.service.withdrawn_passes().unwrap()).unwrap_err();
    let state = f.state(&id);
    assert_eq!(state["state"], "withdrawn");
    assert!(state.get("pass").is_none());
    assert_eq!(f.page()["passes"], json!([]));
}
#[test]
fn a_pass_that_was_declined_or_not_answered_is_never_signed() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    let pass = f.pass();
    let id = f.ask_pass(pass);
    f.authenticate(
        &mut auth,
        OwnerIntent::Reject {
            proposal_id: id.clone(),
        },
    );
    assert!(f.state(&id).get("pass").is_none());
    let count: u64 = f
        .service
        .authority
        .connection
        .query_row("SELECT COUNT(*) FROM passes", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
}
#[test]
fn a_pass_never_waits_longer_than_it_would_last() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    let mut pass = f.pass();
    pass.ends_at = now() + 120;
    let ends = pass.ends_at;
    let id = f.ask_pass(pass);
    assert_eq!(f.state(&id)["expires_at"], ends);
}
#[test]
fn blocking_an_agent_takes_back_what_it_asked_for_and_what_it_carries() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    f.authenticate(&mut auth, OwnerIntent::Login);
    let (mine, other) = (public(&f.agent), key());
    let mut for_other = f.pass();
    for_other.holder = public(&other);
    let mut ids = Vec::new();
    for pass in [f.pass(), for_other] {
        let id = f.ask_pass(pass);
        f.yes(&mut auth, &id);
        assert_eq!(f.state(&id)["state"], "approved");
        ids.push(id);
    }
    // One that another agent asked for and this one carries.
    let carried = super::id();
    let connection = &f.service.authority.connection;
    connection.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
    for (id, holder) in [(&carried, &mine), (&super::id(), &public(&other))] {
        connection
            .execute(
                "INSERT INTO passes(id,client,holder,ends) VALUES (?1,?2,?3,?4)",
                params![id, public(&other), holder, now() + 600],
            )
            .unwrap();
    }
    assert!(f.withdrawn().passes.is_empty());
    f.change(OwnerControl::BlockAgent { client_key: mine })
        .unwrap();
    ids.push(carried);
    assert_eq!(f.withdrawn().passes, ids.into_iter().collect());
}
#[test]
fn blocking_an_agent_declines_what_others_asked_for_it_to_carry() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    f.authenticate(&mut auth, OwnerIntent::Login);
    let mine = public(&f.agent);
    let (first, second) = (f.pass(), f.pass());
    let approved = f.ask_pass(first);
    f.yes(&mut auth, &approved);
    let waiting = f.ask_pass(Pass { uses: 2, ..second });
    // The other agent asked for both, and this one would carry them.
    let connection = &f.service.authority.connection;
    let other = public(&key());
    connection
        .execute("UPDATE owner_proposals SET client=?1", [&other])
        .unwrap();
    f.change(OwnerControl::BlockAgent {
        client_key: mine.clone(),
    })
    .unwrap();
    let connection = &mut f.service.authority.connection;
    for id in [&approved, &waiting] {
        let state: String = connection
            .query_row("SELECT state FROM owner_proposals WHERE id=?1", [id], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(state, "rejected");
    }
    // Nor is one signed that comes back later, or asked for now.
    let tx = connection.transaction().unwrap();
    let pass = Pass {
        holder: mine,
        ..Desk::new().pass
    };
    let signed = pass::mint(&TestSigner(key()), &approved, &pass).unwrap();
    let error = pass::issued(&tx, &approved, &other, &pass, &signed, START).unwrap_err();
    assert!(error.to_string().contains("blocked"), "{error}");
}
#[test]
fn a_pass_for_a_blocked_agent_is_never_asked_about() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    let mut pass = f.pass();
    pass.holder = public(&key());
    f.service
        .authority
        .connection
        .execute(
            "INSERT INTO queue_agents(client,blocked) VALUES (?1,1)",
            [&pass.holder],
        )
        .unwrap();
    let message = f.agent_message(Command::ProposeApproval {
        valid_for: None,
        action: ApprovedAction::Pass { pass },
        documents: BTreeMap::new(),
    });
    let error = f.service.agent_request(&message).unwrap_err().to_string();
    assert!(error.contains("blocked"), "{error}");
}
#[test]
fn a_yes_that_waited_while_the_room_filled_up_is_not_signed_yet() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    let pass = f.pass();
    let id = f.ask_pass(pass);
    f.yes(&mut auth, &id);
    let connection = &f.service.authority.connection;
    connection.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
    for n in 0..500 {
        connection
            .execute(
                "INSERT INTO passes VALUES (?1,'agent','agent',?2,0)",
                params![n.to_string(), now() + 600],
            )
            .unwrap();
    }
    let ask = Command::ApprovalStatus {
        proposal_id: id.clone(),
    };
    let message = f.agent_message(ask);
    let error = f.service.agent_request(&message).unwrap_err().to_string();
    assert!(error.contains("too many passes"), "{error}");
    f.service
        .authority
        .connection
        .execute("DELETE FROM passes WHERE id='0'", [])
        .unwrap();
    assert_eq!(f.state(&id)["state"], "approved", "the yes was still there");
}
#[test]
fn an_ended_pass_is_not_handed_out_again() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    let pass = f.pass();
    let id = f.ask_pass(pass);
    f.yes(&mut auth, &id);
    assert_eq!(f.state(&id)["state"], "approved");
    f.service
        .authority
        .connection
        .execute("UPDATE passes SET ends=?1", [now()])
        .unwrap();
    let state = f.state(&id);
    assert_eq!(state["state"], "expired");
    assert!(state.get("pass").is_none());
}
#[test]
fn a_changed_rule_leaves_a_waiting_pass_alone() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    let (first, second) = (f.pass(), f.pass());
    let approved = f.ask_pass(first);
    f.yes(&mut auth, &approved);
    let waiting = f.ask_pass(Pass { uses: 2, ..second });
    let rule = f.rule()["proposal_id"].as_str().unwrap().to_owned();
    f.yes(&mut auth, &rule);
    f.state(&rule);
    assert_eq!(f.state(&approved)["state"], "approved");
    assert_eq!(f.state(&waiting)["state"], "pending");
}
#[test]
fn the_list_is_signed_again_only_when_it_changed_or_got_old() {
    let mut f = Fixture::new();
    let first = f.service.withdrawn_passes().unwrap();
    assert_eq!(first, f.service.withdrawn_passes().unwrap());
    f.service.withdrawn.as_mut().unwrap().0.issued_at -= LIST_AGE;
    f.service.withdrawn.as_mut().unwrap().1.payload = "old".into();
    assert_ne!(f.service.withdrawn_passes().unwrap()["payload"], "old");
}
#[test]
fn an_ended_pass_leaves_the_list_and_makes_room() {
    let f = Fixture::new();
    let connection = &f.service.authority.connection;
    connection.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
    for n in 0..500 {
        connection
            .execute(
                "INSERT INTO passes VALUES (?1,'agent','agent',?2,1)",
                params![n.to_string(), if n == 0 { now() - 61 } else { now() + 600 }],
            )
            .unwrap();
    }
    let list = pass::withdrawn(connection, "a", now()).unwrap();
    assert_eq!(list.passes.len(), 499);
    assert!(!list.passes.contains("0"));
    pass::has_room(connection, now()).unwrap();
    connection
        .execute("UPDATE passes SET ends=?1", [now() + 600])
        .unwrap();
    assert!(pass::has_room(connection, now()).is_err());
}
#[test]
fn a_pass_cannot_pay_or_change_a_rule() {
    let mut f = Fixture::new();
    let mut auth = authenticator();
    f.enroll(&mut auth);
    let pass = f.pass();
    let id = f.ask_pass(pass);
    f.yes(&mut auth, &id);
    f.state(&id);
    let connection = &f.service.authority.connection;
    for table in ["grants", "rules"] {
        let count: u64 = connection
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0, "{table}");
    }
    // Even signed by the owner's key as an approval, a pass is never the start of a grant.
    let action = ApprovedAction::Pass { pass: f.pass() };
    let config = f.service.authority.config.clone();
    let signer = &*f.service.signer;
    let rev = f
        .service
        .authority
        .connection
        .query_row("SELECT value FROM meta WHERE key='revision'", [], |r| {
            r.get::<_, String>(0)
        })
        .unwrap();
    let approval = decide(
        signer,
        &config,
        &public(&f.agent),
        action,
        now() + 60,
        rev.parse().unwrap(),
    )
    .unwrap()
    .signed;
    let message = f.agent_message(Command::SubmitApproval { approval });
    let error = f.service.agent_request(&message).unwrap_err().to_string();
    assert!(error.contains("cannot issue grants"), "{error}");
}
