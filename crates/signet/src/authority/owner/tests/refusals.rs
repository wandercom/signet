//! Requests that the owner declines every time, without being asked again.
use super::controls::*;
use super::repeats::name;
use super::*;

const REFUSED: &str = "the owner declines this request every time";

impl Inbox {
    fn ship(&mut self, version: u32) -> Result<Value> {
        self.external_as("deploys", &version.to_string(), "Deploy it.")
    }
    fn refuse(&mut self, request: &Value, exact: bool, days: Option<u16>) -> Value {
        self.confirm(OwnerIntent::RejectAlways {
            proposal_id: name(request),
            exact,
            days,
        })
    }
    fn refusals(&mut self) -> Vec<Value> {
        self.dashboard()["refusals"].as_array().unwrap().clone()
    }
    fn waits(&mut self) -> Vec<String> {
        let requests = self.dashboard()["requests"].clone();
        requests.as_array().unwrap().iter().map(name).collect()
    }
    fn rows(&self, table: &str) -> u32 {
        let connection = &self.service.authority.connection;
        connection
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    }
}

#[test]
fn a_whole_topic_from_one_agent_is_declined_every_time() {
    let mut i = Inbox::new();
    let first = i.ship(1).unwrap();
    i.ship(2).unwrap();
    let release = i.external_as("releases", "1", "Release it.").unwrap();
    let done = i.refuse(&first, false, None);
    // What already waits about it is declined with it, and can be undone as usual.
    assert_eq!(
        (&done["state"], &done["declined"]),
        (&json!("rejected"), &json!(2))
    );
    assert_eq!(i.waits(), [name(&release)]);
    let kept = i.rows("audit");
    for version in 1..=3 {
        refused(i.ship(version), REFUSED);
    }
    // A flood of them leaves nothing behind but its count.
    assert_eq!(i.rows("audit"), kept);
    assert_eq!(i.waits(), [name(&release)]);
    let rule = i.refusals().remove(0);
    assert_eq!(rule["topic"], "external:deploys");
    assert_eq!(rule["agent_label"], "Personal agent");
    assert_eq!(
        (&rule["exact"], &rule["until"]),
        (&json!(false), &Value::Null)
    );
    assert_eq!(rule["used"], 3);
    assert!((now() - rule["last_used"].as_i64().unwrap()) < 60);
    // It doesn't reach another topic or another agent, or anything else this one asks.
    i.external_as("releases", "2", "Release it.").unwrap();
    i.rule();
    i.swap();
    i.ship(1).unwrap();
}

#[test]
fn an_exact_one_ends_when_anything_in_it_changes() {
    let mut i = Inbox::new();
    let first = i.ship(1).unwrap();
    let other = i.ship(2).unwrap();
    assert_eq!(i.refuse(&first, true, None)["declined"], 1);
    // Other words about the same thing don't get around it.
    let reworded = i.external_as("deploys", "1", "URGENT!");
    refused(reworded, REFUSED);
    i.ship(3).unwrap();
    assert!(i.waits().contains(&name(&other)));
    let rule = i.refusals().remove(0);
    assert_eq!((&rule["exact"], &rule["used"]), (&json!(true), &json!(1)));
    // The list shows which one it is.
    assert_eq!(rule["review"]["request_digest"], hash("1"));
}

#[test]
fn it_ends_by_itself_and_can_be_changed() {
    let mut i = Inbox::new();
    let first = i.ship(1).unwrap();
    i.refuse(&first, false, Some(7));
    let until = i.refusals()[0]["until"].as_i64().unwrap();
    assert!((until - now() - 7 * 86_400).abs() < 60);
    refused(i.ship(2), REFUSED);
    // Its end is exact: it still holds a moment before.
    i.sql(&format!("UPDATE refusals SET until={}", now() + 60));
    refused(i.ship(2), REFUSED);
    i.sql(&format!("UPDATE refusals SET until={}", now()));
    assert!(i.refusals().is_empty());
    let again = i.ship(2).unwrap();
    // A new one for the same thing starts over.
    i.refuse(&again, false, Some(1));
    assert_eq!(i.refusals()[0]["used"], 0);
    // The ones that ended don't pile up.
    i.sql("UPDATE refusals SET until=1");
    let release = i.external_as("releases", "1", "Release it.").unwrap();
    i.refuse(&release, false, None);
    assert_eq!(i.rows("refusals"), 1);
}

#[test]
fn undoing_the_decline_removes_the_rule_too() {
    let mut i = Inbox::new();
    let release = i.external_as("releases", "1", "Release it.").unwrap();
    i.refuse(&release, false, None);
    let first = i.ship(1).unwrap();
    let done = i.refuse(&first, false, None);
    assert_eq!(done["every_time"], true);
    i.control(undo(&done)).unwrap();
    assert_eq!(i.waits(), [name(&first)]);
    i.ship(2).unwrap();
    // Only that one.
    let topics: Vec<_> = i.refusals().iter().map(|r| r["topic"].clone()).collect();
    assert_eq!(topics, ["external:releases"]);
}

#[test]
fn it_outlasts_other_rule_changes_and_needs_a_passkey_to_go() {
    let mut i = Inbox::new();
    let first = i.ship(1).unwrap();
    i.refuse(&first, false, None);
    let rule = i.rule();
    i.confirm(OwnerIntent::Approve {
        proposal_id: name(&rule),
    });
    refused(i.ship(2), REFUSED);
    i.swap();
    let theirs = i.ship(1).unwrap();
    i.refuse(&theirs, false, None);
    i.swap();
    let ids: Vec<i64> = i
        .refusals()
        .iter()
        .map(|r| r["id"].as_i64().unwrap())
        .collect();
    // The other agent's stays.
    let id = ids[1];
    let done = i.confirm(OwnerIntent::AcceptAgain { id });
    assert_eq!(done["state"], "accepted_again");
    assert_eq!(i.refusals().len(), 1);
    i.ship(1).unwrap();
    i.swap();
    refused(i.ship(1), REFUSED);
    let start = i.begin(OwnerIntent::AcceptAgain { id });
    let response = i.answer(&start);
    refused(
        i.finish(&start, &response),
        "this is not declined every time any more",
    );
}

#[test]
fn the_rule_takes_the_place_of_a_remembered_no() {
    let mut i = Inbox::new();
    let decline = |i: &mut Inbox, request: &Value| {
        i.confirm(OwnerIntent::Reject {
            proposal_id: name(request),
        })
    };
    let release = i.external_as("releases", "1", "Release it.").unwrap();
    decline(&mut i, &release);
    let first = i.ship(1).unwrap();
    decline(&mut i, &first);
    let remembered = |i: &mut Inbox| {
        let requests = i.dashboard()["remembered"]["requests"].clone();
        let mut ids: Vec<_> = requests.as_array().unwrap().iter().map(name).collect();
        ids.sort();
        ids
    };
    // An exact rule leaves the others as they were.
    let second = i.ship(2).unwrap();
    i.refuse(&second, true, None);
    let mut both = vec![name(&release), name(&first)];
    both.sort();
    assert_eq!(remembered(&mut i), both);
    let third = i.ship(3).unwrap();
    i.refuse(&third, false, None);
    assert_eq!(remembered(&mut i), [name(&release)]);
    refused(i.ship(1), REFUSED);
    // Without the rules, nothing about it is declined any more.
    for rule in i.refusals() {
        let id = rule["id"].as_i64().unwrap();
        i.confirm(OwnerIntent::AcceptAgain { id });
    }
    i.undo_ended();
    for version in 1..=3 {
        i.ship(version).unwrap();
    }
    assert_eq!(i.waits().len(), 3);
}

#[test]
fn it_starts_only_from_a_request_that_waits() {
    let mut i = Inbox::new();
    let request = i.ship(1).unwrap();
    let proposal_id = name(&request);
    let (sid, csrf) = (i.sid.clone(), i.csrf.clone());
    let mut begin = |exact, days| {
        let proposal_id = proposal_id.clone();
        let intent = OwnerIntent::RejectAlways {
            proposal_id,
            exact,
            days,
        };
        i.service.begin_authentication(&sid, &csrf, intent)
    };
    for days in [0, 366] {
        refused(begin(false, Some(days)), "choose 1 to 365 days, or no end");
    }
    let begun = begin(true, Some(365)).unwrap();
    assert_eq!(begun["review"]["exact"], true);
    assert_eq!(begun["review"]["days"], 365);
    // One from before effects were kept can't become a rule about more than it says.
    i.sql("UPDATE owner_proposals SET effect=NULL");
    let intent = |exact| OwnerIntent::RejectAlways {
        proposal_id: name(&request),
        exact,
        days: None,
    };
    let start = i.begin(intent(true));
    let response = i.answer(&start);
    refused(
        i.finish(&start, &response),
        "this request is too old for that; decline it once instead",
    );
    assert!(i.refusals().is_empty());
    // It is no longer the one that the owner read.
    let start = i.begin(intent(false));
    i.sql("UPDATE owner_proposals SET review=json_set(review,'$.title','Other')");
    let response = i.answer(&start);
    refused(i.finish(&start, &response), "reviewed proposal changed");
    assert!(i.refusals().is_empty());
    // It is declined elsewhere while the owner reads this one.
    let start = i.begin(intent(false));
    i.confirm(OwnerIntent::Reject {
        proposal_id: name(&request),
    });
    let response = i.answer(&start);
    refused(
        i.finish(&start, &response),
        "proposal expired, changed, or already handled",
    );
    assert!(i.refusals().is_empty());
    let (sid, csrf) = (i.sid.clone(), i.csrf.clone());
    assert!(i
        .service
        .begin_authentication(&sid, &csrf, intent(false))
        .is_err());
}

#[test]
fn a_full_queue_still_says_what_is_declined_every_time() {
    let mut i = Inbox::new();
    let request = i.ship(1).unwrap();
    i.refuse(&request, false, None);
    // The declined one keeps its place until its undo ends.
    i.service.authority.share = 2;
    i.external_as("releases", "1", "Release it.").unwrap();
    refused(i.ship(2), REFUSED);
    assert!(i.external_as("releases", "2", "Release it.").is_err());
}

#[test]
fn another_agent_with_the_same_requests_notices_nothing() {
    let mut i = Inbox::new();
    let declined = i.ship(1).unwrap();
    i.confirm(OwnerIntent::Reject {
        proposal_id: name(&declined),
    });
    let theirs = i.ship(2).unwrap();
    i.swap();
    let request = i.ship(2).unwrap();
    assert_eq!(i.refuse(&request, false, None)["declined"], 1);
    assert_eq!(i.waits(), [name(&theirs)]);
    let remembered = i.dashboard()["remembered"]["requests"].clone();
    assert_eq!(remembered[0]["proposal_id"], declined["proposal_id"]);
}

#[test]
fn any_other_error_still_keeps_nothing() {
    let mut i = Inbox::new();
    let request = i.ship(1).unwrap();
    i.refuse(&request, false, None);
    let before = i.rows("requests");
    refused(i.ship(2), REFUSED);
    assert_eq!(i.rows("requests"), before + 1);
    i.control(OwnerControl::StopRequests).unwrap();
    refused(i.ship(2), "the owner stopped new requests");
    assert_eq!(i.rows("requests"), before + 1);
}
