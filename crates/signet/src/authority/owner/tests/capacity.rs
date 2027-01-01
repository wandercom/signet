//! How many requests can wait, and what a full queue changes for everyone else.
use super::controls::{ask, refused, undo, Inbox};
use super::*;

const FULL: &str = "already wait for the owner";

impl Inbox {
    fn ask_external(&mut self) -> Result<Value> {
        let text = id();
        self.send(Command::ProposeApproval {
            action: ApprovedAction::External {
                issuer: "local-agent".into(),
                request_digest: hash(&text),
                document: hash(&text),
            },
            documents: BTreeMap::from([(hash(&text), text)]),
            valid_for: None,
        })
    }
    /// Fill the agent's external queue, which holds three here.
    fn fill(&mut self) {
        self.service.authority.share = 3;
        for _ in 0..3 {
            self.ask_external().unwrap();
        }
        refused(self.ask_external(), FULL);
    }
    /// Whether each agent is shown as full, by key.
    fn full(&mut self) -> BTreeMap<String, bool> {
        let agents = self.dashboard()["agents"].clone();
        let agents = agents.as_array().unwrap().iter();
        agents
            .map(|a| {
                (
                    a["client_key"].as_str().unwrap().into(),
                    a["full"].as_bool().unwrap(),
                )
            })
            .collect()
    }
}

#[test]
fn a_full_queue_takes_no_room_from_another_queue_or_agent() {
    let mut inbox = Inbox::new();
    let (first, second) = (public(&inbox.agent), public(&inbox.other));
    inbox.fill();
    assert_eq!(
        inbox.full(),
        BTreeMap::from([(first.clone(), true), (second.clone(), false)])
    );
    // Its own purchases and rule changes still have their room, and then fill too.
    for _ in 0..3 {
        inbox.send(ask()).unwrap();
    }
    refused(inbox.send(ask()), FULL);
    assert_eq!(inbox.dashboard()["agents"][0]["waiting"], 6);
    // So does another agent, in both queues.
    inbox.swap();
    for _ in 0..3 {
        inbox.send(ask()).unwrap();
        inbox.ask_external().unwrap();
    }
    refused(inbox.send(ask()), FULL);
    refused(inbox.ask_external(), FULL);
    assert_eq!(
        inbox.full(),
        BTreeMap::from([(first, true), (second, true)])
    );
}

#[test]
fn a_full_queue_of_rule_changes_shows_as_full() {
    let mut inbox = Inbox::new();
    inbox.service.authority.share = 1;
    inbox.send(ask()).unwrap();
    let first = public(&inbox.agent);
    assert!(inbox.full()[&first]);
    refused(inbox.send(ask()), FULL);
    // Declined, it holds its place until the undo ends.
    let proposal_id = inbox.listed().remove(0);
    inbox.confirm(OwnerIntent::Reject { proposal_id });
    assert!(inbox.full()[&first]);
    inbox.undo_ended();
    assert!(!inbox.full()[&first]);
    inbox.ask_external().unwrap();
}

#[test]
fn a_request_that_ends_makes_room() {
    for ends in [
        "UPDATE owner_proposals SET expires=0",
        "UPDATE owner_proposals SET state='rejected'",
        "UPDATE meta SET value=value+1 WHERE key='revision'",
    ] {
        let mut inbox = Inbox::new();
        inbox.fill();
        inbox.sql(ends);
        inbox.ask_external().unwrap();
    }
}

#[test]
fn a_declined_request_that_an_undo_cannot_bring_back_keeps_no_place() {
    for gone in [
        "UPDATE owner_proposals SET expires=0 WHERE state='rejected'",
        "UPDATE owner_proposals SET revision=revision+1 WHERE state='rejected'",
    ] {
        let mut inbox = Inbox::new();
        inbox.fill();
        let proposal_id = inbox.listed().remove(0);
        inbox.confirm(OwnerIntent::Reject { proposal_id });
        refused(inbox.ask_external(), FULL);
        inbox.sql(gone);
        let agent = public(&inbox.agent);
        assert!(!inbox.full()[&agent]);
        inbox.ask_external().unwrap();
    }
}

#[test]
fn a_declined_request_keeps_its_place_until_its_undo_ends() {
    let mut inbox = Inbox::new();
    inbox.fill();
    let proposal_id = inbox.listed().remove(0);
    let declined = inbox.confirm(OwnerIntent::Reject { proposal_id });
    refused(inbox.ask_external(), FULL);
    // The page says so as well.
    let agent = public(&inbox.agent);
    assert!(inbox.full()[&agent]);
    inbox.control(undo(&declined)).unwrap();
    assert_eq!(inbox.listed().len(), 3);
    let everything = OwnerIntent::RejectWaiting {
        topic: None,
        client_key: None,
        through: i64::MAX,
        list: inbox.list(),
    };
    inbox.confirm(everything);
    refused(inbox.ask_external(), FULL);
    // It takes no room from the agent's other queue, or from another agent.
    inbox.send(ask()).unwrap();
    inbox.swap();
    inbox.ask_external().unwrap();
    inbox.swap();
    inbox.undo_ended();
    inbox.ask_external().unwrap();
}

#[test]
fn the_limit_follows_what_the_machine_can_list_and_who_shares_it() {
    use inbox::divide;
    use std::time::Duration;
    // 4,096 requests listed in 10 ms, so 40,960 within the tenth of a second.
    let listed = Duration::from_millis(10);
    assert_eq!(divide(listed, 1), 20_480);
    assert_eq!(divide(listed, 2), 10_240);
    assert_eq!(divide(listed, 64), 320);
    // Twice as slow a machine holds half as many.
    assert_eq!(divide(2 * listed, 2), 5_120);
    // Never fewer than each queue had before the limit was measured.
    assert_eq!(divide(Duration::from_secs(60), 64), 32);
    assert!(divide(Duration::ZERO, 1) > 20_480);
    // The service measures when it opens.
    assert!(Fixture::new().service.authority.share >= 32);
}

#[test]
fn a_flood_is_counted_and_sorted_without_reading_the_requests() {
    let inbox = Inbox::new();
    let connection = &inbox.service.authority.connection;
    let inbox_index = "owner_proposals_inbox (state=? AND revision=?";
    for (query, index) in [
        // For one agent, whatever the others have waiting.
        (
            inbox::queue_sql(),
            "owner_proposals_queue (client=? AND state=? AND revision=? AND <expr>=? AND expires>?)",
        ),
        (inbox::agents_sql(), inbox_index),
        (inbox::total_sql(), inbox_index),
        (inbox::first_page_sql(), inbox_index),
        (inbox::groups_sql(), inbox_index),
    ] {
        let mut explain = connection
            .prepare(&format!("EXPLAIN QUERY PLAN {query}"))
            .unwrap();
        for parameter in 1..=explain.parameter_count() {
            explain.raw_bind_parameter(parameter, 0).unwrap();
        }
        let mut rows = explain.raw_query();
        let mut plan = Vec::new();
        while let Some(row) = rows.next().unwrap() {
            plan.push(row.get::<_, String>(3).unwrap());
        }
        let covered = &format!("USING COVERING INDEX {index}");
        let reads: Vec<_> = plan
            .iter()
            .filter(|p| p.contains("owner_proposals"))
            .collect();
        assert_eq!(reads.len(), 1, "{plan:?}");
        assert!(reads[0].contains(covered), "{plan:?}");
    }
}

#[test]
fn agents_stop_before_the_disk_is_full_and_the_owner_does_not() {
    let mut inbox = Inbox::new();
    let waiting = inbox.external();
    inbox.service.authority.keep_free = u64::MAX;
    for message in [
        ask(),
        Command::Snapshot,
        Command::ApprovalStatus {
            proposal_id: waiting,
        },
    ] {
        refused(inbox.send(message), "low on disk space");
    }
    // The executor can still finish what the owner approved.
    let executor = inbox.executor_message(Command::Snapshot);
    inbox.service.agent_request(&executor).unwrap();
    let client_key = public(&inbox.agent);
    inbox
        .control(OwnerControl::BlockAgent { client_key })
        .unwrap();
}
