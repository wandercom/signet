//! The list of waiting requests that the owner sees, and how many of them can wait.
use super::*;
use std::{collections::BTreeMap, time::Instant};

/// Whether a request is for an action outside Signet. The index on waiting requests holds
/// this exact expression, so listing and counting never read the requests themselves.
pub(crate) const EXTERNAL: &str = "json_extract(action,'$.kind')='external'";

/// What a request is about: `external:` and the issuer it names, or its kind for the
/// others. The index holds it too.
pub(crate) fn topic_sql(action: &str, review: &str) -> String {
    format!(
        "iif(json_extract({action},'$.kind')='external',
            'external:'||json_extract({action},'$.issuer'),json_extract({review},'$.kind'))"
    )
}

/// The service answers one message at a time, so every agent waits while it lists the
/// inbox. A tenth of a second is about the longest pause that people don't notice.
const LISTING: Duration = Duration::from_millis(100);
/// Made-up requests that the listing is timed with.
const SAMPLE: u32 = 4096;
/// What each queue could hold before the limit was measured. A slow moment while the
/// service starts never takes an agent below it.
const FEWEST: u64 = 32;

/// How many requests may wait in one queue. Each registered agent has two, one for
/// external requests and one for purchases and rule changes.
///
/// It times the real listing on this machine, works out how many requests that lists
/// within `LISTING`, and shares them equally. So an agent that fills its queues can
/// neither slow the inbox down nor take room from another agent. Shares go by registered
/// key, which is verified on every message: anyone can make up a name, but not a key.
pub(crate) fn share(agents: usize) -> Result<u64> {
    let conn = Connection::open_in_memory()?;
    proposals::schema(&conn)?;
    queue::schema(&conn)?;
    conn.execute(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?1)
         INSERT INTO owner_proposals(id,client,revision,expires,topic,action,review)
         SELECT printf('%064x',i),printf('%064x',i%?2),0,1+i%300,
             printf('external:%064x',i),
             json_object('kind',iif(i%4,'external','rule')),
             json_object('kind','external','title','A made-up request') FROM n",
        params![SAMPLE, agents],
    )?;
    let mut fastest = Duration::MAX;
    for _ in 0..3 {
        let start = Instant::now();
        page(&conn, 0, 0, None)?;
        waiting_by_agent(&conn, 0, 0)?;
        groups(&conn, 0, 0)?;
        fastest = fastest.min(start.elapsed());
    }
    Ok(divide(fastest, agents))
}
/// The equal share of what the inbox can hold, when `SAMPLE` requests took `listed` to list.
pub(crate) fn divide(listed: Duration, agents: usize) -> u64 {
    let fits = LISTING.as_nanos() * u128::from(SAMPLE) / listed.as_nanos().max(1);
    let queues = 2 * agents.max(1) as u128;
    u64::try_from(fits / queues).unwrap_or(u64::MAX).max(FEWEST)
}

pub(crate) fn queue_sql() -> String {
    format!(
        "SELECT COUNT(*) FROM owner_proposals WHERE state='pending' AND expires>?1
         AND revision=?2 AND client=?3 AND ({EXTERNAL})=?4"
    )
}
/// Refuses one more request when the agent's queue for its kind is full. A full queue
/// takes nothing from the agent's other queue, or from another agent.
pub(crate) fn has_room(
    conn: &Connection,
    client: &str,
    external: bool,
    share: u64,
    rev: u64,
    now: i64,
) -> Result<()> {
    let waiting: u64 = conn.query_row(&queue_sql(), params![now, rev, client, external], |r| {
        r.get(0)
    })?;
    // A declined request can still come back, so it keeps its place until its undo ends.
    let undoable = queue::undoable_in(conn, client, external, rev, now)?;
    if waiting + undoable >= share {
        return reject("too many requests from this agent already wait for the owner");
    }
    Ok(())
}

/// What one agent has waiting.
#[derive(Clone, Copy, Default)]
pub(crate) struct Waiting {
    pub external: u64,
    pub other: u64,
    pub newest: Option<i64>,
}
pub(crate) fn agents_sql() -> String {
    format!(
        "SELECT client,COUNT(*) FILTER (WHERE {EXTERNAL}),
             COUNT(*) FILTER (WHERE NOT {EXTERNAL}),MAX(rowid) FROM owner_proposals
         WHERE state='pending' AND expires>?1 AND revision=?2 GROUP BY client"
    )
}
pub(crate) fn waiting_by_agent(
    conn: &Connection,
    rev: u64,
    now: i64,
) -> Result<BTreeMap<String, Waiting>> {
    let agents = conn
        .prepare(&agents_sql())?
        .query_map(params![now, rev], |r| {
            let (external, other, newest) = (r.get(1)?, r.get(2)?, r.get(3)?);
            Ok((
                r.get(0)?,
                Waiting {
                    external,
                    other,
                    newest,
                },
            ))
        })?
        .collect::<std::result::Result<_, _>>()?;
    Ok(agents)
}

/// Requests listed in one page of the owner inbox. At least two per possible
/// agent, so the first page always holds the newest request of each agent's
/// external queue and of its other queue.
pub(crate) const INBOX_PAGE: u64 = 128;
/// The requests on the owner's list at time `?1` and revision `?2`: waiting, and not from
/// a muted agent.
const SHOWN: &str = "state='pending' AND expires>?1 AND revision=?2
    AND client NOT IN (SELECT client FROM queue_agents WHERE muted_until>?1)";

pub(crate) fn total_sql() -> String {
    format!("SELECT COUNT(*),MAX(rowid) FROM owner_proposals WHERE {SHOWN}")
}
/// Takes turns between queues, each from its newest request down. SQLite takes the kind
/// from the index only when it is read before the window function, not inside it.
pub(crate) fn first_page_sql() -> String {
    format!(
        "WITH listed AS MATERIALIZED (
             SELECT rowid AS filed, client, {EXTERNAL} AS external
             FROM owner_proposals WHERE {SHOWN} AND ?4 IS NULL)
         SELECT filed, ROW_NUMBER() OVER (
             PARTITION BY client, external ORDER BY filed DESC) AS turn
         FROM listed ORDER BY turn, filed DESC LIMIT ?3"
    )
}

/// One page of the waiting requests as short summaries, how many wait in all, and
/// where the next page starts (null at the end).
///
/// A summary has only what the list shows. The exact text to approve comes from
/// `OwnerService::request`, one request at a time, so a full inbox never loads
/// every review.
///
/// The first page takes turns between queues: however many requests one agent
/// files, it cannot push another agent's newest request off that page. The turns
/// shift as requests come and go, so the pages after it list every waiting
/// request from the newest down, each starting below the last one read. A
/// request that ends between two pages then never makes another one skipped.
/// They repeat what the first page held; the inbox drops those.
pub(crate) fn page(conn: &Connection, rev: u64, now: i64, before: Option<i64>) -> Result<Value> {
    let (waiting, newest): (u64, Option<i64>) =
        conn.query_row(&total_sql(), params![now, rev], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    // Pick the page first, then take only the fields the list shows out of SQLite,
    // in one pass over each review. No exact text leaves the database here.
    let picked = if before.is_some() {
        format!(
            "SELECT rowid AS filed, 0 AS turn FROM owner_proposals
             WHERE {SHOWN} AND rowid<?4 ORDER BY rowid DESC LIMIT ?3"
        )
    } else {
        first_page_sql()
    };
    let mut rows: Vec<(i64, Value)> = conn
        .prepare(&format!(
            "SELECT filed,id,client,expires,{SUMMARY}
             FROM ({picked}) JOIN owner_proposals ON owner_proposals.rowid=filed
             ORDER BY turn, filed DESC"
        ))?
        .query_map(params![now, rev, INBOX_PAGE + 1, before], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?
        .map(|row| {
            let (filed, id, client, expires, review) = row?;
            let review = summary_review(serde_json::from_str(&review)?);
            Ok((
                filed,
                json!({"proposal_id":id,"client_key":client,"expires_at":expires,"review":review}),
            ))
        })
        .collect::<Result<_>>()?;
    let more = rows.len() as u64 > INBOX_PAGE;
    rows.truncate(INBOX_PAGE as usize);
    let next = match before {
        _ if !more => None,
        Some(_) => rows.last().map(|(filed, _)| *filed),
        None => newest.map(|filed| filed + 1),
    };
    let requests: Vec<Value> = rows.into_iter().map(|(_, request)| request).collect();
    Ok(json!({"waiting":waiting,"requests":requests,"next":next,"newest":newest}))
}
/// Each agent's waiting requests by topic. Agents take turns, each with its biggest group
/// first, so one that makes up many issuers can't hide another agent's groups.
pub(crate) fn groups_sql() -> String {
    format!(
        "WITH listed AS MATERIALIZED (
             SELECT client, topic FROM owner_proposals WHERE {SHOWN}),
         grouped AS (
             SELECT client, topic, COUNT(*) AS waiting FROM listed GROUP BY client, topic)
         SELECT client, topic, waiting, ROW_NUMBER() OVER (
             PARTITION BY client ORDER BY waiting DESC, topic) AS turn
         FROM grouped ORDER BY turn, waiting DESC, client LIMIT ?3"
    )
}
pub(crate) fn groups(conn: &Connection, rev: u64, now: i64) -> Result<Value> {
    let mut groups = conn
        .prepare(&groups_sql())?
        .query_map(params![now, rev, INBOX_PAGE + 1], |r| {
            Ok(
                json!({"client_key":r.get::<_, String>(0)?,"topic":r.get::<_, String>(1)?,
                "waiting":r.get::<_, u64>(2)?}),
            )
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let more = groups.len() as u64 > INBOX_PAGE;
    groups.truncate(INBOX_PAGE as usize);
    Ok(json!({"groups":groups,"more":more}))
}

/// What the owner looks for on the list.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Find {
    pub client_key: Option<String>,
    pub topic: Option<String>,
    /// Words that all have to be somewhere in the request.
    #[serde(default)]
    pub text: String,
    /// Those that end soonest first, instead of the newest.
    #[serde(default)]
    pub ending: bool,
    /// Where the last answer stopped: when that request ends, and its place in the list.
    pub after: Option<(i64, i64)>,
}
const LONGEST_FIND: usize = 200;

pub(crate) fn find_sql(ending: bool) -> String {
    let (past, order) = if ending {
        ("(expires,rowid)>(?5,?6)", "expires,rowid")
    } else {
        ("rowid<?6", "rowid DESC")
    };
    format!(
        "SELECT expires,rowid FROM owner_proposals INDEXED BY owner_proposals_inbox
         WHERE {SHOWN} AND (?3 IS NULL OR client=?3) AND (?4 IS NULL OR topic=?4)
             AND (?5 IS NULL OR ?6 IS NULL OR {past}) ORDER BY {order}"
    )
}
/// One page of the requests that fit, in the order the owner asked for.
///
/// Looking for words reads whole requests, so this stops after `LISTING` even when it
/// found few or none, and says where to go on. Other messages get their turn in between.
pub(crate) fn find<'a>(
    conn: &Connection,
    find: &Find,
    names: impl Fn(&str) -> &'a str,
    rev: u64,
    now: i64,
) -> Result<Value> {
    if find.text.chars().count() > LONGEST_FIND {
        return reject("look for something shorter");
    }
    let start = Instant::now();
    let (ends, filed) = find.after.unzip();
    let waiting = conn
        .prepare(&find_sql(find.ending))?
        .query_map(
            params![now, rev, find.client_key, find.topic, ends, filed],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?
        .collect::<std::result::Result<Vec<(i64, i64)>, _>>()?;
    let text = find.text.to_lowercase();
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut read = conn.prepare(&format!(
        "SELECT id,client,{SUMMARY},iif(?2,review,'null') FROM owner_proposals WHERE rowid=?1"
    ))?;
    let (mut requests, mut after) = (Vec::new(), None);
    for (place, (expires, filed)) in waiting.iter().enumerate() {
        let (id, client, summary, review): (String, String, String, String) = read
            .query_row(params![filed, !words.is_empty()], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?;
        let mut all = format!("{client}\n{}", names(&client));
        gather(&serde_json::from_str(&review)?, &mut all);
        let all = all.to_lowercase();
        if words.iter().all(|word| all.contains(word)) {
            let review = summary_review(serde_json::from_str(&summary)?);
            requests.push(
                json!({"proposal_id":id,"client_key":client,"expires_at":expires,"review":review}),
            );
        }
        if requests.len() as u64 == INBOX_PAGE || start.elapsed() > LISTING {
            after = (place + 1 < waiting.len()).then_some((expires, filed));
            break;
        }
    }
    Ok(json!({"requests":requests,"after":after}))
}
/// Searchable text in a review, each on its own line. Pass parameter names are supplied
/// by the agent. Schema field names and generated explanations are left out.
fn gather(review: &Value, all: &mut String) {
    let pass_review = review.get("kind").and_then(Value::as_str) == Some("pass");
    gather_text(review, all, pass_review);
}

fn add_line(all: &mut String, text: &str) {
    all.push('\n');
    all.push_str(text);
}

fn gather_text(value: &Value, all: &mut String, pass_review: bool) {
    match value {
        Value::String(text) => add_line(all, text),
        Value::Array(items) => items.iter().for_each(|item| gather_text(item, all, false)),
        Value::Object(fields) => {
            for (name, field) in fields {
                match (name.as_str(), field) {
                    ("effect" | "meaning", _) => {}
                    ("parameters", Value::Object(parameters)) if pass_review => {
                        for (name, allowed) in parameters {
                            add_line(all, name);
                            // Only the outer one_of or up_to belongs to the schema.
                            let value = allowed
                                .get("one_of")
                                .or_else(|| allowed.get("up_to"))
                                .unwrap_or(allowed);
                            gather_pass_value(value, all);
                        }
                    }
                    _ => gather_text(field, all, false),
                }
            }
        }
        _ => {}
    }
}

/// The owner sees the whole allowed value, including any fields the agent named
/// `effect` or `meaning` inside an object.
fn gather_pass_value(value: &Value, all: &mut String) {
    match value {
        Value::String(text) => add_line(all, text),
        Value::Array(items) => items.iter().for_each(|item| gather_pass_value(item, all)),
        Value::Object(fields) => {
            for (name, field) in fields {
                add_line(all, name);
                gather_pass_value(field, all);
            }
        }
        _ => add_line(all, &value.to_string()),
    }
}

/// The fields of a review that `summary_review` reads. They leave SQLite in one pass over
/// the review, and the exact text stays there.
pub(crate) const SUMMARY: &str = "json_extract(review,'$.kind','$.title','$.request_digest',
    '$.purchase.currency','$.purchase.total_minor','$.after.kind','$.after.category',
    '$.issuer','$.rule_id','$.after.merchant','$.after.currency','$.after.total_minor','$.purchase.merchant',
    '$.grant_id','$.action','$.checker','$.holder','$.holder_name','$.uses')";
/// The part of a review that a list shows.
pub(crate) fn summary_review(
    [kind, title, request_digest, currency, total_minor, after, category, issuer, rule_id, merchant, limit_currency, limit, seller, grant_id, action, checker, holder, holder_name, uses]: [Value; 19],
) -> Value {
    let mut review = json!({"kind":kind,"title":title});
    if kind == "external" {
        review["request_digest"] = request_digest;
        review["issuer"] = issuer;
    } else if kind == "purchase" {
        review["purchase"] =
            json!({"merchant":seller,"currency":currency,"total_minor":total_minor});
    } else if kind == "pass" {
        review["action"] = action;
        review["checker"] = checker;
        review["holder"] = holder;
        review["holder_name"] = holder_name;
        review["uses"] = uses;
    } else if kind == "grant_revoke" {
        review["grant_id"] = grant_id;
    } else {
        review["rule_id"] = rule_id;
        if after == "require_confirmation" {
            review["after"] = json!({"kind":after,"category":category});
        } else if after == "spend_limit" {
            review["after"] = json!({"kind":after,"merchant":merchant,"currency":limit_currency,
                "total_minor":limit});
        }
    }
    review
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pass_text(allowed: Allowed) -> String {
        let review = json!({"kind":"pass","parameters":{"sample":allowed}});
        let mut text = String::new();
        gather(&review, &mut text);
        text
    }

    #[test]
    fn only_the_outer_one_of_is_a_schema_label() {
        let choice = json!({"effect": [{"one_of": "foil"}], "meaning": "proof"});
        let text = pass_text(Allowed::OneOf(vec![choice]));
        for word in ["effect", "foil", "meaning", "proof", "one_of"] {
            assert_eq!(
                text.lines().filter(|line| *line == word).count(),
                1,
                "{word}"
            );
        }
    }

    #[test]
    fn literal_choices_are_separate_search_terms() {
        let text = pass_text(Allowed::OneOf(vec![json!(false), json!(-2.5), json!(null)]));
        for word in ["false", "-2.5", "null"] {
            assert!(text.lines().any(|line| line == word), "{word}");
        }
    }

    #[test]
    fn only_the_number_is_searchable_in_an_up_to_limit() {
        let text = pass_text(Allowed::UpTo(25));
        assert!(text.lines().any(|line| line == "25"));
        assert!(!text.contains("up_to"));
    }
}
