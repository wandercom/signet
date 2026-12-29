//! How long a request waits for the owner. Some questions can wait for days, and some only
//! for minutes, so the owner sets the longest wait for each topic. An agent can ask for less.
use super::*;

/// The shortest wait, because the owner needs time to read the request.
pub(crate) const SHORTEST: i64 = 60;
/// The longest one. A question that nobody answers in a month is asked again, if it still matters.
pub(crate) const LONGEST: i64 = 30 * 86_400;
/// Until the owner sets another one. Everyone sleeps, so it covers a night.
const USUAL: i64 = 86_400;
/// Names the wait for each topic that has none of its own.
const OTHERS: &str = "";

pub(crate) fn schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS waits (topic TEXT PRIMARY KEY, seconds INTEGER NOT NULL);",
    )?;
    Ok(())
}
fn set_for(conn: &Connection, topic: &str) -> Result<Option<i64>> {
    Ok(conn
        .query_row("SELECT seconds FROM waits WHERE topic=?1", [topic], |r| {
            r.get(0)
        })
        .optional()?)
}
/// The longest that a request about this topic waits.
fn longest(conn: &Connection, topic: &str) -> Result<i64> {
    Ok(match set_for(conn, topic)? {
        Some(seconds) => seconds,
        None => set_for(conn, OTHERS)?.unwrap_or(USUAL),
    })
}
/// Checks how long an agent asks a request to wait, for a repeat as well.
pub(crate) fn possible(asked: Option<i64>) -> Result<()> {
    if asked.is_some_and(|seconds| !(SHORTEST..=LONGEST).contains(&seconds)) {
        return reject("a request can wait from 60 seconds to 30 days");
    }
    Ok(())
}
/// When a request that arrives now ends. An agent that asks for more gets what the owner
/// allows, and sees that in the answer.
pub(crate) fn end(
    conn: &Connection,
    topic: &str,
    asked: Option<i64>,
    review: &Value,
    now: i64,
) -> Result<i64> {
    let longest = longest(conn, topic)?;
    let end = now + asked.unwrap_or(longest).min(longest);
    // A purchase can't outlast the price that it was quoted, or a revocation its grant.
    Ok(review["expires_at"]
        .as_i64()
        .map_or(end, |quoted| quoted.min(end)))
}
/// Sets the longest wait for one topic, or for all that have none of their own. Without
/// `seconds`, that goes back to the usual one. The requests that wait now get it as well,
/// counted from when they arrived. Returns how many got another end.
pub(crate) fn set(
    tx: &Transaction<'_>,
    topic: Option<&str>,
    seconds: Option<i64>,
    rev: u64,
    now: i64,
) -> Result<usize> {
    let topic = topic.unwrap_or(OTHERS);
    match seconds {
        Some(seconds) => tx.execute(
            "INSERT INTO waits(topic,seconds) VALUES (?1,?2)
             ON CONFLICT DO UPDATE SET seconds=excluded.seconds",
            params![topic, seconds],
        )?,
        None => tx.execute("DELETE FROM waits WHERE topic=?1", [topic])?,
    };
    // One from before arrivals were kept has no new end, and so stays as it is.
    let changed = tx.execute(
        "UPDATE owner_proposals SET expires=ends FROM (
             SELECT id AS changed, min(arrived+?1,arrived+coalesce(asked,?1),
                 coalesce(json_extract(review,'$.expires_at'),arrived+?1)) AS ends
             FROM owner_proposals
             WHERE state='pending' AND expires>?2 AND revision=?3
               AND iif(?4='',topic NOT IN (SELECT topic FROM waits),topic=?4))
         WHERE id=changed AND expires!=ends",
        params![longest(tx, topic)?, now, rev, topic],
    )?;
    if changed > 0 {
        // A page that shows those that end soonest starts again, so that none is missed.
        queue::list_changed(tx)?;
    }
    Ok(changed)
}
/// What the owner set, for the page.
pub(crate) fn all(conn: &Connection) -> Result<Value> {
    let topics = conn
        .prepare("SELECT topic,seconds FROM waits WHERE topic!='' ORDER BY topic")?
        .query_map([], |r| {
            Ok(json!({"topic":r.get::<_, String>(0)?,"seconds":r.get::<_, i64>(1)?}))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(json!({"others":longest(conn, OTHERS)?,"topics":topics}))
}
/// Keeps the requests that wait, and the no's that are remembered, when the rules change.
/// A grant given under the old rules still ends, collected or not, but a question stays a
/// question. Two kinds go: one about the very rule that changed, because its text shows how
/// that rule was, and one to revoke a grant, because the change already ended every unspent
/// grant. A yes to an external request or a pass stays there to collect: no rule has a part in it.
pub(crate) fn keep(
    tx: &Transaction<'_>,
    rule: Option<&str>,
    old: u64,
    new: u64,
    now: i64,
) -> Result<()> {
    tx.execute(
        "UPDATE owner_proposals SET revision=?1
         WHERE revision=?2 AND (state='pending' AND expires>?3 OR remembered>0 AND remembered>?3
               OR state='allowed' AND expires>?3 AND json_extract(action,'$.kind') IN ('external','pass'))
           AND topic!='grant_revoke'
           AND (?4 IS NULL OR json_extract(review,'$.rule_id') IS NOT ?4)",
        params![new, old, now, rule],
    )?;
    Ok(())
}
