//! When a changed rule starts to allow more. A rule lets an agent act without the owner being
//! asked, so what a change adds to that waits for a while. The owner sees the change in that
//! time and can still put the rule back.
//!
//! Nothing here judges whether a change allows more or less. Until its time is up, a purchase
//! has to fit both the rules as they were and the rules as they are now. So whatever a change
//! takes away is gone at once, and whatever it adds has to wait.
use super::*;

pub(crate) const LONGEST: i64 = 30 * 86_400;
/// Until the owner sets another one. Meanwhile the agent asks the owner, so nothing is lost.
const USUAL: i64 = 2 * 86_400;

pub(crate) fn schema(conn: &Connection) -> Result<()> {
    // `before` is the rule as it was, or nothing where there was no rule.
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS rule_changes (
            rule_id TEXT PRIMARY KEY, before TEXT, until INTEGER NOT NULL);",
    )?;
    Ok(())
}
/// How long a change waits. A shorter time allows more sooner, so it waits as well: until
/// `until`, the time from before still counts.
#[derive(Serialize, Deserialize)]
struct Delay {
    seconds: i64,
    before: i64,
    until: i64,
}
impl Delay {
    fn at(&self, now: i64) -> i64 {
        if self.until > now {
            self.before
        } else {
            self.seconds
        }
    }
}
fn saved_delay(conn: &Connection) -> Result<Delay> {
    let saved: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key='rule_delay'", [], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(match saved {
        Some(saved) => serde_json::from_str(&saved)?,
        None => Delay {
            seconds: USUAL,
            before: USUAL,
            until: 0,
        },
    })
}
/// Sets how long a change waits. Returns when that starts, if not at once.
pub(crate) fn set_delay(tx: &Transaction<'_>, seconds: i64, now: i64) -> Result<Option<i64>> {
    let before = saved_delay(tx)?.at(now);
    let until = if seconds < before { now + before } else { 0 };
    let delay = Delay {
        seconds,
        before,
        until,
    };
    tx.execute(
        "INSERT INTO meta(key,value) VALUES ('rule_delay',?1)
         ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        [serde_json::to_string(&delay)?],
    )?;
    Ok((until > 0).then_some(until))
}
/// The time that counts now, and the one that the owner chose if it has yet to start.
pub(crate) fn delay(conn: &Connection, now: i64) -> Result<Value> {
    let delay = saved_delay(conn)?;
    let next = (delay.until > now).then(|| json!({"seconds":delay.seconds,"from":delay.until}));
    Ok(json!({"seconds":delay.at(now),"next":next}))
}

/// The rule as it was before a change that still waits, and when that change starts.
type Waiting = (Option<String>, i64);
fn waiting(conn: &Connection, rule_id: &str, now: i64) -> Result<Option<Waiting>> {
    Ok(conn
        .query_row(
            "SELECT before,until FROM rule_changes WHERE rule_id=?1 AND until>?2",
            params![rule_id, now],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}
/// Notes that a rule went from `old` to `new`. A second change before the first one starts
/// is measured from the rule as it was before both, and so is a change back to it, which
/// then counts at once. Returns when what the change adds starts, if not at once.
pub(crate) fn note(
    tx: &Transaction<'_>,
    rule_id: &str,
    old: Option<String>,
    new: Option<&str>,
    now: i64,
) -> Result<Option<i64>> {
    let (before, first) = waiting(tx, rule_id, now)?.unwrap_or((old, 0));
    let until = first.max(now + saved_delay(tx)?.at(now));
    tx.execute("DELETE FROM rule_changes WHERE rule_id=?1", [rule_id])?;
    if before.as_deref() == new || until <= now {
        return Ok(None);
    }
    tx.execute(
        "INSERT INTO rule_changes(rule_id,before,until) VALUES (?1,?2,?3)",
        params![rule_id, before, until],
    )?;
    Ok(Some(until))
}
/// The rules as they were before the changes that still wait, or nothing if none does.
pub(crate) fn rules_before(conn: &Connection, now: i64) -> Result<Option<Vec<String>>> {
    let any: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM rule_changes WHERE until>?1)",
        [now],
        |r| r.get(0),
    )?;
    if !any {
        return Ok(None);
    }
    // A removed rule keeps its row in `rules`, so each changed rule has one.
    let rules = conn
        .prepare(
            "SELECT iif(rule_id IS NULL,body,before) AS was
             FROM rules LEFT JOIN rule_changes ON rule_id=id AND until>?1
             WHERE was IS NOT NULL ORDER BY id",
        )?
        .query_map([now], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    Ok(Some(rules))
}
/// The rule as it was before a change that still waits, for the owner to compare.
pub(crate) fn before(conn: &Connection, rule_id: &str, now: i64) -> Result<Option<Rule>> {
    let (before, _) = waiting(conn, rule_id, now)?.ok_or(AuthorityError::Rejected(ENDED))?;
    Ok(before.map(|body| serde_json::from_str(&body)).transpose()?)
}
const ENDED: &str = "this change already counts in full; change the rule again instead";
/// Puts a rule back as it was before a change that still waits.
pub(crate) fn put_back(tx: &Transaction<'_>, rule_id: &str, now: i64) -> Result<()> {
    let (before, _) = waiting(tx, rule_id, now)?.ok_or(AuthorityError::Rejected(ENDED))?;
    tx.execute(
        "UPDATE rules SET version=version+1,body=?1 WHERE id=?2",
        params![before, rule_id],
    )?;
    tx.execute("DELETE FROM rule_changes WHERE rule_id=?1", [rule_id])?;
    Ok(())
}
/// When what the last change of each rule adds starts, for the changes that still wait.
pub(crate) fn starts(conn: &Connection, now: i64) -> Result<BTreeMap<String, i64>> {
    Ok(conn
        .prepare("SELECT rule_id,until FROM rule_changes WHERE until>?1")?
        .query_map([now], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<_, _>>()?)
}
