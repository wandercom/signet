//! When a changed rule starts to allow more. A rule lets an agent act without the owner being
//! asked, so what a change adds to that waits for a while. The owner sees the change in that
//! time and can still put the rule back.
//!
//! Nothing here judges whether a change allows more or less. Each earlier version of a rule
//! keeps counting until its time is up, beside the rule as it is now. A purchase has to fit
//! all of them, and one rule has to allow it in every version. So whatever a change takes
//! away is gone at once, and whatever it adds has to wait, however the changes follow.
use super::*;

pub(crate) const LONGEST: i64 = 30 * 86_400;
/// Until the owner sets another one. Meanwhile the agent asks the owner, so nothing is lost.
const USUAL: i64 = 2 * 86_400;

pub(crate) fn schema(conn: &Connection) -> Result<()> {
    // Without a body, there was no rule in that version.
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS earlier_rules (
            rule_id TEXT NOT NULL, version INTEGER NOT NULL, body TEXT, until INTEGER NOT NULL,
            PRIMARY KEY (rule_id,version));",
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

/// Notes that a rule went from its version `was`, with the body `old`, to `new`. Each earlier
/// version counts for its own time, so one that took something away does too. Returns when
/// what the changes of this rule add has all started, if not at once.
pub(crate) fn note(
    tx: &Transaction<'_>,
    rule_id: &str,
    was: u64,
    old: Option<String>,
    new: Option<&str>,
    now: i64,
) -> Result<Option<i64>> {
    tx.execute("DELETE FROM earlier_rules WHERE until<=?1", [now])?;
    let until = now + saved_delay(tx)?.at(now);
    if old.as_deref() != new && until > now {
        tx.execute(
            "INSERT INTO earlier_rules(rule_id,version,body,until) VALUES (?1,?2,?3,?4)",
            params![rule_id, was, old, until],
        )?;
    }
    Ok(tx.query_row(
        "SELECT MAX(until) FROM earlier_rules WHERE rule_id=?1",
        [rule_id],
        |r| r.get(0),
    )?)
}
/// Each rule with all its versions that count now: the one that the owner sees first, and
/// then the earlier ones. A version without a rule is nothing.
pub(crate) fn rules(conn: &Connection, now: i64) -> Result<Vec<Vec<Option<Rule>>>> {
    let mut rules: BTreeMap<String, Vec<Option<Rule>>> = BTreeMap::new();
    let mut stmt = conn.prepare(
        "SELECT id,version,body FROM rules
         UNION ALL SELECT rule_id,version,body FROM earlier_rules WHERE until>?1
         ORDER BY version DESC",
    )?;
    let mut rows = stmt.query([now])?;
    while let Some(row) = rows.next()? {
        let body: Option<String> = row.get(2)?;
        let rule = body.map(|body| serde_json::from_str(&body)).transpose()?;
        rules.entry(row.get(0)?).or_default().push(rule);
    }
    Ok(rules.into_values().collect())
}
/// The earliest version of a rule that still counts, which is the one to go back to, and its
/// number. That is 0 where there was no rule yet.
pub(crate) fn before(conn: &Connection, rule_id: &str, now: i64) -> Result<(u64, Option<Rule>)> {
    let (version, body): (u64, Option<String>) = conn
        .query_row(
            "SELECT version,body FROM earlier_rules WHERE rule_id=?1 AND until>?2
             ORDER BY version LIMIT 1",
            params![rule_id, now],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or(AuthorityError::Rejected(
            "this change already counts in full; change the rule again instead",
        ))?;
    let rule = body.map(|body| serde_json::from_str(&body)).transpose()?;
    Ok((version, rule))
}
/// The rule that comes back when the owner puts this one back, as long as both are still the
/// versions that the owner saw.
pub(crate) fn seen(
    conn: &Connection,
    rule_id: &str,
    version: u64,
    to: u64,
    now: i64,
) -> Result<Option<Rule>> {
    let (earlier, rule) = before(conn, rule_id, now)?;
    let current: u64 = conn.query_row("SELECT version FROM rules WHERE id=?1", [rule_id], |r| {
        r.get(0)
    })?;
    if (current, earlier) != (version, to) {
        return reject("this rule changed again; look at it once more");
    }
    Ok(rule)
}
/// Puts a rule back as it was, all of it at once.
pub(crate) fn put_back(
    tx: &Transaction<'_>,
    rule_id: &str,
    version: u64,
    to: u64,
    now: i64,
) -> Result<()> {
    let rule = seen(tx, rule_id, version, to, now)?;
    let body = rule.map(|rule| serde_json::to_string(&rule)).transpose()?;
    tx.execute(
        "UPDATE rules SET version=version+1,body=?1 WHERE id=?2",
        params![body, rule_id],
    )?;
    tx.execute("DELETE FROM earlier_rules WHERE rule_id=?1", [rule_id])?;
    Ok(())
}
/// When all that the changes of each rule add has started, for those that still wait.
pub(crate) fn starts(conn: &Connection, now: i64) -> Result<BTreeMap<String, i64>> {
    Ok(conn
        .prepare("SELECT rule_id,MAX(until) FROM earlier_rules WHERE until>?1 GROUP BY rule_id")?
        .query_map([now], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<_, _>>()?)
}
