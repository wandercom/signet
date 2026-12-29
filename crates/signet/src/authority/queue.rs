//! The owner's controls over who can ask, and over many waiting requests at once.
//!
//! Stopping, muting and blocking only take away what an agent can do, so a signed-in
//! owner does them without another passkey check. Giving any of it back, and declining
//! requests, takes a verified passkey. Nothing here ever approves a request.
use super::*;

/// How long a decline can be undone. The agent still sees the request as pending for
/// this long, so undoing it never takes back an answer that the agent already has.
pub(crate) const UNDO_SECONDS: i64 = 30;
/// Longest mute. A longer one is a block, which the agent can see.
const MUTE_SECONDS: i64 = 30 * 86_400;
/// How long a repeat of a declined request gets the same no, without reaching the owner.
pub(crate) const REMEMBER_SECONDS: i64 = 3600;

const STOPPED: &str = "the owner stopped new requests";
const BLOCKED: &str = "the owner blocked this agent";
/// Also what the agent's command says, word for word.
pub const REFUSED: &str = "the owner declines this request every time";

/// The rows hold only exceptions: an agent without one can ask as usual.
pub(crate) fn schema(connection: &Connection) -> Result<()> {
    // `queue_declines` is the earlier table for `declines`. It held 30 seconds of undo.
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS queue_agents (
            client TEXT PRIMARY KEY, blocked INTEGER NOT NULL DEFAULT 0,
            muted_until INTEGER NOT NULL DEFAULT 0);
        DROP TABLE IF EXISTS queue_declines;
        CREATE TABLE IF NOT EXISTS declines (
            proposal_id TEXT PRIMARY KEY REFERENCES owner_proposals(id),
            client TEXT NOT NULL, external INTEGER NOT NULL,
            batch TEXT NOT NULL, undo_until INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS declines_queue ON declines(client,external,undo_until);
        CREATE TABLE IF NOT EXISTS refusals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client TEXT NOT NULL, topic TEXT NOT NULL,
            effect TEXT NOT NULL, -- Empty for every request about that topic.
            proposal_id TEXT NOT NULL REFERENCES owner_proposals(id),
            batch TEXT NOT NULL, -- Undoing this decline removes the rule too.
            until INTEGER, used INTEGER NOT NULL DEFAULT 0, last_used INTEGER,
            UNIQUE(client,topic,effect));",
    )?;
    Ok(())
}

pub(crate) fn stopped(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM meta WHERE key='requests_stopped')",
        [],
        |r| r.get(0),
    )?)
}
pub(crate) fn accepting(conn: &Connection) -> Result<()> {
    if stopped(conn)? {
        return reject(STOPPED);
    }
    Ok(())
}
pub(crate) fn stop(tx: &Transaction<'_>) -> Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO meta(key,value) VALUES ('requests_stopped','1')",
        [],
    )?;
    Ok(())
}
pub(crate) fn resume(tx: &Transaction<'_>) -> Result<()> {
    if tx.execute("DELETE FROM meta WHERE key='requests_stopped'", [])? != 1 {
        return reject("new requests are not stopped");
    }
    Ok(())
}

/// Names the owner's list as it is now. A request that was hidden or declined comes back
/// to the list only through an undo, which is counted, or when a mute ends, which leaves
/// fewer mutes until a new one is counted. So each changes the name, and a page that knows
/// the name can't decline a request that it never showed.
pub(crate) fn list_name(conn: &Connection, now: i64) -> Result<String> {
    Ok(conn.query_row(
        "SELECT (SELECT COALESCE(MAX(value),0) FROM meta WHERE key='list_changes') || '.' ||
             (SELECT COUNT(*) FROM queue_agents WHERE muted_until>?1)",
        [now],
        |r| r.get(0),
    )?)
}
pub(crate) fn list_changed(tx: &Transaction<'_>) -> Result<()> {
    tx.execute(
        "INSERT INTO meta(key,value) VALUES ('list_changes','1')
         ON CONFLICT(key) DO UPDATE SET value=CAST(value+1 AS TEXT)",
        [],
    )?;
    Ok(())
}

/// Refuses a blocked agent. Its own messages all fail, and so does spending a grant
/// that it was given before the block.
pub(crate) fn not_blocked(conn: &Connection, client: &str) -> Result<()> {
    let blocked: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM queue_agents WHERE client=?1 AND blocked=1)",
        [client],
        |r| r.get(0),
    )?;
    if blocked {
        return reject(BLOCKED);
    }
    Ok(())
}
/// Blocks an agent and declines everything it has waiting, for good, also what the owner
/// approved and it did not collect yet. Takes back its passes, and declines those that
/// another agent asked for so that this one can carry them. Returns how many it declined.
pub(crate) fn block(tx: &Transaction<'_>, client: &str, rev: u64, now: i64) -> Result<usize> {
    tx.execute(
        "INSERT INTO queue_agents(client,blocked) VALUES (?1,1)
         ON CONFLICT(client) DO UPDATE SET blocked=1",
        [client],
    )?;
    tx.execute("DELETE FROM declines WHERE client=?1", [client])?;
    pass::withdraw_all(tx, client, now)?;
    Ok(tx.execute(
        "UPDATE owner_proposals SET state='rejected'
         WHERE (client=?1 OR json_extract(action,'$.pass.holder')=?1)
           AND state IN ('pending','allowed') AND expires>?2 AND revision=?3",
        params![client, now, rev],
    )?)
}
pub(crate) fn unblock(tx: &Transaction<'_>, client: &str) -> Result<()> {
    if tx.execute(
        "UPDATE queue_agents SET blocked=0 WHERE client=?1 AND blocked=1",
        [client],
    )? != 1
    {
        return reject("this agent is not blocked");
    }
    Ok(())
}
/// Hides an agent's requests for a while. They still wait, count and expire as usual.
/// Muting again can only make it longer: a shorter mute shows requests sooner.
pub(crate) fn mute(tx: &Transaction<'_>, client: &str, seconds: i64, now: i64) -> Result<i64> {
    if !(60..=MUTE_SECONDS).contains(&seconds) {
        return reject("a mute lasts from one minute to 30 days");
    }
    list_changed(tx)?;
    Ok(tx.query_row(
        "INSERT INTO queue_agents(client,muted_until) VALUES (?1,?2)
         ON CONFLICT(client) DO UPDATE SET muted_until=MAX(muted_until,excluded.muted_until)
         RETURNING muted_until",
        params![client, now + seconds],
        |r| r.get(0),
    )?)
}
pub(crate) fn unmute(tx: &Transaction<'_>, client: &str, now: i64) -> Result<()> {
    if tx.execute(
        "UPDATE queue_agents SET muted_until=0 WHERE client=?1 AND muted_until>?2",
        params![client, now],
    )? != 1
    {
        return reject("this agent is not muted");
    }
    Ok(())
}
pub(crate) fn muted(conn: &Connection, client: &str, now: i64) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM queue_agents WHERE client=?1 AND muted_until>?2)",
        params![client, now],
        |r| r.get(0),
    )?)
}

/// The requests to decline together: one agent's, or everything on the owner's list, which
/// leaves out muted agents. With a topic, only those about that. `through` is the newest
/// one that the owner's page counted and `list` is the name of its list, so a request that
/// arrived or came back after that is never declined unseen.
pub(crate) fn waiting(
    conn: &Connection,
    client: Option<&str>,
    topic: Option<&str>,
    through: i64,
    list: &str,
    rev: u64,
    now: i64,
) -> Result<Vec<String>> {
    if list_name(conn, now)? != list {
        return reject("your list changed after this page loaded it");
    }
    let ids = conn
        .prepare(
            "SELECT id FROM owner_proposals
             WHERE state='pending' AND expires>?1 AND revision=?2 AND rowid<=?4
               AND (?5 IS NULL OR topic=?5)
               AND CASE WHEN ?3 IS NULL
                   THEN client NOT IN (SELECT client FROM queue_agents WHERE muted_until>?1)
                   ELSE client=?3 END
             ORDER BY rowid",
        )?
        .query_map(params![now, rev, client, through, topic], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    Ok(ids)
}
/// Declines the listed requests that still wait, together, and says how to undo it.
/// The others already ended, which is also a no.
pub(crate) fn decline(
    tx: &Transaction<'_>,
    ids: &[String],
    rev: u64,
    now: i64,
) -> Result<Option<Value>> {
    tx.execute("DELETE FROM declines WHERE undo_until<=?1", [now])?;
    let (batch, undo_until) = (id(), now + UNDO_SECONDS);
    let mut declined = Vec::new();
    // Prepared once, because there can be as many as the inbox holds.
    let mut end = tx.prepare(
        "UPDATE owner_proposals SET state='rejected',remembered=?4
         WHERE id=?1 AND state='pending' AND expires>?2 AND revision=?3",
    )?;
    let mut keep = tx.prepare(&format!(
        "INSERT INTO declines(proposal_id,client,external,batch,undo_until)
         SELECT id,client,{},?2,?3 FROM owner_proposals WHERE id=?1",
        inbox::EXTERNAL
    ))?;
    for id in ids {
        if end.execute(params![id, now, rev, now + REMEMBER_SECONDS])? == 1 {
            keep.execute(params![id, batch, undo_until])?;
            declined.push(id);
        }
    }
    if declined.is_empty() {
        return Ok(None);
    }
    audit(
        tx,
        "owner_declined",
        &json!({"batch":batch,"proposal_ids":declined}),
        now,
    )?;
    Ok(Some(
        json!({"state":"rejected","declined":declined.len(),"batch":batch,"undo_until":undo_until}),
    ))
}
/// Whether a declined request can still go back to waiting.
pub(crate) fn undoable(conn: &Connection, proposal_id: &str, now: i64) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM declines WHERE proposal_id=?1 AND undo_until>?2)",
        params![proposal_id, now],
        |r| r.get(0),
    )?)
}
/// How many declined requests can still go back to waiting in one of an agent's queues.
pub(crate) fn undoable_in(
    conn: &Connection,
    client: &str,
    external: bool,
    rev: u64,
    now: i64,
) -> Result<u64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM declines d CROSS JOIN owner_proposals p ON p.id=d.proposal_id
         WHERE d.client=?1 AND external=?2 AND undo_until>?3 AND expires>?3 AND revision=?4",
        params![client, external, now, rev],
        |r| r.get(0),
    )?)
}
/// Puts what one decline took away back to waiting, until each request's own expiry.
/// It approves nothing.
pub(crate) fn undo(tx: &Transaction<'_>, batch: &str, rev: u64, now: i64) -> Result<usize> {
    let restored = tx.execute(
        "UPDATE owner_proposals SET state='pending',remembered=0
         WHERE state='rejected' AND expires>?2 AND revision=?3 AND id IN
             (SELECT proposal_id FROM declines WHERE batch=?1 AND undo_until>?2)",
        params![batch, now, rev],
    )?;
    tx.execute("DELETE FROM declines WHERE batch=?1", [batch])?;
    tx.execute("DELETE FROM refusals WHERE batch=?1", [batch])?;
    if restored == 0 {
        return reject("too late to undo: the agent may already have the answer");
    }
    list_changed(tx)?;
    Ok(restored)
}
/// What the owner approved and the agent did not collect yet, the first to end first.
pub(crate) fn uncollected(conn: &Connection, rev: u64, now: i64) -> Result<Value> {
    let mut rows = conn
        .prepare(&format!(
            "SELECT id,client,expires,{} FROM owner_proposals
             WHERE state='allowed' AND revision=?1 AND expires>?2 ORDER BY expires LIMIT ?3",
            inbox::SUMMARY
        ))?
        .query_map(params![rev, now, inbox::INBOX_PAGE + 1], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?
        .map(|row| {
            let (id, client, until, review) = row?;
            let review = inbox::summary_review(serde_json::from_str(&review)?);
            Ok(json!({"proposal_id":id,"client_key":client,"until":until,"review":review}))
        })
        .collect::<Result<Vec<_>>>()?;
    let more = rows.len() as u64 > inbox::INBOX_PAGE;
    rows.truncate(inbox::INBOX_PAGE as usize);
    Ok(json!({"requests":rows,"more":more}))
}
/// Takes back a yes that the agent did not collect. The request waits again, undecided.
pub(crate) fn take_back(tx: &Transaction<'_>, id: &str, rev: u64, now: i64) -> Result<()> {
    if tx.execute(
        "UPDATE owner_proposals SET state='pending'
         WHERE id=?1 AND state='allowed' AND expires>?2 AND revision=?3",
        params![id, now, rev],
    )? != 1
    {
        return reject("too late to take back: the agent already collected it, or it ended");
    }
    list_changed(tx)
}
pub(crate) fn remembered_sql() -> String {
    format!(
        "SELECT id,client,remembered,{} FROM owner_proposals
         WHERE revision=?1 AND remembered>0 AND remembered>?2
         ORDER BY remembered DESC LIMIT ?3",
        inbox::SUMMARY
    )
}
/// The declined requests that a repeat gets its no from, newest first. The index covers
/// only `remembered>0`, so each query on it says that in so many words.
pub(crate) fn remembered(conn: &Connection, rev: u64, now: i64) -> Result<Value> {
    let mut rows = conn
        .prepare(&remembered_sql())?
        .query_map(params![rev, now, inbox::INBOX_PAGE + 1], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?
        .map(|row| {
            let (id, client, until, review) = row?;
            let review = inbox::summary_review(serde_json::from_str(&review)?);
            Ok(json!({"proposal_id":id,"client_key":client,"until":until,"review":review}))
        })
        .collect::<Result<Vec<_>>>()?;
    let more = rows.len() as u64 > inbox::INBOX_PAGE;
    rows.truncate(inbox::INBOX_PAGE as usize);
    Ok(json!({"requests":rows,"more":more}))
}
/// Lets one declined request, or all of them, be asked again.
pub(crate) fn forget(
    tx: &Transaction<'_>,
    proposal_id: Option<&str>,
    rev: u64,
    now: i64,
) -> Result<usize> {
    let forgotten = tx.execute(
        "UPDATE owner_proposals SET remembered=0
         WHERE revision=?2 AND remembered>0 AND remembered>?3 AND (?1 IS NULL OR id=?1)",
        params![proposal_id, rev, now],
    )?;
    if forgotten == 0 {
        return reject("this no is not remembered any more");
    }
    Ok(forgotten)
}
/// Declines a waiting request. From now on, also declines without asking the owner this
/// exact request again, or every request of its agent about the same topic. It lasts until
/// its end or until the owner removes it, also when other rules change.
pub(crate) fn refuse(
    tx: &Transaction<'_>,
    proposal_id: &str,
    exact: bool,
    until: Option<i64>,
    rev: u64,
    now: i64,
) -> Result<Option<Value>> {
    let (client, topic, effect): (String, String, Option<String>) = tx.query_row(
        "SELECT client,topic,effect FROM owner_proposals WHERE id=?1",
        [proposal_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let effect = match effect {
        _ if !exact => String::new(),
        Some(effect) => effect,
        // It was filed before effects were kept. It must not turn into a wider rule.
        None => return reject("this request is too old for that; decline it once instead"),
    };
    let same: Vec<String> = tx
        .prepare(
            "SELECT id FROM owner_proposals
             WHERE state='pending' AND expires>?1 AND revision=?2 AND client=?3 AND topic=?4
               AND ?5 IN ('',effect)",
        )?
        .query_map(params![now, rev, client, topic, effect], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    let Some(mut declined) = decline(tx, &same, rev, now)? else {
        return Ok(None);
    };
    // The rule says no from here on. A no that is remembered as well would hide that.
    tx.execute(
        "UPDATE owner_proposals SET remembered=0
         WHERE remembered>0 AND client=?1 AND topic=?2 AND ?3 IN ('',effect)",
        params![client, topic, effect],
    )?;
    tx.execute("DELETE FROM refusals WHERE until<=?1", [now])?;
    tx.execute(
        "INSERT OR REPLACE INTO refusals(client,topic,effect,proposal_id,batch,until)
         VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            client,
            topic,
            effect,
            proposal_id,
            declined["batch"].as_str(),
            until
        ],
    )?;
    declined["every_time"] = json!(true);
    Ok(Some(declined))
}
/// Whether the owner declines this request every time. Counts it if so.
pub(crate) fn refused(
    tx: &Transaction<'_>,
    client: &str,
    action: &str,
    review: &str,
    effect: &str,
    now: i64,
) -> Result<bool> {
    let used = tx.execute(
        &format!(
            "UPDATE refusals SET used=used+1,last_used=?5
             WHERE client=?1 AND topic={} AND effect IN ('',?4) AND (until IS NULL OR until>?5)",
            inbox::topic_sql("?2", "?3")
        ),
        params![client, action, review, effect, now],
    )?;
    Ok(used > 0)
}
/// Lets an agent ask again for what was declined every time.
pub(crate) fn accept_again(tx: &Transaction<'_>, id: i64) -> Result<()> {
    if tx.execute("DELETE FROM refusals WHERE id=?1", [id])? != 1 {
        return reject("this is not declined every time any more");
    }
    Ok(())
}
/// What the owner declines every time, with an example of each, newest first.
pub(crate) fn refusals(conn: &Connection, now: i64) -> Result<Vec<Value>> {
    let summary = inbox::SUMMARY;
    conn.prepare(&format!(
        "SELECT r.id,r.client,r.topic,r.effect!='',r.until,r.used,r.last_used,{summary}
         FROM refusals r JOIN owner_proposals p ON p.id=r.proposal_id
         WHERE r.until IS NULL OR r.until>?1 ORDER BY r.id DESC"
    ))?
    .query_map([now], |r| {
        let rule = json!({"id":r.get::<_, i64>(0)?,"client_key":r.get::<_, String>(1)?,
            "topic":r.get::<_, String>(2)?,"exact":r.get::<_, bool>(3)?,
            "until":r.get::<_, Option<i64>>(4)?,"used":r.get::<_, u64>(5)?,
            "last_used":r.get::<_, Option<i64>>(6)?});
        Ok((rule, r.get::<_, String>(7)?))
    })?
    .map(|row| {
        let (mut rule, summary) = row?;
        rule["review"] = inbox::summary_review(serde_json::from_str(&summary)?);
        Ok(rule)
    })
    .collect()
}
/// Declines that can still be undone, newest first.
pub(crate) fn undoable_batches(conn: &Connection, rev: u64, now: i64) -> Result<Vec<Value>> {
    let batches = conn
        .prepare(
            // CROSS JOIN starts from the few recent declines, not from the whole inbox.
            "SELECT batch,COUNT(*),undo_until FROM declines
             CROSS JOIN owner_proposals ON id=proposal_id
             WHERE undo_until>?1 AND expires>?1 AND revision=?2
             GROUP BY batch ORDER BY MAX(declines.rowid) DESC",
        )?
        .query_map(params![now, rev], |r| {
            Ok(
                json!({"batch":r.get::<_,String>(0)?,"declined":r.get::<_,u64>(1)?,
                "undo_until":r.get::<_,i64>(2)?}),
            )
        })?
        .collect::<std::result::Result<_, _>>()?;
    Ok(batches)
}
/// Each registered agent with what it has waiting and what the owner set for it.
pub(crate) fn agents(
    conn: &Connection,
    config: &AuthorityConfig,
    share: u64,
    rev: u64,
    now: i64,
) -> Result<Vec<Value>> {
    let waiting = inbox::waiting_by_agent(conn, rev, now)?;
    let mut find = conn.prepare("SELECT blocked,muted_until FROM queue_agents WHERE client=?1")?;
    config
        .agent_keys
        .iter()
        .map(|client| {
            let (blocked, muted): (bool, i64) = find
                .query_row([client], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?
                .unwrap_or_default();
            let has = waiting.get(client).copied().unwrap_or_default();
            // Full as `inbox::has_room` counts it, with the declines that can be undone.
            let external = has.external + undoable_in(conn, client, true, rev, now)?;
            let other = has.other + undoable_in(conn, client, false, rev, now)?;
            Ok(
                json!({"client_key":client,"waiting":has.external + has.other,
                "full":external.max(other) >= share,"newest":has.newest,
                "blocked":blocked,"muted_until":(muted > now).then_some(muted)}),
            )
        })
        .collect()
}
