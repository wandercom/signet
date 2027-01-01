'use strict';
const previewMode = document.body.dataset.preview === 'true';
const app = document.getElementById('app');
const errorBox = document.getElementById('error');
const notice = document.getElementById('notice');
let session = {}, data = {}, view = 'inbox', selected = null, detail = null, opening = false, ended = false, busy = false, revokeTarget = null;
let picked = new Set(), blockTarget = null; // Requests picked to decline together, and the agent about to be blocked.
// What the owner looks for in the list: words, an agent, a topic, and which come first.
let look = null;
const MOST_PICKED = 500; // What one passkey check declines at most.
let noticeTimer;
// How far this device's clock is ahead of the service's, which decides when things end.
let ahead = 0;
const serviceTime = () => Date.now()-ahead;
let nativeChallenge=null;
// An unconfirmed sign-out hides everything here, in this browser's other tabs and after a
// reload, until the owner signs out again or asks to see it.
const HIDDEN='signet-hidden', CHANGED='signet-changed';
let hiddenHere=null, outdated=false; // hiddenHere stands in where the browser stores nothing.
const stamp=()=>`${Date.now()} ${Math.random()}`;
function remember(key,value) {try {value===null ? localStorage.removeItem(key) : localStorage.setItem(key,value); return true;} catch {return false;}}
function hide(on) {const value=on?stamp():null; hiddenHere=remember(HIDDEN,value)?null:value;}
function hidden() {try {return hiddenHere || localStorage.getItem(HIDDEN);} catch {return null;}}
let ringDemo = {rings:[], assets:[], rules:[], assignments:[]};
const h = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const short = value => `${String(value).slice(0,8)}…${String(value).slice(-4)}`;
function money(currency, minor) {
  try {
    const digits = new Intl.NumberFormat('en',{style:'currency',currency}).resolvedOptions().maximumFractionDigits;
    const amount = BigInt(minor), factor = 10n ** BigInt(digits);
    return `${currency} ${(amount/factor).toLocaleString('en')}${digits ? '.'+(amount%factor).toString().padStart(digits,'0') : ''}`;
  } catch { return `${currency} ${minor} minor units`; }
}
function toast(message) { clearTimeout(noticeTimer); notice.textContent=message; noticeTimer=setTimeout(()=>notice.textContent='',6500); }
function failure(error) {
  errorBox.textContent = error?.name==='NotAllowedError' ? 'The passkey check was cancelled or unavailable. Nothing was approved. You can try again.' : String(error?.message || error);
  errorBox.hidden=false; errorBox.scrollIntoView({block:'nearest'});
}
async function api(path, body) {
  const response=await fetch(path,{method:body===undefined?'GET':'POST',credentials:'same-origin',cache:'no-store',headers:body===undefined?{}:{'Content-Type':'application/json','X-Signet-CSRF':session.csrf},body:body===undefined?undefined:JSON.stringify(body)});
  const result=await response.json().catch(()=>null);
  if(!response.ok || !result) {
    const error=new Error(result?.error || 'The answer from the service didn’t arrive. Check what is waiting before you try again.');
    error.gone=response.status===410; // This request no longer waits.
    throw error;
  }
  return result;
}
// Finish a passkey step. It may have changed what waits, the rules or the sign-in, even
// if its answer is lost, so nothing from before stays while it is sent, and this browser's
// other tabs load again too. Every caller loads the page again afterwards.
async function finish(path, body) {
  takeDown();
  try {return await api(path,body);} finally {remember(CHANGED,stamp());}
}
function from64(value) {return Uint8Array.from(atob(value.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));}
function to64(value) {return btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
function options(value, registration) {
  const opts=structuredClone(value); opts.publicKey.challenge=from64(opts.publicKey.challenge);
  if(registration) opts.publicKey.user.id=from64(opts.publicKey.user.id);
  for(const field of ['allowCredentials','excludeCredentials']) for(const cred of opts.publicKey[field] || []) cred.id=from64(cred.id);
  return opts;
}
function credentialJSON(credential, registration) {
  if(!credential) throw new Error('No passkey was returned. Nothing was approved.');
  const response={clientDataJSON:to64(credential.response.clientDataJSON)};
  if(registration) {response.attestationObject=to64(credential.response.attestationObject);response.transports=credential.response.getTransports?.() || [];}
  else {response.authenticatorData=to64(credential.response.authenticatorData);response.signature=to64(credential.response.signature);response.userHandle=credential.response.userHandle ? to64(credential.response.userHandle) : null;}
  return {id:credential.id,rawId:to64(credential.rawId),type:credential.type,response,extensions:credential.getClientExtensionResults()};
}
async function registerPasskey(challenge) {
  const credential=await navigator.credentials.create(options(challenge.options,true));
  return finish('/api/enroll/finish',{challenge_id:challenge.challenge_id,credential:credentialJSON(credential,true)});
}
async function authenticate(intent) {
  if(!window.PublicKeyCredential || !navigator.credentials) throw new Error('This browser cannot use passkeys here. Open the trusted Signet address in a supported browser.');
  const challenge=await api('/api/auth/begin',intent);
  const credential=await navigator.credentials.get(options(challenge.options,false));
  const result=await finish('/api/auth/finish',{challenge_id:challenge.challenge_id,credential:credentialJSON(credential,false)});
  if(result.ceremony==='registration') return registerPasskey(result);
  return result;
}
// Everything on the page came from an earlier answer. Take it all down, so that only what
// the service says now comes back. A request that was open stays selected.
function takeDown() {
  data={}; detail=null; ended=false; revokeTarget=blockTarget=nativeChallenge=null; opening=true;
  if(session.authenticated) render();
}
async function refresh({firstEnrollment=false}={}) {
  if(!previewMode) {
    outdated=false; takeDown();
    const before=hidden();
    try {
      session=await api('/api/session');
      // Signed out, so nothing is left to hide, unless another tab hid it while this one asked.
      if(!session.authenticated) {if(hidden()===before) hide(false);}
      else if(!hidden()) {
        data=await api('/api/dashboard',{});
        // Pagination can advance the overall cutoff while the group counts stay the same.
        data.groupNewest=data.newest;
        if(data.time)ahead=Date.now()-data.time*1000;
        if(data.native_rings&&view==='inbox')view='rings';
      }
      if(look && data.requests) {data.requests=[]; data.next=null; if(!await loadMore()) return refresh();}
    } catch(error) {
      opening=false; data={};
      if(session.authenticated) render(); else app.innerHTML=notLoaded;
      throw error;
    }
    opening=false;
    if(session.authenticated && !data.requests) {render(); return;}
  }
  if(!session.authenticated) {look=null; render(); return;}
  if(previewMode) data.agents[0].waiting=data.requests.length+data.muted.length;
  const kept=selected, first=()=>data.requests[0]?.proposal_id || null;
  const listed=()=>data.requests.some(p=>p.proposal_id===selected);
  if(!selected || (previewMode && !listed())) selected=first();
  try {
    try {await openSelected();} catch(error) {
      // Only the answer that it ended lets another request take its place. After
      // any other failure it stays selected, and Refresh tries it again.
      if(!error.gone) throw error;
      if(listed()) {data.requests=data.requests.filter(p=>p.proposal_id!==selected); data.waiting--;}
      selected=first();
      if(kept) toast('The request you had open is no longer in your list.');
      await openSelected();
    }
    // It can wait further down than the first page.
    if(detail && !listed()) data.requests.push(detail);
  } finally {
    picked=new Set(data.requests.map(p=>p.proposal_id).filter(id=>picked.has(id)));
    render(firstEnrollment);
    if(kept && kept!==selected) revealReview();
  }
}
// Do a passkey step. If it is refused or its answer is lost, it may still have taken effect,
// so load everything again. A passkey check cancelled before anything was sent changed nothing.
async function act(step) {
  try {return await step();} catch(error) {
    if(error?.name!=='NotAllowedError' || opening) await refresh().catch(()=>{});
    throw error;
  }
}
// Take everything private off the page at once, and keep it off until the service confirms.
async function signOut() {
  const before=session;
  hide(true);
  const left=api('/api/logout',{});
  session={enrolled:true}; data={}; selected=detail=revokeTarget=blockTarget=nativeChallenge=null; picked.clear(); view='inbox'; render();
  app.innerHTML='<p class="loading">Signing out…</p>';
  try {await left;} catch {
    session=await api('/api/session').catch(()=>before);
    if(session.authenticated) {
      render(); document.getElementById('sign-out-again')?.focus();
      throw new Error('The service didn’t confirm that you’re signed out.');
    }
  }
  // Shows the sign-in page once the service says that no one is signed in. The other tabs
  // ask after this one, because each question without a sign-in starts a new session.
  try {await refresh();} finally {remember(CHANGED,stamp());}
}
// Another tab changed something, or the browser brought back an old copy of this page.
function recheck() {
  if(previewMode) return;
  outdated=true; app.innerHTML=loading;
  if(!busy) run(refresh);
}
// The list holds summaries. Load the complete review of the selected request only.
// Until it arrives, no other request and no decision button stays on the page.
async function openSelected() {
  detail=null; ended=false;
  if(!selected || !session.authenticated) return;
  if(previewMode) {detail=data.requests.find(p=>p.proposal_id===selected); return;}
  opening=true;
  try {render(); detail=await api('/api/request',{proposal_id:selected});}
  catch(error) {ended=error.gone; throw error;} finally {opening=false;}
}
// The review sits at the top of the page, far above a row deep in a long list. After
// a decision, the next request opens from its start, not at its buttons.
function revealReview() {
  const title=document.getElementById('review-title');
  if(!title) return;
  title.focus({preventScroll:true});
  const {top}=title.getBoundingClientRect();
  if(top<0 || top>window.innerHeight/2) (title.closest('.review') || title).scrollIntoView({block:'start',behavior:'instant'});
}
// Add the next requests to the list, and return them. Nothing, if the list has changed.
async function loadMore() {
  const known=new Set(data.requests.map(p=>p.proposal_id));
  let page, added;
  do {
    page=await api(look?'/api/find':'/api/requests',look?{...look,after:data.next}:{before:data.next});
    if(page.policy_revision!==data.policy_revision || page.list!==data.list) return null;
    added=page.requests.filter(p=>!known.has(p.proposal_id));
    data.next=look?page.after:page.next;
  } while(data.next && !added.length);
  // A page of repeats can count new arrivals. If the next fetch fails, the
  // old "Decline all" button stays on screen and must keep its cutoff.
  data.requests.push(...added);
  if(!look) {data.waiting=page.waiting; data.newest=page.newest;}
  return added;
}
async function showMore() {
  const added=await loadMore();
  if(!added) return refresh();
  render(); focusRequest(added[0]?.proposal_id || selected);
}
// Show only what the owner looks for, or everything again.
async function lookFor(wanted) {
  look=wanted; view='inbox'; selected=null;
  await refresh();
  document.getElementById(look?'found':'find')?.focus();
}
function focusRequest(id) {[...document.querySelectorAll('[data-action="select"]')].find(b=>b.dataset.id===id)?.focus();}
function summary(rule) {
  if(!rule) return '<p class="rule-title">No rule</p><p class="rule-text">No standing permission is added.</p>';
  if(rule.kind==='spend_limit') return `<p class="rule-title">Up to ${h(money(rule.currency,rule.total_minor ?? rule.max_total_minor))}</p><p class="rule-text">${h(rule.merchant)} · Per purchase</p>${rule.requirements?`<p class="rule-text">${h(rule.requirements)}</p>`:'<p class="rule-text">Full conditions are unavailable here. A change needs their exact readable text.</p>'}`;
  if(rule.kind==='require_confirmation') return `<p class="rule-title">Always ask first.</p><p class="rule-text">${rule.category ? h(rule.category)+' purchases' : 'Every purchase'}, even inside a spending limit.</p>`;
  if(rule.kind==='reorder') return `<p class="rule-title">The same order, at the same price or less.</p><p class="rule-text">${rule.baseline ? h(rule.baseline.item)+' · '+h(money(rule.baseline.currency,rule.baseline.total_minor)) : 'Based on your approved completed receipt.'}</p><p class="rule-text">${h(rule.meaning || "This separate allowance may exceed a general spending limit. Confirmation rules still apply.")}</p>${rule.baseline ? facts(rule.baseline) : '<p class="rule-text">Full receipt details are unavailable here.</p>'}`;
  return '<p class="rule-text">Exact permission shown in the request details.</p>';
}
const kindLabel = kind => ({external:'External action',pass:'Pass to carry',purchase:'One-time purchase',rule_add:'New rule',rule_edit:'Rule change',rule_remove:'Remove a rule',grant_revoke:'Revoke permission'}[kind] || 'Your approval');
function requestTitle(p) {return p.review.kind==='purchase' ? p.review.title : p.review.after?.kind==='require_confirmation' ? 'Always confirm '+(p.review.after.category || 'purchases') : p.review.title;}
function facts(p) {
  return `<dl class="facts"><div><dt>Merchant</dt><dd>${h(p.merchant)}</dd></div><div><dt>Quantity</dt><dd>${h(p.quantity)}</dd></div><div><dt>Exact item</dt><dd>${h(p.item_id || p.item)}</dd></div><div><dt>Category</dt><dd>${h(p.category || 'As specified in the request')}</dd></div><div class="wide"><dt>Your requirements</dt><dd>${h(p.requirements)}</dd></div><div class="wide"><dt>Purchase terms</dt><dd>${h(p.terms)}</dd></div><div class="wide"><dt>Delivery</dt><dd>${h(p.fulfillment)}</dd></div></dl>`;
}
// Who carries a pass. A key that you registered goes by the name you gave it.
const registered = key => agentList().find(a=>a.client_key===key)?.agent_label;
const holderName = r => registered(r.holder) || `“${r.holder_name}”, a key you haven’t registered`;
// Text is in quotes, so that it can’t pass for a number or for one of these words.
const allowedText = allowed => allowed==='any' ? 'Anything' : allowed.up_to!==undefined ? `A whole number from 1 to ${allowed.up_to}`
  : allowed.one_of.length===1 ? `Only ${JSON.stringify(allowed.one_of[0])}` : `One of ${allowed.one_of.map(v=>JSON.stringify(v)).join(', ')}`;
function passFacts(r) {
  const row=(name,value,extra='')=>`<div class="wide"><dt>${name}</dt><dd${extra}>${value}</dd></div>`;
  const limits=Object.entries(r.parameters).map(([name,allowed])=>row(`With ${h(name)}`,h(allowedText(allowed)),' class="external-text"')).join('');
  return `<dl class="facts">${row('Who carries it',`${h(holderName(r))}<details><summary>${h(short(r.holder))} · Show full key</summary><code>${h(r.holder)}</code></details>`)}${row('The only place it counts',h(r.checker))}${row('What it allows',h(r.action),' class="external-text"')}${limits||row('With','Nothing else')}${row('How often',h(plural(r.uses,'time')))}${row('From',clock(r.starts_at))}${row('Until',clock(r.expires_at))}${row('Why, in the agent’s words',h(r.purpose),' class="external-text"')}</dl>`;
}
function reviewCard(p) {
  const r=p.review;
  const content=r.kind==='external'
    ? `<dl class="facts">
        <div class="wide"><dt>Issuer claimed by this agent</dt><dd>${h(r.issuer)}</dd></div>
        <div class="wide"><dt>Request from the agent</dt><dd class="external-text">${h(r.document)}</dd></div>
        <div class="wide"><dt>Request digest</dt><dd><details><summary>${h(short(r.request_digest))} · Show full digest</summary><code>${h(r.request_digest)}</code></details></dd></div>
        <div class="wide"><dt>Expires</dt><dd>${h(new Date(p.expires_at*1000).toLocaleString())}</dd></div>
      </dl>`
    : r.kind==='pass' ? passFacts(r)
    : r.kind==='purchase'
    ? `<div class="price">${h(money(r.purchase.currency,r.purchase.total_minor))}</div><p class="price-note">Total, including required charges</p>${facts(r.purchase)}`
    : r.kind==='grant_revoke'
      ? `<p class="rule-version">Permission ${h(short(r.grant_id))}</p><p>${h(r.target.item || 'The exact pending permission')}</p>${r.target.merchant ? `<p class="rule-title">${h(money(r.target.currency,r.target.total_minor))}</p>${facts(r.target)}` : `<details><summary>Exact permission being revoked</summary><pre>${h(JSON.stringify(r.target,null,2))}</pre></details>`}`
      : `<div class="before-after"><div class="change-card"><p class="label">Right now</p>${summary(r.before)}</div><div class="change-card after"><p class="label">After your approval</p>${summary(r.after)}</div></div><p class="rule-version">Rule: ${h(r.rule_id)}${r.expected_version ? ' · Current version '+h(r.expected_version) : ' · New addition'}</p>${ruleStart(r.rule_id)}`;
  return `<article class="review" aria-labelledby="review-title"><div class="review-top"><span class="tag">${h(kindLabel(r.kind))}</span><span class="expiry" id="expiry"></span></div><h2 id="review-title" tabindex="-1">${h(r.title)}</h2><p class="agent-line">Requested by ${h(p.agent_label)} · <span title="Registered agent fingerprint">${h(short(p.client_key))}</span></p>${content}<div class="unchanged"><strong>${r.kind==='purchase'?'Just this purchase.':r.kind==='external'?'Signed external approval.':r.kind==='pass'?'A yes that it carries.':'One exact change.'}</strong>${h(r.effect)}</div><div class="actions"><button type="button" class="primary" data-action="approve" data-id="${h(p.proposal_id)}">${previewMode?'Preview approval':'Approve with passkey'} <span aria-hidden="true">↗</span></button><button type="button" class="secondary" data-action="reject" data-id="${h(p.proposal_id)}"> ${r.kind==='external'?'Decline':'Not now'}</button></div>${declineAlways(r)}${waitFor(r)}<p class="passkey-note">${previewMode?'Preview only. No passkey is used and nothing is purchased.':'Your device will ask you to verify. It may use a fingerprint, face, PIN or another authenticator. Signing authority stays with Signet.'}</p></article>`;
}
const topicOf = review => review.kind==='external' ? 'external:'+review.issuer : review.kind;
// Turns the open request into a rule that declines it from now on.
function declineAlways(r) {
  return `<details class="always"><summary>Decline this every time</summary><form id="always-form" class="form"><label for="always-what">What to decline without asking you</label><select id="always-what" name="what"><option value="exact">Only exactly this</option><option value="topic">Every “${h(topicLabel(topicOf(r)))}” from this agent</option></select><p class="field-help">With “only exactly this”, you’re asked again as soon as anything it would do changes. New words alone don’t count.</p><label for="always-days">For how long</label><select id="always-days" name="days"><option value="1">A day</option><option value="7">A week</option><option value="30" selected>30 days</option><option value="">Until I remove it</option></select><button type="submit" class="secondary">${previewMode?'Preview this rule':'Decline every time with passkey'}</button></form></details>`;
}
// What a changed rule adds starts later, so that the owner can still stop it.
const clock = seconds => h(new Date(seconds*1000).toLocaleString());
function ruleStart(id) {
  // An earlier change of the same rule can wait longer than this one would.
  const wait=data.rule_delay?.seconds, first=data.rules.find(r=>r.id===id)?.change?.from, later=data.rule_delay && first>Math.floor(serviceTime()/1000)+wait;
  return wait||later ? `<p class="field-help">What this takes away counts at once. What it adds starts ${later?`${clock(first)}, with the change before it`:`${lasting(wait)} after your yes`}, and you can stop it until then.</p>` : '';
}
const DELAYS = [0,3600,86400,172800,604800,2592000];
const delayed = seconds => seconds ? lasting(seconds) : 'At once';
function ruleDelay() {
  if(!data.rule_delay) return '';
  const {seconds,next}=data.rule_delay, chosen=next ? next.seconds : seconds;
  const times=[...new Set([...DELAYS,seconds,chosen])].sort((a,b)=>a-b).map(s=>`<option value="${s}" ${s===chosen?'selected':''}>${delayed(s)}</option>`).join('');
  return `<section class="tile refusals"><h3>When a changed rule may allow more</h3><p>What a change takes away counts at once. What it adds waits this long. Until then, your agent asks you, and you can put the rule back.</p>${next?`<p>Until ${clock(next.from)}, it is still ${lasting(seconds)}.</p>`:''}<form id="delay-form" class="form"><label for="delay-time">Wait before it allows more</label><select id="delay-time" name="seconds">${times}</select><button type="submit" class="secondary">${previewMode?'Preview this time':'Set with passkey'}</button></form></section>`;
}
// A change that still waits, with the rule as it was and a way back to it.
function ruleChange(r) {
  const c=r.change;
  if(!c) return '';
  const what=!r.rule ? 'You removed this rule. What it kept back still needs your yes' : c.new ? 'This rule is new. What it allows still needs your yes'
    : 'You changed this rule. What it takes away already counts, and what it adds still needs your yes';
  const before=c.new||!r.rule ? '' : `<details class="always"><summary>As it was before</summary>${c.before?summary(c.before):'<p class="rule-text">The earlier text is unavailable here.</p>'}</details>`;
  // Added and removed again, so there is nothing to put back.
  if(c.new&&!r.rule) return `<p><strong>${what}, until ${clock(c.from)}.</strong></p>`;
  return `<p><strong>${what}, until ${clock(c.from)}.</strong></p>${before}<button type="button" class="secondary" data-action="put-back" data-id="${h(r.id)}" aria-label="${c.new?'Remove':'Put back'}: ${h(r.id)}">${c.new?'Remove it again':'Put it back'}, with passkey</button>`;
}
// How long questions of one type wait for an answer. Some matter for days, some for minutes.
const WAITS = [600,3600,86400,259200,604800,2592000];
const roughly = seconds => seconds<172800&&seconds!==86400 ? plural(Math.floor(seconds/3600),'hour') : plural(Math.floor(seconds/86400),'day');
// Exact, so that two different times never read the same.
const lasting = seconds => {
  const days=seconds===86400||seconds>=172800 ? Math.floor(seconds/86400) : 0, rest=seconds-days*86400;
  return [[days,'day'],[Math.floor(rest/3600),'hour'],[Math.floor(rest%3600/60),'minute'],[rest%60,'second']]
    .filter(([count])=>count).map(([count,word])=>plural(count,word)).join(' ');
};
const ownWait = topic => data.waits.topics.find(w=>w.topic===topic)?.seconds;
// Without a topic, it is for every type that has no time of its own.
function waitForm(id,topic) {
  const {others}=data.waits, now=topic ? ownWait(topic) : others, what=topic ? `“${topicLabel(topic)}”` : 'Everything else';
  const times=[...new Set([...WAITS,...(now?[now]:[])])].sort((a,b)=>a-b).map(s=>`<option value="${s}" ${s===now?'selected':''}>${lasting(s)}</option>`).join('');
  return `<form id="wait-${id}" class="form"><input type="hidden" name="topic" value="${h(topic)}"><label for="wait-${id}-time">${h(what)}, from any agent</label><select id="wait-${id}-time" name="seconds">${topic?`<option value="" ${now?'':'selected'}>As long as everything else (${lasting(others)})</option>`:''}${times}</select><button type="submit" class="secondary">${previewMode?'Preview this time':'Set with passkey'}</button></form>`;
}
function waitFor(r) {
  if(!data.waits) return '';
  return `<details class="always"><summary>How long these wait for you</summary><p class="field-help">After that, a request ends, and nothing happens. An agent can ask for less time, but not for more.</p>${waitForm('this',topicOf(r))}</details>`;
}
function waits() {
  if(!data.waits) return '';
  return `<section class="tile refusals"><h3>How long requests wait for you</h3><p>One that you don’t answer in time ends, and nothing happens. An agent can ask for less time, but not for more. A purchase never waits longer than its price holds.</p>${waitForm('others','')}${data.waits.topics.map((w,i)=>waitForm(i,w.topic)).join('')}<p>To give one type a time of its own, open a request and choose “How long these wait for you”.</p></section>`;
}
// The list of waiting requests, with the open one beside it.
// Says what tells one request from another with the same title.
const requestAbout = r => r.review.kind==='purchase' ? h(`${r.review.purchase.merchant}, ${money(r.review.purchase.currency,r.review.purchase.total_minor)}`)
  : r.review.kind==='pass' ? h(`${r.review.action}, at ${r.review.checker}, for ${holderName(r.review)} (${short(r.review.holder)}), ${plural(r.review.uses,'time')}`)
  : r.review.kind==='external' ? h(`${r.review.issuer}, ${short(r.review.request_digest)}`)
  : r.review.after?.kind==='spend_limit' ? h(`${r.review.after.merchant}, up to ${money(r.review.after.currency,r.review.after.total_minor)}, rule ${r.review.rule_id}`)
  : r.review.rule_id ? h(`Only the rule ${r.review.rule_id}`) : h(`Only the permission ${short(r.review.grant_id)}`);
function requestRow(r) {
  const id=h(r.proposal_id);
  return `<div class="row"><input type="checkbox" class="pick" data-pick="${id}" aria-label="Pick ${h(requestTitle(r))} from ${h(r.agent_label)}" ${picked.has(r.proposal_id)?'checked':''}><button type="button" class="request" data-action="select" data-id="${id}" aria-pressed="${r.proposal_id===selected}"><span class="request-kind">${h(kindLabel(r.review.kind))}</span><strong>${h(requestTitle(r))}</strong><small>${requestAbout(r)} · ${h(r.agent_label)}</small></button></div>`;
}
const pickedText = () => `Decline ${picked.size} picked`;
const agentName = key => agentList().find(a=>a.client_key===key)?.agent_label || short(key);
const topicLabel = topic => topic.startsWith('external:') ? `${kindLabel('external')} for ${topic.slice(9)}` : kindLabel(topic);
// Ways to get to one request when many wait. The preview has too few to need them.
function finder() {
  const {groups=[],more}=data.groups||{};
  if(previewMode || (!look && waitingCount()<2)) return '';
  const rows=groups.map((g,i)=>`<li><button type="button" class="link" data-action="look" data-id="${i}">${h(topicLabel(g.topic))} · ${h(g.agent_label)}</button> <button type="button" class="secondary" data-action="reject-group" data-id="${i}" aria-label="Decline all ${g.waiting}: ${h(topicLabel(g.topic))} from ${h(g.agent_label)}">Decline ${g.waiting}</button></li>`).join('');
  return `<details class="finder" ${look?'open':''}><summary id="find">Find or group</summary>
    <form id="find-form" class="form"><label for="find-text">Words in the request, its sender or its type</label><input id="find-text" name="text" type="search" maxlength="200" autocomplete="off" value="${h(look?.text)}"><label for="find-order">Show first</label><select id="find-order" name="order"><option value="newest">The newest</option><option value="ending" ${look?.ending?'selected':''}>Those that expire soonest</option></select><button type="submit" class="secondary">Find</button></form>
    ${rows?`<p class="label">By type and sender</p><ul>${rows}</ul>${more?'<p>There are more groups. Decline some of these to see them, or use the words above.</p>':''}`:''}</details>`;
}
// What the list is narrowed to, and the way back.
function looking() {
  if(!look) return '';
  const what=[look.text&&`“${look.text}”`,look.topic&&topicLabel(look.topic),look.client_key&&agentName(look.client_key)].filter(Boolean).join(' · ') || 'Everything';
  return `<p class="found" id="found" tabindex="-1">${data.next?'At least ':''}${data.requests.length} found: ${h(what)}${look.ending?', soonest to expire first':''}. <button type="button" class="link" data-action="look-everywhere">Show everything</button></p>`;
}
// A yes is there for the agent until its request would have ended, and the owner can still
// take it back. What the agent collected is out of the owner's hands.
function uncollected() {
  const {requests=[],more}=data.uncollected||{};
  if(!requests.length) return '';
  const rows=requests.map(r=>`<div class="record-row"><strong>${h(requestTitle(r))}</strong><p>${requestAbout(r)} · ${h(r.agent_label)}<br>There for it until ${h(new Date(r.until*1000).toLocaleString())}</p><button type="button" class="secondary" data-action="take-back" data-id="${h(r.proposal_id)}" aria-label="Take back your yes to ${h(r.agent_label)}: ${h(requestTitle(r))}">Take back</button></div>`).join('');
  return `<section class="tile uncollected"><h3>Approved, not collected yet</h3><p>The agent hasn’t come for these. Once it does, it has two minutes to use one, or, for a pass, until the pass ends. Until then, you can take your yes back.</p>${rows}${more?'<p>Only those that end soonest are shown.</p>':''}</section>`;
}
// A pass works away from this service, so taking one back reaches a checker with its next list.
function passesOut() {
  const passes=data.passes||[];
  if(!passes.length) return '';
  const limits=r=>r.review.limits==='{}'?'Nothing else goes with it':`Only with ${r.review.limits.length>200?r.review.limits.slice(0,200)+'…':r.review.limits}`;
  const rows=passes.map(r=>`<div class="record-row"><strong>${h(r.review.title)}</strong><p>${requestAbout(r)}<br>${h(limits(r))}<br>Asked for by ${h(r.agent_label)} · Until ${clock(r.ends)}</p><button type="button" class="secondary" data-action="withdraw-pass" data-id="${h(r.proposal_id)}" aria-label="Take back ${h(r.review.title)}: ${requestAbout(r)}. ${h(limits(r))}">Take back</button></div>`).join('');
  return `<section class="tile uncollected"><h3>Passes that agents carry</h3><p>Each works at the one place it names, without asking you. When you take one back, that place refuses it as soon as it reads the new list.</p>${rows}</section>`;
}
function inbox() {
  const muted=mutedCount() ? `<p class="queue-muted">${mutedCount()} more from muted agents. <button type="button" class="link" data-action="view" data-view="agents">See agents</button></p>` : '';
  if(!data.requests.length && !look) return `<section class="empty"><div class="empty-symbol" aria-hidden="true">✓</div><h2>You’re all clear.</h2><p>No requests need your approval right now. Your existing rules stay in place.</p>${muted}</section>${uncollected()}${passesOut()}`;
  const pickable=Math.min(data.requests.length,MOST_PICKED);
  const open=detail ? reviewCard(detail)
    : opening ? '<section class="review" aria-busy="true"><h2 id="review-title" tabindex="-1">Opening the request…</h2><p>Its exact text and your choices appear here.</p></section>'
    : !data.requests.length ? '<section class="empty"><h2>Nothing that waits fits.</h2><p>Try fewer words, or show everything again.</p></section>'
    : ended ? '<section class="empty"><h2>This request no longer waits.</h2><p>Refresh to see what is waiting now.</p></section>'
    : '<section class="empty"><h2>No request is open.</h2><p>Something didn’t load. Refresh to try again.</p></section>';
  return `<div class="workspace"><aside aria-label="Requests waiting for you"><p class="queue-label">Waiting for your say · ${waitingCount()}</p>${finder()}${looking()}
    <div class="queue-tools"><button type="button" class="secondary" id="reject-picked" data-action="reject-picked" ${picked.size?'':'hidden'}>${pickedText()}</button>${pickable>1?`<button type="button" class="link" data-action="pick-shown">Pick the ${pickable} shown</button>`:''}${waitingCount()>1&&!look?`<button type="button" class="link" data-action="reject-all">Decline all ${waitingCount()}</button>`:''}<button type="button" class="link" data-action="view" data-view="agents">Stop, mute or block</button></div>
    <div class="queue">${data.requests.map(requestRow).join('')}</div>${data.next?'<button type="button" class="secondary queue-more" data-action="more">Show more</button>':''}${muted}<p class="queue-note">A suggestion isn’t permission.<br>Only you can give the final yes.<br>New requests appear when you refresh.</p></aside>${open}</div>${uncollected()}${passesOut()}`;
}
// What the owner set for each agent. Stopping, muting and blocking take effect at once.
// Undoing them asks for a passkey.
const isMuted = agent => Boolean(agent.muted_until);
// With native rings, the service sends the agents' names instead, and has no request queue.
const agentList = () => Array.isArray(data.agents) ? data.agents : [];
const mutedCount = () => agentList().filter(isMuted).reduce((sum,agent)=>sum+agent.waiting,0);
function agentTile(agent) {
  const id=h(agent.client_key), button=(action,text,kind='secondary',extra='')=>`<button type="button" class="${kind}" data-action="${action}" data-id="${id}" ${extra}>${text}</button>`;
  const state=agent.blocked ? 'Blocked. Everything it sends is refused.'
    : isMuted(agent) ? `Muted until ${h(new Date(agent.muted_until*1000).toLocaleString())}. Its requests wait and expire without showing in your list.`
    : 'Can ask you.';
  const full=agent.full&&!agent.blocked ? '<p><strong>Too much is waiting.</strong> Its newest requests are refused until you answer some or they expire. A decline makes room once you can’t undo it anymore.</p>' : '';
  const actions=agent.blocked ? button('unblock','Unblock with passkey')
    : `${agent.waiting&&!isMuted(agent)&&!previewMode?button('look-agent','See what it asks'):''}${agent.waiting?button('reject-agent',`Decline all ${agent.waiting}`):''}${isMuted(agent)?button('unmute','Show again with passkey')
      :button('mute','Mute for an hour','secondary','data-seconds="3600"')+button('mute','Mute for a day','secondary','data-seconds="86400"')}${button('block-review','Block')}`;
  const confirm=blockTarget===agent.client_key ? `<div class="danger-confirm"><p>Block <strong>${h(agent.agent_label)}</strong>? ${agent.waiting?`The ${agent.waiting} it has waiting ${agent.waiting===1?'is':'are'} declined for good. `:''}${data.uncollected?.requests.some(r=>r.client_key===agent.client_key)?'What you approved and it didn’t collect is taken away. ':''}Its messages are refused, even where a standing rule would allow the action. An external approval that it already received can still be used until it expires. The passes it asked for or carries are taken back.</p><div class="actions">${button('block','Block now','primary')}<button type="button" class="secondary" data-action="cancel-block">Keep it</button></div></div>` : '';
  return `<article class="tile"><h3>${h(agent.agent_label)}</h3><p class="rule-version" title="Registered agent fingerprint">${h(short(agent.client_key))} · ${agent.waiting} waiting</p><p>${state}</p>${full}<div class="actions">${actions}</div>${confirm}</article>`;
}
function agents() {
  const stop=data.stopped ? '' : '<section class="tile stop-tile"><h3>Too much at once?</h3><p>Stop every agent from asking. What already waits stays in your list until you answer or it expires. Your standing rules keep working. To stop those for one agent, block it.</p><div class="actions"><button type="button" class="primary" data-action="stop">Stop new requests</button></div></section>';
  return `${stop}<div class="collection">${agentList().map(agentTile).join('')}</div>${declinedEarlier()}<p class="queue-note">Each agent is the holder of one registered key. Anything that can use that key counts as the same agent.</p>`;
}
// An agent that repeats one of these gets the same no, without it reaching the owner.
function declinedEarlier() {
  const {requests=[],more}=data.remembered||{};
  if(!requests.length) return '';
  const rows=requests.map(r=>`<div class="record-row"><strong>${h(requestTitle(r))}</strong><p>${requestAbout(r)} · ${h(r.agent_label)}<br>Until ${h(new Date(r.until*1000).toLocaleTimeString())}</p><button type="button" class="secondary" data-action="forget" data-id="${h(r.proposal_id)}" aria-label="Let ${h(r.agent_label)} ask again: ${h(requestTitle(r))}">Let it ask again with passkey</button></div>`).join('');
  return `<section class="tile"><h3>Declined earlier</h3><p>If an agent repeats one of these, it gets the same no and you aren’t asked. A request for anything else still reaches you.</p>${rows}${more?'<p>Older ones aren’t shown.</p>':''}<div class="actions"><button type="button" class="secondary" data-action="forget-all">Forget them all with passkey</button></div></section>`;
}
// These stay at the top of every view for as long as they are true.
function standing() {
  const stopped=data.stopped ? '<div class="standing stopped"><span><strong>New requests are stopped.</strong> No agent can ask you for anything.</span><button type="button" class="secondary" data-action="resume">Accept requests again</button></div>' : '';
  return stopped+(data.undo||[]).map(u=>`<div class="standing" data-undo-until="${h(u.undo_until)}"><span>Declined ${h(u.declined)} ${u.declined===1?'request':'requests'}.</span><button type="button" class="secondary" data-action="undo" data-id="${h(u.batch)}">Undo</button></div>`).join('');
}
const loading='<section class="empty" aria-busy="true"><h2>Checking what is waiting…</h2></section>';
const notLoaded='<section class="empty"><h2>Your Signet didn’t load.</h2><p>Try again in a moment.</p><button type="button" class="secondary" data-action="refresh">Try again</button></section>';
const stillHidden=()=>`<section class="empty"><h2>You may still be signed in.</h2><p>Your requests stay hidden ${hiddenHere?'on this page until you close or reload it. This browser doesn’t let Signet hide them elsewhere, so other tabs may still show them':'in this browser'}.</p><div class="actions"><button type="button" class="primary" id="sign-out-again" data-action="sign-out">Sign out again</button><button type="button" class="secondary" data-action="show">Show my requests</button></div></section>`;
const waitingCount = () => data.waiting ?? data.requests.length;
function rules() {
  return standingRules()+declinedAlways()+ruleDelay()+waits();
}
// What an agent gets a no to without the owner being asked.
function declinedAlways() {
  const refusals=data.refusals||[];
  if(!refusals.length) return '';
  const rows=refusals.map(r=>{
    const what=r.exact ? `${requestTitle(r)} (only exactly this)` : `Every “${topicLabel(r.topic)}”`;
    const used=r.used ? `Declined ${plural(r.used,'time')}, last on ${new Date(r.last_used*1000).toLocaleString()}` : 'Not used yet';
    return `<div class="record-row"><strong>${h(what)}</strong><p>${r.exact?requestAbout(r)+' · ':''}${h(r.agent_label)}<br>${r.until?'Until '+h(new Date(r.until*1000).toLocaleString()):'Until you remove it'} · ${h(used)}</p><button type="button" class="secondary" data-action="accept-again" data-id="${h(r.id)}" aria-label="Ask me again: ${h(what)} from ${h(r.agent_label)}">Ask me again, with passkey</button></div>`;
  }).join('');
  return `<section class="tile refusals"><h3>Declined every time</h3><p>The agent gets a no at once and you aren’t asked. To add one, open a request and choose “Decline this every time”.</p>${rows}</section>`;
}
function standingRules() {
  if(!data.rules.length) return '<section class="empty"><h2>A clear place to start.</h2><p>No standing rules yet. Your agent can propose one, and you decide exactly what changes.</p></section>';
  return `<div class="collection">${data.rules.map(r=>`<article class="tile"><p class="rule-version">${h(r.id)} · Version ${h(r.version)}</p>${r.rule||r.change.before ? summary(r.review || r.rule || r.change.before) : '<p class="rule-title">A removed rule</p>'}${ruleChange(r)}<p>Changes need a separate, exact approval. A one-time purchase never rewrites this rule.</p></article>`).join('')}</div>`;
}
function passkeys() {
  return `<div class="security-grid"><section class="tile"><p class="eyebrow">Your ways in</p><h2>Passkeys, kept personal.</h2><p>Use any enrolled passkey to sign in. Each approval still asks you to verify again.</p>${data.passkeys.map(k=>`<div class="key-row"><div><strong>${h(k.label)}</strong><p>${k.last_used?'Used '+h(new Date(k.last_used*1000).toLocaleDateString()):'Ready when you need it'}</p></div><button class="quiet" data-action="revoke-review" data-id="${h(k.id)}" ${data.passkeys.length<2?'disabled title="Add a backup before removing your last passkey"':''}>Remove</button></div>${revokeTarget===k.id?`<div class="danger-confirm"><p>Remove <strong>${h(k.label)}</strong>? Verify with a different passkey. Pending approvals will expire. A pass that an agent already carries stays until you take it back.</p><div class="actions"><button class="primary" data-action="revoke" data-id="${h(k.id)}">${previewMode?'Preview removal':'Verify and remove'}</button><button class="secondary" data-action="cancel-revoke">Keep it</button></div></div>`:''}`).join('')}<form id="add-passkey" class="form"><label for="passkey-label">Name a backup passkey</label><input id="passkey-label" name="label" maxlength="60" required placeholder="For example, my security key" autocomplete="off"><button type="submit" class="primary">${previewMode?'Preview adding a backup':'Add a backup passkey'}</button></form></section><aside class="recovery"><p class="eyebrow">Keep a second way in</p><h3>Your agent can’t reset your access.</h3><p>Add a backup before you need it. Removing a passkey requires another enrolled passkey, and the last one cannot be removed here.</p><p>If you lose every passkey, approvals stay locked. There is no email link or agent override that silently gives access back.</p><small>Recovery requires a reviewed new authority and reconciliation of outstanding actions.</small></aside></div>`;
}
function authenticationScreen() {
  const enrolled=session.enrolled;
  return `<div class="auth-layout"><div class="auth-story"><p class="eyebrow">Personal authority, simply</p><h1>Your AI.<br>Your call.</h1><p>A purchase worth making. A rule worth changing. Give the exact yes you mean, with your passkey.</p></div><section class="auth-panel"><div class="auth-seal" aria-hidden="true">S</div><h2>${enrolled?'Welcome back.':'Make this Signet yours.'}</h2><p>${enrolled?'Your passkey opens your private approval space. Signing in does not approve any requests.':'Use your private, one-time setup invitation to enroll your first passkey. Your agent cannot enroll it for you.'}</p>${enrolled?'<button type="button" class="primary" data-action="login">Continue with passkey ↗</button>':'<form id="enroll" class="form"><label for="invite">Private setup invitation</label><input id="invite" name="token" type="password" autocomplete="off" required><label for="first-label">Name this passkey</label><input id="first-label" name="label" maxlength="60" placeholder="For example, my phone" required><button type="submit" class="primary">Create my passkey ↗</button></form>'}<p class="passkey-note">Your device may use biometrics, a PIN, or another authenticator. No password is shared with your agent.</p><details class="auth-recovery"><summary>Having trouble with your passkey?</summary><p>Try another enrolled passkey. If none is available, approvals remain locked; your agent cannot bypass this step. Do not reset or restore the authority ledger without a reviewed recovery process.</p></details></section></div>`;
}
function render(firstEnrollment=false) {
  app.setAttribute('aria-busy',String(busy||opening));
  const away=!previewMode && session.authenticated && Boolean(hidden());
  document.getElementById('sign-out').hidden=!session.authenticated || previewMode || away;
  document.getElementById('account-name').textContent=session.authenticated?'Your Signet':'Your private approval space';
  if(outdated){app.innerHTML=loading;return;}
  if(!session.authenticated){app.innerHTML=authenticationScreen();return;}
  if(away){app.innerHTML=stillHidden();return;}
  const needsBackup=firstEnrollment && !data.native_rings && data.passkeys?.length===1;
  const intro=needsBackup
    ? `<section class="intro"><div>
        <p class="eyebrow">First passkey enrolled</p>
        <h1 id="backup-warning" tabindex="-1">Protect your access.</h1>
        <p>If you lose access to your only passkey, you’ll be locked out permanently. There’s no reset. Add a backup on a different device or security key now.</p>
        <div class="actions"><button class="primary" data-action="view" data-view="passkeys">Add a backup passkey</button></div>
      </div></section>`
    : `<section class="intro"><div><p class="eyebrow">Your personal approval space</p><h1>Your call.</h1><p>Your agent can suggest. You decide what happens next.</p></div><div class="trust-note"><span class="trust-icon" aria-hidden="true">⌁</span><span>Every yes is specific.<br>Your passkey keeps it yours.</span></div></section>`;
  app.innerHTML=`${intro}<nav class="nav" aria-label="Your Signet"><button data-action="view" data-view="inbox" aria-pressed="${view==='inbox'}">For you${data.requests?` <span class="count">${waitingCount()}</span>`:''}</button>${agentList().length?`<button data-action="view" data-view="agents" aria-pressed="${view==='agents'}">Agents</button>`:''}${(previewMode||data.native_rings)?`<button data-action="view" data-view="rings" aria-pressed="${view==='rings'}">Rings</button>`:''}<button data-action="view" data-view="rules" aria-pressed="${view==='rules'}">Your rules</button><button data-action="view" data-view="passkeys" aria-pressed="${view==='passkeys'}">Passkeys</button><button class="refresh" data-action="refresh">Refresh</button></nav>${data.requests?standing():''}${!data.requests?(opening?loading:notLoaded):view==='inbox'?inbox():view==='rings'?(data.native_rings?nativeRings():rings()):view==='rules'?rules():view==='agents'&&agentList().length?agents():passkeys()}`;
  tick();
  if(needsBackup)document.getElementById('backup-warning')?.focus();
}
function tick(){dropLateUndo();if(view==='rings'&&ringDemo.assignments.some(a=>a.state==='active'&&a.until<=Date.now())){for(const a of ringDemo.assignments)if(a.until<=Date.now())a.state='zero';render();}const p=detail;const element=document.getElementById('expiry');if(!element||!p)return;const remaining=p.expires_at-Math.floor(serviceTime()/1000);element.title=new Date(p.expires_at*1000).toLocaleString();element.textContent=remaining>0?`Expires in ${remaining<3600?`${Math.floor(remaining/60)}:${String(remaining%60).padStart(2,'0')}`:roughly(remaining)}`:'Expired · refresh to continue';element.classList.toggle('expired',remaining<=0);for(const button of document.querySelectorAll('[data-action="approve"],[data-action="reject"],#always-form button'))button.disabled=remaining<=0||busy;}
// An undo that ran out goes away by itself.
function dropLateUndo() {for(const row of document.querySelectorAll('[data-undo-until]')) row.hidden=Number(row.dataset.undoUntil)*1000<=serviceTime();}
function resetPreview(){
  ringDemo={rings:[{id:'zero',name:'Zero permissions',asset:null,rule:null}],assets:[],rules:[],assignments:[]};
  session={authenticated:true,enrolled:true};view='inbox';selected='lamp';detail=null;revokeTarget=null;
  const arrived=Math.floor(Date.now()/1000), expires_at=arrived+86400;
  const agent={agent_label:'Your personal agent',client_key:'fictional-preview-agent',arrived,expires_at};
  picked.clear();data={display_name:'Your account',policy_revision:4,stopped:false,undo:[],remembered:{requests:[],more:false},uncollected:{requests:[],more:false},passes:[],refusals:[],rule_delay:{seconds:172800,next:null},waits:{others:86400,topics:[]},muted:[],agents:[{...agent,waiting:3,blocked:false,muted_until:null}],passkeys:[{id:'phone',label:'My phone',last_used:Math.floor(Date.now()/1000)},{id:'backup',label:'Backup security key'}],rules:[{id:'amazon-limit',version:1,rule:{kind:'spend_limit',merchant:'amazon.com',currency:'USD',max_total_minor:'5000',requirements:'Household essentials matching the item, size and delivery you chose.'}}],requests:[
    {...agent,proposal_id:'lamp',review:{kind:'purchase',title:'The desk lamp you picked.',purchase:{merchant:'amazon.com',currency:'USD',total_minor:'7500',quantity:1,item:'Desk lamp',item_id:'Preview lamp · warm white',category:'home',requirements:'Warm light, dimmable, and the size you chose.',terms:'One purchase. No subscription or paid add-ons.',fulfillment:'Standard delivery to your approved address.'},effect:'Approve this lamp at this total, just once. Your Amazon spending limit stays USD 50.00.'}},
    {...agent,proposal_id:'electronics',review:{kind:'rule_add',title:'Ask before buying electronics.',rule_id:'electronics-confirm',before:null,after:{kind:'require_confirmation',category:'electronics'},effect:'Add this exact rule once. This does not approve a purchase.'}},
    {...agent,proposal_id:'limit',review:{kind:'rule_edit',title:'A little more room for essentials.',rule_id:'amazon-limit',expected_version:1,before:{kind:'spend_limit',merchant:'amazon.com',currency:'USD',total_minor:'5000',requirements:'Household essentials matching the item, size and delivery you chose.'},after:{kind:'spend_limit',merchant:'amazon.com',currency:'USD',total_minor:'8000',requirements:'Household essentials matching the item, size and delivery you chose.'},effect:'Change this one limit from USD 50.00 to USD 80.00. Other rules stay in place.'}}
  ]};detail=data.requests[0];render();errorBox.hidden=true;
}
async function perform(intent) {
  if(previewMode) {
    if(intent.purpose==='approve'||intent.purpose==='reject') {
      const p=data.requests.find(p=>p.proposal_id===intent.proposal_id);
      if(!p||p.expires_at<=Date.now()/1000)throw new Error('This preview request expired. Reset to explore again.');
      if(intent.purpose==='approve'&&p.review.kind.startsWith('rule_')) {
        if(p.review.kind==='rule_edit') data.rules=data.rules.filter(r=>r.id!==p.review.rule_id);
        data.rules.push({id:p.review.rule_id,version:(p.review.expected_version||0)+1,rule:p.review.after,
          change:{from:Math.floor(Date.now()/1000)+data.rule_delay.seconds,new:!p.review.before,before:p.review.before,to:p.review.expected_version||0}});data.requests=data.requests.filter(r=>r.review.rule_id!==p.review.rule_id);data.uncollected.requests=[];
        toast('Rule changed in the preview. Your other requests still wait.');
      }else{data.requests=data.requests.filter(r=>r.proposal_id!==p.proposal_id);if(intent.purpose==='reject')rememberInPreview([p]);else data.uncollected.requests.push({...p,until:p.expires_at});toast(intent.purpose==='reject'?'Request declined in the preview.':'Exact exception approved in the preview. Nothing was purchased, and you can take it back.');}
    }else if(intent.purpose==='add_passkey'){data.passkeys.push({id:'demo-'+data.passkeys.length,label:intent.label});toast('Backup shown in the preview. No real credential was created.');}
    else if(intent.purpose==='revoke_passkey'){data.passkeys=data.passkeys.filter(k=>k.id!==intent.credential_id);data.requests=[];data.muted=[];data.uncollected.requests=[];revokeTarget=null;toast('Passkey removed in the preview. Pending approvals expired.');}
    else changeAgents(intent);
  }else{const result=await act(()=>authenticate(intent));if(intent.purpose==='approve'||intent.purpose.startsWith('reject'))selected=null;toast(agentNews(result)||(result.state==='approved'?`Approved once. It’s there for the agent until ${new Date(result.collect_by*1000).toLocaleString()}, and you can take it back until the agent collects it.`:result.state==='committed'?result.allows_more_from?`The rule is changed. What it takes away counts now, and what it adds starts ${new Date(result.allows_more_from*1000).toLocaleString()}.`:'Your exact rule change is now active.':result.state==='revoked'?'Passkey removed. Older approvals have expired.':'Passkey verified.'));}
  await refresh();
}
const plural = (count,word) => `${count} ${word}${count===1?'':'s'}`;
function agentNews(result) {
  return {stopped:'New requests are stopped.',resumed:'Your agents can ask you again.',muted:'Muted. Its requests don’t show in your list.',
    unmuted:'Its requests show in your list again.',unblocked:'Unblocked. It can ask you again.',undone:`${plural(result.restored,'request')} back in your list. Nothing was approved.`,
    blocked:`Blocked.${result.declined?` ${plural(result.declined,'request')} declined.`:''}`,rejected:`${plural(result.declined||1,'request')} declined. ${result.every_time?'From now on, that happens without asking you.':'Asking again gets the same no for an hour.'}`,
    withdrawn:'Taken back. A place that checks this pass refuses it as soon as it reads the new list.',
    taken_back:'Taken back. The request waits for you again, and nothing is approved.',
    wait_set:`Saved.${result.changed?` It also applies to ${plural(result.changed,'request')} that already waited.`:''} Nothing was approved.`,
    put_back:'The rule is as it was before the change. Nothing was approved.',
    rule_delay_set:`Saved. ${result.from?`The shorter time starts ${new Date(result.from*1000).toLocaleString()}.`:'It counts for each change from now on.'}`,
    accepted_again:'Removed. If the agent asks again, you’ll see it, unless another of these rules fits. Nothing was approved.',
    forgotten:`${plural(result.forgotten,'request')} can be asked again. Nothing was approved.`}[result.state];
}
// Takes something away from an agent, or puts declined requests back. No passkey step.
async function control(change) {
  if(previewMode) changeAgents(change);
  else {
    // A mute or a block takes the open request off the list if this agent sent it.
    const theirs=detail && detail.client_key===change.client_key;
    const result=await act(()=>finish('/api/control',change));
    if(theirs) selected=null;
    toast(agentNews(result));
  }
  await refresh();
}
const rememberInPreview = declined => data.remembered.requests.unshift(...declined.map(p=>({...p,until:Math.floor(Date.now()/1000)+3600})));
function changeAgents(change) {
  const what=change.control || change.purpose, agent=data.agents[0];
  if(what.startsWith('reject_') || what==='block_agent') {
    const gone=p=>what==='reject_selected' ? change.proposal_ids.includes(p.proposal_id)
      : what!=='reject_always' || (change.exact ? p.proposal_id===change.proposal_id : topicOf(p.review)===topicOf(detail.review));
    if(what==='reject_always') data.refusals.unshift({...detail,id:change.proposal_id,topic:topicOf(detail.review),exact:change.exact,used:0,
      until:change.days && Math.floor(Date.now()/1000)+change.days*86400});
    else if(what!=='block_agent') rememberInPreview(data.requests.filter(gone));
    data.requests=data.requests.filter(p=>!gone(p));
    // Only the agent's own button and a block reach the requests that a mute hides.
    if(change.client_key) data.muted=[];
  }
  if(what==='stop_requests' || what==='resume_requests') data.stopped=what==='stop_requests';
  if(what==='block_agent' || what==='unblock_agent') agent.blocked=what==='block_agent';
  if(what==='block_agent') data.uncollected.requests=[];
  if(what==='mute_agent') {agent.muted_until=Math.floor(Date.now()/1000)+change.seconds;data.muted=data.requests;data.requests=[];}
  if(what==='unmute_agent') {agent.muted_until=null;data.requests=data.muted;data.muted=[];}
  if(what==='forget_declined') data.remembered.requests=data.remembered.requests.filter(r=>change.proposal_id && r.proposal_id!==change.proposal_id);
  if(what==='set_wait') {
    data.waits.topics=data.waits.topics.filter(w=>w.topic!==change.topic);
    if(!change.topic) data.waits.others=change.seconds; else if(change.seconds) data.waits.topics.push({topic:change.topic,seconds:change.seconds});
    // As the service does, count the new time from when each request arrived.
    for(const r of [...data.requests,...data.muted]) if(r.expires_at>Date.now()/1000 && (change.topic ? topicOf(r.review)===change.topic : !ownWait(topicOf(r.review)))) r.expires_at=r.arrived+(change.seconds??data.waits.others);
  }
  if(what==='put_rule_back') data.rules=data.rules.flatMap(r=>r.id!==change.rule_id ? [r] : r.change.new ? [] : [{...r,version:r.version+1,rule:r.change.before,change:null}]);
  if(what==='set_rule_delay') {
    const now=data.rule_delay.seconds;
    data.rule_delay=change.seconds<now ? {seconds:now,next:{seconds:change.seconds,from:Math.floor(Date.now()/1000)+now}} : {seconds:change.seconds,next:null};
  }
  if(what==='take_back') {
    data.requests.unshift(data.uncollected.requests.find(r=>r.proposal_id===change.proposal_id));
    data.uncollected.requests=data.uncollected.requests.filter(r=>r.proposal_id!==change.proposal_id);
  }
  if(what==='accept_again') data.refusals=data.refusals.filter(r=>r.id!==change.id);
  blockTarget=null;
  toast('Changed in the preview only.');
}
// Each button here does one thing to one agent, to the picked requests or to all of them.
const agentActions = {
  'reject-picked': ()=>perform({purpose:'reject_selected',proposal_ids:[...picked]}),
  'pick-shown': async()=>{picked=new Set(data.requests.slice(0,MOST_PICKED).map(p=>p.proposal_id));render();document.getElementById('reject-picked')?.focus();},
  'reject-group': i=>{const {client_key,topic}=data.groups.groups[i];return perform({purpose:'reject_waiting',client_key,topic,through:data.groupNewest,list:data.list});},
  look: i=>{const {client_key,topic}=data.groups.groups[i];return lookFor({text:'',client_key,topic,ending:Boolean(look?.ending)});},
  'look-agent': id=>lookFor({text:'',client_key:id,ending:false}),
  'look-everywhere': ()=>lookFor(null),
  'reject-all': ()=>perform({purpose:'reject_waiting',client_key:null,through:data.newest,list:data.list}),
  'reject-agent': id=>perform({purpose:'reject_waiting',client_key:id,through:data.agents.find(a=>a.client_key===id).newest,list:data.list}),
  stop: ()=>control({control:'stop_requests'}),
  resume: ()=>perform({purpose:'resume_requests'}),
  mute: (id,button)=>control({control:'mute_agent',client_key:id,seconds:Number(button.dataset.seconds)}),
  unmute: id=>perform({purpose:'unmute_agent',client_key:id}),
  block: id=>control({control:'block_agent',client_key:id}),
  unblock: id=>perform({purpose:'unblock_agent',client_key:id}),
  forget: id=>perform({purpose:'forget_declined',proposal_id:id}),
  'accept-again': id=>perform({purpose:'accept_again',id:previewMode?id:Number(id)}),
  'put-back': id=>{const {version,change}=data.rules.find(r=>r.id===id);return perform({purpose:'put_rule_back',rule_id:id,version,to:change.to});},
  'forget-all': ()=>perform({purpose:'forget_declined',proposal_id:null}),
  undo: id=>control({control:'undo_decline',batch:id}),
  'take-back': id=>control({control:'take_back',proposal_id:id}),
  'withdraw-pass': id=>control({control:'withdraw_pass',proposal_id:id})
};
async function run(work){if(busy)return;busy=true;errorBox.hidden=true;app.setAttribute('aria-busy','true');app.classList.add('is-busy');try{await work();}catch(error){failure(error);}finally{busy=false;app.classList.remove('is-busy');app.setAttribute('aria-busy','false');tick();}if(outdated)run(refresh);}
app.addEventListener('click',event=>{const button=event.target.closest('button[data-action]');if(!button||busy)return;const action=button.dataset.action;
  if(action==='native-cancel'){nativeChallenge=null;render();return;}
  if(action==='native-revoke'){run(()=>nativeStage({operation:'revoke',permission_id:button.dataset.id}));return;}
  if(action==='native-confirm'){run(async()=>{const challenge=nativeChallenge;if(!challenge||challenge.expires_at<=Date.now()/1000)throw new Error('Review expired. Start again.');await act(async()=>{const credential=await navigator.credentials.get(options(challenge.options,false));await finish('/api/auth/finish',{challenge_id:challenge.challenge_id,credential:credentialJSON(credential,false)});});toast('Exact change committed. No provider action was executed.');await refresh();});return;}
  if(action==='ring-examples'){loadRingExamples();render();return;}
  if(action==='ring-freeze'){const a=ringDemo.assignments.find(a=>a.id===button.dataset.id);if(a)a.state='zero';render();toast('Returned this worker to zero permissions in the preview. Started actions need reconciliation.');return;}
  if(action==='view'){view=button.dataset.view;render();[...document.querySelectorAll('[data-view]')].find(b=>b.dataset.view===view)?.focus();return;}
  if(action==='select'){run(async()=>{selected=button.dataset.id;try{const opened=openSelected();revealReview();await opened;}catch(error){if(!error.gone)throw error;await refresh();}finally{render();if(detail)revealReview();else focusRequest(selected);}});return;}
  if(action==='revoke-review'){revokeTarget=button.dataset.id;render();return;}
  if(action==='cancel-revoke'){revokeTarget=null;render();return;}
  if(action==='block-review'||action==='cancel-block'){blockTarget=action==='block-review'?button.dataset.id:null;render();return;}
  if(agentActions[action]){run(()=>agentActions[action](button.dataset.id,button));return;}
  run(async()=>{if(action==='refresh'||action==='show'){if(action==='show')hide(false);await refresh();if(document.activeElement===document.body)document.querySelector('.refresh')?.focus({preventScroll:true});}else if(action==='sign-out')await signOut();else if(action==='more')await showMore();else if(action==='login')await perform({purpose:'login'});else if(action==='approve'||action==='reject'){await perform({purpose:action,proposal_id:button.dataset.id});revealReview();}else if(action==='revoke')await perform({purpose:'revoke_passkey',credential_id:button.dataset.id});});
});
app.addEventListener('change',event=>{
  const id=event.target.dataset?.pick;
  if(!id) return;
  if(event.target.checked) picked.add(id); else picked.delete(id);
  const button=document.getElementById('reject-picked');
  button.hidden=!picked.size; button.textContent=pickedText();
});
app.addEventListener('submit',event=>{event.preventDefault();const form=event.target;if(!form.reportValidity())return;const values=new FormData(form);run(async()=>{
  if(form.id.startsWith('native-')){await nativeForm(form.id,values);return;}
  if(form.id.startsWith('ring-')){saveRingPreview(form.id,values);render();return;}
  if(form.id==='find-form'){const text=String(values.get('text')).trim(),ending=values.get('order')==='ending';await lookFor(text||ending?{text,ending}:null);return;}
  if(form.id==='always-form'){const days=Number(values.get('days'))||null;await perform({purpose:'reject_always',proposal_id:detail.proposal_id,exact:values.get('what')==='exact',days});revealReview();return;}
  if(form.id.startsWith('wait-')){await perform({purpose:'set_wait',topic:values.get('topic')||null,seconds:Number(values.get('seconds'))||null});return;}
  if(form.id==='delay-form'){await perform({purpose:'set_rule_delay',seconds:Number(values.get('seconds'))});return;}
  if(form.id==='add-passkey')await perform({purpose:'add_passkey',label:String(values.get('label'))});
  if(form.id==='enroll'){const challenge=await api('/api/enroll/begin',{token:String(values.get('token')),label:String(values.get('label'))});form.reset();await act(()=>registerPasskey(challenge));await refresh({firstEnrollment:true});if(data.native_rings)toast('Your passkey is enrolled. Add a backup when you’re ready.');}
});});
document.getElementById('sign-out').addEventListener('click',()=>run(signOut));
document.getElementById('reset-preview').addEventListener('click',resetPreview);
if(previewMode){document.getElementById('preview-banner').hidden=false;resetPreview();}else{run(refresh);}
window.addEventListener('storage',event=>{if(event.key===HIDDEN||event.key===CHANGED||event.key===null)recheck();});
window.addEventListener('pageshow',event=>{if(event.persisted)recheck();});
setInterval(tick,1000);

function loadRingExamples(){
  ringDemo.assets=[{id:'travel-card',kind:'payment',name:'Travel card',provider:'Example payment broker',source:'provider-held payment capability',mode:'Provider confirmation may be required'},{id:'household-card',kind:'payment',name:'Household card',provider:'Example payment broker',source:'separately approved payment capability',mode:'Delegated route must be supported'},{id:'identity',kind:'personal_data',name:'Identity details',provider:'Example identity provider',source:'selected fields from a protected source',mode:'No document or raw identity is loaded'},{id:'api',kind:'credential',name:'Work API credential',provider:'Example credential broker',source:'opaque credential reference',mode:'Use allowed operations; never reveal the key'}];
  ringDemo.rules=[{id:'travel-rule',kind:'payment',name:'Trip spending',detail:'USD 10,000 total trip budget · travel purchases only'},{id:'dog-rule',kind:'payment',name:'Dog-food replenishment',detail:'The same approved product · no more than the approved baseline'},{id:'identity-rule',kind:'personal_data',name:'Share only the needed fields',detail:'Only an approved recipient, purpose and field list'},{id:'api-rule',kind:'credential',name:'Use the API',detail:'Only named operations at the approved service · no secret export'}];
  ringDemo.rings=[ringDemo.rings[0],{id:'vacation',name:'Vacation',asset:'travel-card',rule:'travel-rule'},{id:'replenish',name:'Replenish',asset:'household-card',rule:'dog-rule'},{id:'work',name:'Work API',asset:'api',rule:'api-rule'}];
  ringDemo.assignments=[];toast('Fictional examples loaded. These are not account defaults.');
}
function rings(){
  const options=(records)=>records.map(r=>`<option value="${h(r.id)}">${h(r.name)}</option>`).join('');
  const cards=ringDemo.rings.map(r=>{const asset=ringDemo.assets.find(a=>a.id===r.asset),rule=ringDemo.rules.find(a=>a.id===r.rule);return `<article class="ring-card ${r.id==='zero'?'zero-ring':''}"><div class="ring-symbol" aria-hidden="true">${r.id==='zero'?'∅':'◉'}</div><div><p class="ring-state">${r.id==='zero'?'Always available':'Your definition'}</p><h3>${h(r.name)}</h3><p>${r.id==='zero'?'No assets. No allowed actions. Your starting point.':`${h(rule?.name||'No rule selected')}<br><span class="ring-binding">protects ${h(asset?.name||'no asset')}</span>`}</p>${r.id!=='zero'?`<details class="ring-edit"><summary>Edit ring</summary><form id="ring-edit-${h(r.id)}" class="form"><input type="hidden" name="id" value="${h(r.id)}"><label for="name-${h(r.id)}">Ring name</label><input id="name-${h(r.id)}" name="name" maxlength="60" value="${h(r.name)}" required><label for="asset-${h(r.id)}">Asset reference</label><select id="asset-${h(r.id)}" name="asset">${ringDemo.assets.map(a=>`<option value="${h(a.id)}" ${a.id===r.asset?'selected':''}>${h(a.name)}</option>`).join('')}</select><label for="rule-${h(r.id)}">Rule</label><select id="rule-${h(r.id)}" name="rule">${ringDemo.rules.map(a=>`<option value="${h(a.id)}" ${a.id===r.rule?'selected':''}>${h(a.name)}</option>`).join('')}</select><button class="secondary">Preview exact change</button></form></details>`:''}</div></article>`}).join('');
  const assignments=ringDemo.assignments.map(a=>{const expired=a.until<=Date.now();const active=a.state==='active'&&!expired;return `<article class="assignment"><div><span class="status-dot ${active?'active':''}" aria-hidden="true"></span><strong>${h(a.agent)}</strong><p>${h(a.task)}</p></div><div><strong>${active?h(a.ring):'Zero permissions'}</strong><p>${active?`Until ${h(new Date(a.until).toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'}))} or task completion`:'No new actions permitted'}</p><p>${h(a.limit)}</p></div><button class="secondary" data-action="ring-freeze" data-id="${h(a.id)}" ${active?'':'disabled'}>Refreeze</button></article>`}).join('');
  return `<section class="ring-intro"><div><p class="ring-state">Interaction preview · no live permissions</p><h2>A ring of permissions.<br>A clear boundary.</h2><p>Choose the rules. Connect the assets they protect. Give one worker the authority it needs, for one task.</p></div><button class="secondary" data-action="ring-examples">Load fictional examples</button></section><div class="rings-grid">${cards}</div>
  <details class="ring-builder"><summary>Add a ring</summary><form id="ring-new" class="form"><label for="ring-name">Name your ring</label><input id="ring-name" name="name" maxlength="60" placeholder="Name this set of permissions" required><label for="ring-asset">Asset reference</label><select id="ring-asset" name="asset" required><option value="">Choose an asset reference</option>${options(ringDemo.assets)}</select><label for="ring-rule">Protect it with a rule</label><select id="ring-rule" name="rule" required><option value="">Choose a rule</option>${options(ringDemo.rules)}</select><p class="field-help">This preview uses fictional references. No credential or payment details are requested.</p><button class="primary">Preview creating ring</button></form></details>
  <section class="ring-section"><h3>Rules and assets, kept separate.</h3><div class="ring-records"><div><h4>Your rules</h4><details class="record-row"><summary>Add a rule</summary><form id="ring-rule-new" class="form"><label for="new-rule-name">Rule name</label><input id="new-rule-name" name="name" maxlength="60" required><label for="new-rule-kind">Asset type</label><select id="new-rule-kind" name="kind"><option value="payment">Payment</option><option value="personal_data">Personal data</option><option value="credential">Credential</option></select><label for="new-rule-detail">Exact conditions</label><input id="new-rule-detail" name="detail" maxlength="200" required><p class="field-help">Text preview only. A live rule requires structured conditions and an exact owner approval.</p><button class="secondary">Preview adding rule</button></form></details>${ringDemo.rules.length?ringDemo.rules.map(r=>`<details class="record-row"><summary>${h(r.name)}</summary><p>${h(r.detail)}</p><form id="ring-rule-${h(r.id)}" class="form"><input type="hidden" name="id" value="${h(r.id)}"><label for="rule-name-${h(r.id)}">Rule name</label><input id="rule-name-${h(r.id)}" name="name" maxlength="60" value="${h(r.name)}" required><label for="rule-detail-${h(r.id)}">Exact conditions</label><input id="rule-detail-${h(r.id)}" name="detail" maxlength="200" value="${h(r.detail)}" required><button class="secondary">Preview rule change</button></form></details>`).join(''):'<p>No rules yet. Begin with an example to explore the editor.</p>'}</div><div><h4>Your asset references</h4>${ringDemo.assets.length?ringDemo.assets.map(a=>`<div class="record-row"><strong>${h(a.name)}</strong><p>${h(a.provider)}<br>${h(a.source)}<br><small>${h(a.mode)}</small></p></div>`).join(''):'<p>No assets connected. Zero permissions grants no access.</p>'}</div></div></section>
  <section class="ring-section"><h3>Who can do what, right now.</h3><p>A ring can serve different workers on separate tasks. Budgets and capability access do not transfer between them.</p>${assignments||'<div class="ring-empty">No active assignments. Every worker starts with zero permissions.</div>'}<details class="ring-builder"><summary>Assign a ring to a task</summary><form id="ring-assign" class="form"><label for="assign-ring">Ring</label><select id="assign-ring" name="ring" required><option value="">Choose a ring</option>${options(ringDemo.rings.filter(r=>r.id!=='zero'))}</select><label for="assign-agent">Worker</label><input id="assign-agent" name="agent" maxlength="60" required placeholder="Name this worker"><label for="assign-task">Exact task</label><input id="assign-task" name="task" maxlength="100" required placeholder="What may it do?"><label for="assign-minutes">End after how many minutes?</label><input id="assign-minutes" name="minutes" type="number" min="1" max="1440" required placeholder="Choose a duration"><p class="field-help">Ends sooner if the task completes. A swap cannot extend this deadline.</p><button class="primary">Preview approval and assignment</button></form></details></section><p class="ring-footnote">Local interaction prototype. Provider adapters and passkey approval of rings still need integration. A provider’s own confirmation is always required when its interface requires it.</p>`;
}
function saveRingPreview(id,values){
  if(!previewMode)throw new Error('Ring controls are only available in the interaction preview.');
  if(id==='ring-rule-new'){ringDemo.rules.push({id:'rule-'+Date.now(),kind:String(values.get('kind')),name:String(values.get('name')),detail:String(values.get('detail'))});toast('Fictional rule added. This text is a design preview, not an executable policy.');
  }else if(id==='ring-assign'){
    const ring=ringDemo.rings.find(r=>r.id===values.get('ring'));const minutes=Number(values.get('minutes'));if(!ring||ring.id==='zero'||!Number.isInteger(minutes)||minutes<1||minutes>1440)throw new Error('Choose a ring and an explicit duration.');
    const rule=ringDemo.rules.find(r=>r.id===ring.rule);ringDemo.assignments.push({id:'assignment-'+Date.now(),ring:ring.name,agent:String(values.get('agent')),task:String(values.get('task')),until:Date.now()+minutes*60000,state:'active',limit:rule?.detail||''});toast('Assignment approved in the preview only. No action was executed.');
  }else if(id.startsWith('ring-rule-')){const rule=ringDemo.rules.find(r=>r.id===values.get('id'));if(rule){rule.name=String(values.get('name'));rule.detail=String(values.get('detail'));}ringDemo.assignments=[];toast('Rule preview changed. Active assignments need a fresh approval.');
  }else{const asset=ringDemo.assets.find(r=>r.id===values.get('asset')),rule=ringDemo.rules.find(r=>r.id===values.get('rule'));if(!asset||!rule)throw new Error('Choose an asset reference and a rule.');if(asset.kind!==rule.kind)throw new Error('Choose a rule for this asset type: payment, personal data, or credential.');const existing=ringDemo.rings.find(r=>r.id===values.get('id'));if(existing){existing.name=String(values.get('name'));existing.asset=asset.id;existing.rule=rule.id;ringDemo.assignments=[];}else{ringDemo.rings.push({id:'ring-'+Date.now(),name:String(values.get('name')),asset:asset.id,rule:rule.id});}toast('Exact ring definition saved in the preview. This does not activate it.');}
}

function nativeRings(){
 const c=data.catalog||{rings:{},rules:{},assets:{}};
 const opts=(records)=>Object.entries(records).map(([id,r])=>`<option value="${h(id)}">${h(r.value.name||id)} · version ${r.version}</option>`).join('');
 const input=(name,label,type='text',extra='')=>`<label for="native-${name}">${label}</label><input id="native-${name}" name="${name}" type="${type}" ${extra} required>`;
 const review=nativeChallenge?`<section class="review-card"><p class="eyebrow">Fresh passkey approval required</p><h2>${h(nativeChallenge.review.title)}</h2><p>${h(nativeChallenge.review.effect)}</p><pre class="exact-record">${h(JSON.stringify(nativeChallenge.review.action,null,2))}</pre><button class="primary" data-action="native-confirm">Approve this exact change with my passkey</button><button class="secondary" data-action="native-cancel">Cancel</button></section>`:'';
 return `${review}<section class="ring-intro"><div><p class="ring-state">Your current authority · revision ${h(data.policy_revision)}</p><h2>Rings, rules and assets.</h2><p>A definition is not an activation. Every change below needs your fresh passkey approval.</p></div></section><div class="rings-grid">${Object.entries(c.rings).map(([id,r])=>`<article class="ring-card ${id==='zero'?'zero-ring':''}"><span class="ring-symbol" aria-hidden="true">${id==='zero'?'∅':'◉'}</span><div><h3>${h(r.value.name)}</h3><p>${id==='zero'?'No assets. No allowed actions.':r.value.bindings.map(b=>`${h(c.assets[b.asset.id]?.value.name||b.asset.id)} · ${b.rules.map(rule=>h(rule.id)+' v'+rule.version).join(', ')}`).join('<br>')}</p><small>Version ${r.version}</small></div></article>`).join('')}</div>
 <details class="ring-builder"><summary>Create or update a ring</summary><form id="native-ring" class="form">${input('ring-id','Ring identifier')} ${input('ring-name','Ring name')}<label for="native-ring-asset">Asset</label><select id="native-ring-asset" name="asset" required><option value="">Choose an asset</option>${opts(c.assets)}</select><label for="native-ring-rule">Rule</label><select id="native-ring-rule" name="rule" required><option value="">Choose a rule</option>${opts(c.rules)}</select><p>Existing identifiers update that exact ring. All bindings appear in the approval. Re-enter an earlier definition to restore it as a new version.</p><button class="primary">Review ring change</button></form></details>
 <section class="ring-section"><h3>Your separate rules</h3>${Object.entries(c.rules).map(([id,r])=>`<details class="record-row"><summary>${h(id)} · version ${r.version}</summary><pre class="exact-record">${h(JSON.stringify(r.value,null,2))}</pre></details>`).join('')||'<p>No rules yet.</p>'}<details class="ring-builder"><summary>Create or update a purchase rule</summary><form id="native-rule" class="form">${input('rule-id','Rule identifier')}${input('merchant','Exact merchant')}${input('category','Category')}${input('currency','Currency','text','pattern="[A-Z]{3}" maxlength="3"')}${input('maximum','Per-purchase maximum in minor units','number','min="0" max="9007199254740991"')}${input('item','Exact item identifier')}${input('requirements','Purchase requirements')}<p>Amounts use currency minor units: USD 500 means $5.00. The exact requirements are bound by their hash.</p><button class="primary">Review rule change</button></form></details></section>
 <section class="ring-section"><h3>Your asset references</h3>${Object.entries(c.assets).map(([id,r])=>`<div class="record-row"><strong>${h(r.value.name)}</strong><p>${h(r.value.source.provider)} · ${h(r.value.source.account_label)}<br>${h(r.value.source.capability_ref)}</p></div>`).join('')||'<p>No assets connected.</p>'}<details class="ring-builder"><summary>Add a synthetic payment reference</summary><form id="native-asset" class="form">${input('asset-id','Asset identifier')}${input('asset-name','Asset name')}${input('provider','Provider label')}${input('account','Account label')}${input('reference','Synthetic capability reference','text','pattern="test:.+"')}<p>Use test: references only. Do not enter a card number, password or API key. No provider adapter is connected.</p><button class="primary">Review reference</button></form></details></section>
 <section class="ring-section"><h3>Worker assignments</h3>${(data.assignments||[]).map(a=>`<article class="assignment"><div><strong>${h(data.agents?.[a.client_key]||short(a.client_key))}</strong><p>${h(a.task_id)}</p></div><div><strong>${h(a.state==='thawed'?a.ring:'Zero permissions')}</strong><p>${h(money(a.currency,a.spent_or_reserved_minor))} spent or reserved of ${h(money(a.currency,a.budget_minor))}</p><p>${a.expires_at?'Ends '+h(new Date(a.expires_at*1000).toLocaleString()):'Not activated'}</p></div><button class="secondary" data-action="native-revoke" data-id="${h(a.permission_id)}">Revoke assignment</button></article>`).join('')||'<p>No assignments. Workers have zero permissions.</p>'}<details class="ring-builder"><summary>Authorize a task</summary><form id="native-assign" class="form"><label for="native-worker">Worker</label><select id="native-worker" name="worker" required>${Object.entries(data.agents||{}).map(([key,name])=>`<option value="${h(key)}">${h(name)}</option>`).join('')}</select><label for="native-target">Ring</label><select id="native-target" name="target" required><option value="">Choose a ring</option>${opts(Object.fromEntries(Object.entries(c.rings).filter(([id])=>id!=='zero')))}</select>${input('task','Task identifier')}${input('budget-currency','Budget currency','text','pattern="[A-Z]{3}" maxlength="3"')}${input('budget','Aggregate budget in minor units','number','min="0" max="9007199254740991"')}${input('operations','Maximum operations','number','min="1" max="1000"')}${input('minutes','Permission duration in minutes','number','min="1" max="1440"')}<p>Expires on task completion or the chosen deadline, whichever happens first. The worker must separately activate this exact ring. This form allows one activation; no automatic renewal.</p><button class="primary">Review task authorization</button></form></details></section>`;
}
async function nativeStage(action){nativeChallenge=await api('/api/auth/begin',{purpose:'manage_rings',expected_revision:data.policy_revision,action});render();document.querySelector('.review-card')?.scrollIntoView({block:'start'});}
async function nativeForm(form,values){
 const val=n=>String(values.get(n)||'').trim();const number=n=>{const v=Number(val(n));if(!Number.isSafeInteger(v)||v<0)throw new Error('Use an exact non-negative integer amount.');return v;};const c=data.catalog;
 if(form==='native-ring'){const id=val('ring-id'),a=val('asset'),r=val('rule');if(!c.assets[a]||!c.rules[r])throw new Error('Choose existing asset and rule records.');if((c.rings[id]?.value.bindings.length||0)>1)throw new Error('This editor handles one asset per ring. Use the full management API for this multi-asset ring.');await nativeStage({operation:'put_ring',id,expected_version:c.rings[id]?.version??null,ring:{name:val('ring-name'),bindings:[{asset:{id:a,version:c.assets[a].version},rules:[{id:r,version:c.rules[r].version}]}]}});}
 else if(form==='native-rule'){const id=val('rule-id'),digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(val('requirements')));await nativeStage({operation:'put_rule',id,expected_version:c.rules[id]?.version??null,rule:{kind:'spend',merchant:val('merchant'),category:val('category'),currency:val('currency'),requirements_digest:[...new Uint8Array(digest)].map(x=>x.toString(16).padStart(2,'0')).join(''),item_ids:[val('item')],max_purchase_minor:number('maximum')}});}
 else if(form==='native-asset'){const id=val('asset-id');await nativeStage({operation:'put_asset',id,expected_version:c.assets[id]?.version??null,asset:{name:val('asset-name'),kind:'payment',source:{provider:val('provider'),account_label:val('account'),capability_ref:val('reference'),operations:['purchase'],interaction_mode:'interactive'}}});}
 else if(form==='native-assign'){const target=val('target'),seconds=number('minutes')*60;await nativeStage({operation:'delegate',permission:{id:[...crypto.getRandomValues(new Uint8Array(32))].map(x=>x.toString(16).padStart(2,'0')).join(''),client_key:val('worker'),task_id:val('task'),targets:[{id:target,version:c.rings[target].version}],currency:val('budget-currency'),budget_minor:number('budget'),max_operations:number('operations'),expires_at:Math.floor(Date.now()/1000)+seconds,max_activation_seconds:seconds,max_swaps:1,shared_budget_id:null}});}
}
