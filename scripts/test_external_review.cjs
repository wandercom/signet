// Exercise the actual owner renderer without a network connection or live credentials.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const js = fs.readFileSync(path.join(__dirname, '../crates/signet/src/authority/owner/assets/app.js'), 'utf8');
const element = {addEventListener() {}, setAttribute() {}, classList: {toggle() {}}};
const context = vm.createContext({
  document: {body: {dataset: {preview: 'true'}}, getElementById: () => element, querySelectorAll: () => []},
  setInterval() {}
});
vm.runInContext(js, context);
const digest = '1234abcd'.repeat(8);
const html = context.reviewCard({
  agent_label: 'My <agent>', client_key: 'f'.repeat(64), expires_at: 1800000000,
  proposal_id: 'test', review: {kind:'external', issuer:'nessus', request_digest:digest,
    document:'\n  <a href="https://example.test">A & B</a>\n<script>alert(1)</script>\n'}
});
assert.ok(html.includes('External action'));
assert.ok(html.includes('My &lt;agent&gt;'));
assert.ok(html.includes('ffffffff…ffff'));
assert.ok(html.includes('nessus'));
assert.ok(html.includes('1234abcd…abcd') && html.includes(digest));
assert.ok(html.includes('\n  &lt;a href=&quot;https://example.test&quot;&gt;A &amp; B&lt;/a&gt;\n&lt;script&gt;alert(1)&lt;/script&gt;\n'));
assert.doesNotMatch(html, /<a\b|<script\b|Only this rule/);
