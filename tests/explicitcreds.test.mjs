// Explicit credentials (Windows event 4648) and the network account name in a type 9 logon (4624):
// whose credentials were used. 4648 is routine, so it only alerts after a break-in or when one account
// goes through many others in a few minutes.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseLog } from '../src/parsers.js';
import { parseWindowsDocument } from '../src/windows.js';
import { createDetector } from '../src/engine.js';
import { toMarkdown, describeEvent } from '../src/report.js';
import { toCaseFile, parseCaseFile } from '../src/casefile.js';

const T0 = Date.parse('2026-12-24T03:00:00Z');
const run = (events) => {
  const det = createDetector();
  const alerts = new Map();
  const actions = [];
  for (const e of [...events].sort((a, b) => a.ts - b.ts)) {
    const r = det.ingest(e);
    r.alerts.forEach((a) => alerts.set(a.id, a));
    actions.push(...r.actions);
  }
  return { det, actions, alerts: [...alerts.values()] };
};
const auth = (s, user, ip, ok) => ({ type: 'auth', ts: T0 + s * 1000, ip, user, ok, knownUser: true, source: 'windows' });
const breakIn = (user = 'jsmith', ip = '203.0.113.160') => [...Array.from({ length: 6 }, (_, i) => auth(i, user, ip, false)), auth(10, user, ip, true)];
const use = (s, actor, account, { host = 'FS01', server = 'DC01' } = {}) => ({ type: 'admin', ts: T0 + s * 1000, kind: 'explicit-credentials', eventId: 4648, actor, account, server, host, source: 'windows' });
const of = (alerts, rule) => alerts.filter((a) => a.rule === rule);

// A 4648 as Get-WinEvent | Select-Object TimeCreated, Id, MachineName, Properties | ConvertTo-Json writes it.
const json4648 = ({ sid = 'S-1-5-21-1-2-3-1105', actor = 'jsmith', actorDomain = 'CORP', account = 'administrator', domain = 'CORP', server = 'DC01.corp.example' } = {}) => ({
  TimeCreated: new Date(T0).toISOString(), Id: 4648, MachineName: 'FS01',
  Properties: [sid, actor, actorDomain, 999, '{0}', account, domain, '{0}', server, server, 1, 'C:\\Windows\\System32\\cmd.exe', '-', '-'].map((Value) => ({ Value })),
});
const parse = (o) => parseWindowsDocument(JSON.stringify([json4648(o)]));

test('4648 is read from JSON, and the logons Windows makes for itself are dropped', () => {
  assert.deepEqual(parse({ account: 'Administrator@corp.example' }), [
    { type: 'admin', ts: T0, eventId: 4648, kind: 'explicit-credentials', actor: 'jsmith', account: 'administrator', server: 'DC01.corp.example', host: 'FS01', source: 'windows' },
  ]);
  assert.equal(parse({ server: 'localhost' })[0].server, '');
  // The same name in another domain is another account.
  assert.equal(parse({ account: 'jsmith', domain: 'PARTNER' }).length, 1);
  for (const quiet of [
    { sid: 'S-1-5-18', actor: 'FS01$' },            // winlogon at an interactive logon
    { actor: 'FS01$' },
    { account: 'FS02$' },
    { account: 'jsmith' },                            // typing your own password again
    { account: 'JSMITH@corp.example' },
    { account: '-' },
    { actor: '-' },
    { account: 'DWM-1', domain: 'Window Manager' },
    { account: 'NETWORK SERVICE', domain: 'NT AUTHORITY' },
  ]) assert.equal(parse(quiet).length, 0, JSON.stringify(quiet));
});

test('one 4648 on its own, or a few, is only counted', () => {
  const lone = run([use(0, 'it-admin', 'sql-admin'), use(5, 'it-admin', 'backup'), use(9, 'it-admin', 'web-admin'), use(12, 'it-admin', 'sql-admin')]);
  assert.equal(lone.alerts.length, 0);
  assert.equal(lone.det.snapshot().stats.explicitLogons, 4);
});

test('after a break-in it is high and carries the attacker\'s address, and other accounts and later uses stay quiet', () => {
  const hit = run([...breakIn(), use(100, 'jsmith', 'administrator'), use(130, 'jsmith', 'sql-admin', { server: 'SQL01' })]);
  const [a] = of(hit.alerts, 'explicit-creds-after-breakin');
  assert.deepEqual([a.severity, a.mitre, a.ip, a.hits, a.accounts, a.servers], ['high', 'T1078', '203.0.113.160', 2, ['administrator', 'sql-admin'], ['DC01', 'SQL01']]);
  assert.match(a.detail, /^"jsmith" used the credentials of "administrator" and "sql-admin" on FS01, 2m 00s after a suspected break-in on "jsmith" from 203\.0\.113\.160$/);
  // The guessed account's password used by someone else is the same story.
  assert.equal(of(run([...breakIn(), use(100, 'maria', 'jsmith')]).alerts, 'explicit-creds-after-breakin').length, 1);
  // False positive guards: unrelated people, and more than an hour later.
  assert.equal(of(run([...breakIn(), use(100, 'maria', 'sql-admin')]).alerts, 'explicit-creds-after-breakin').length, 0);
  assert.equal(of(run([...breakIn(), use(3 * 3600, 'jsmith', 'administrator')]).alerts, 'explicit-creds-after-breakin').length, 0);
});

test('one account going through five others in five minutes is a spray, but four, or five over an hour, are not', () => {
  const names = ['aina', 'maria', 'farid', 'm.tan', 'lina'];
  const fast = run(names.map((n, i) => use(i * 2, 'intern', n)));
  const [a] = fast.alerts;
  assert.equal(fast.alerts.length, 1);
  assert.deepEqual([a.rule, a.severity, a.mitre, a.count, a.ip ?? null], ['explicit-creds-spray', 'high', 'T1110.003', 5, null]);
  assert.equal(a.detail, '"intern" used the credentials of 5 different accounts on FS01');
  assert.equal(fast.actions.length, 0);
  assert.equal(run(names.slice(0, 4).map((n, i) => use(i, 'intern', n))).alerts.length, 0);
  assert.equal(run(names.map((n, i) => use(i * 600, 'intern', n))).alerts.length, 0, 'spread over an hour');
  assert.equal(run(names.map((n, i) => use(i, 'intern', n, { host: `FS0${i}` }))).alerts.length, 0, 'spread over computers');
  assert.equal(run(names.map((n, i) => use(i, `user${i}`, n))).alerts.length, 0, 'five different people');
});

test('the sample names whose credentials were used, and Windows\' own 4648 stays out of it', () => {
  const events = parseLog(readFileSync(new URL('../samples/passthehash.xml', import.meta.url), 'utf8'));
  assert.deepEqual(events.filter((e) => e.kind === 'explicit-credentials').map((e) => [e.actor, e.account]), [['dba-lee', 'sql-admin'], ['jsmith', 'administrator']]);
  const { det, alerts } = run(events);
  const [hit] = of(alerts, 'alt-credentials-after-breakin');
  assert.match(hit.detail, /^"jsmith" started something with the credentials of "administrator" /);
  assert.match(hit.evidence, /network account administrator$/);
  assert.match(of(alerts, 'explicit-creds-after-breakin')[0].evidence, /against: DC01\.corp\.example$/);
  const snap = det.snapshot();
  assert.match(toMarkdown(snap), /\| Explicit credential uses \(another account\) \| 2 \|/);
  const c = parseCaseFile(toCaseFile(snap, { stats: snap.stats }));
  assert.equal(c.skipped, 0);
  assert.equal(c.meta.stats.explicitLogons, 2);
});

test('hostile account, computer and server names stay inert, and long lists stay within a case file line', () => {
  const bad = 'x`|](http://x.example)\n## Fake <script>alert(1)</script>';
  const many = Array.from({ length: 30 }, (_, i) => use(100 + i, bad, `${bad}${i}`, { server: bad + 'y'.repeat(100), host: bad }));
  const { det, alerts } = run([...breakIn(bad), ...many]);
  assert.ok(of(alerts, 'explicit-creds-after-breakin').length === 1 && of(alerts, 'explicit-creds-spray').length === 1);
  assert.ok(alerts.every((a) => a.detail.length <= 400 && a.evidence.length <= 400));
  assert.ok(!toMarkdown(det.snapshot()).includes('\n## Fake'));
  assert.equal(describeEvent(use(0, 'jsmith', 'administrator')).text, 'Windows jsmith used the credentials of administrator against DC01 on FS01');
  assert.ok(!describeEvent({ type: 'admin', kind: 'explicit-credentials' }).text.includes('undefined'));
});
