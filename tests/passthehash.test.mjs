// Alternate credentials (Windows event 4624, logon type 9 through the seclogo service): the trace mimikatz
// sekurlsa::pth leaves when it starts a process with a stolen password hash, and also what an admin's
// runas /netonly writes. Medium on its own, high when the account was just guessed.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseLog } from '../src/parsers.js';
import { parseWindowsDocument, parseWindowsXmlEvent } from '../src/windows.js';
import { createDetector, RULES } from '../src/engine.js';
import { toMarkdown, describeEvent } from '../src/report.js';
import { toCaseFile, parseCaseFile } from '../src/casefile.js';

const run = (events, opts) => {
  const det = createDetector(opts);
  const alerts = new Map();
  const actions = [];
  for (const e of [...events].sort((a, b) => a.ts - b.ts)) {
    const r = det.ingest(e);
    r.alerts.forEach((a) => alerts.set(a.id, a));
    actions.push(...r.actions);
  }
  return { det, actions, alerts: [...alerts.values()] };
};

const T0 = Date.parse('2026-12-22T03:00:00Z');
const props = (values) => values.map((Value) => ({ Value }));
const auth = (s, user, ip, ok) => ({ type: 'auth', ts: T0 + s * 1000, ip, user, ok, knownUser: true, source: 'windows' });
const alt = (s, actor, { host = 'FS01' } = {}) => ({ type: 'admin', ts: T0 + s * 1000, kind: 'alt-credentials', eventId: 4624, actor, host, source: 'windows' });
const breakIn = (user = 'jsmith', ip = '203.0.113.160', at = 0) => [...Array.from({ length: 6 }, (_, i) => auth(at + i, user, ip, false)), auth(at + 10, user, ip, true)];
const of = (alerts, ...rules) => alerts.filter((a) => rules.includes(a.rule));
// A 4624 as Get-WinEvent | Select-Object TimeCreated, Id, Properties | ConvertTo-Json writes it.
const json4624 = (ms, user, { type = 9, process = 'seclogo ', pkg = 'Negotiate', sid = 'S-1-5-21-1-2-3-1131', domain = 'CORP', ip = '::1', machine = 'FS01' } = {}) => ({
  TimeCreated: new Date(ms).toISOString(), Id: 4624, MachineName: machine,
  Properties: props(['S-1-5-18', 'FS01$', 'CORP', 999, sid, user, domain, 1, type, process, pkg, 'FS01', '{0}', '-', '-', 0, 1256, 'C:\\Windows\\System32\\svchost.exe', ip, 0]),
});

test('the sample passthehash.xml: seclogo after a break-in is high and points at the attacker, an admin\'s runas /netonly is medium, and the noise stays quiet', () => {
  const events = parseLog(readFileSync(new URL('../samples/passthehash.xml', import.meta.url), 'utf8'));
  assert.equal(events.filter((e) => e.kind === 'alt-credentials').length, 2, 'dba-lee and jsmith; the computer account is dropped');
  const { det, alerts, actions } = run(events);
  assert.deepEqual(alerts.map((a) => [a.rule, a.severity, a.ip ?? null]), [
    ['alt-credentials', 'medium', null],
    ['brute-force', 'high', '203.0.113.160'],
    ['compromise-suspected', 'critical', '203.0.113.160'],
    ['alt-credentials-after-breakin', 'high', '203.0.113.160'],
    ['explicit-creds-after-breakin', 'high', '203.0.113.160'],
  ]);
  const [admin, , , hit] = alerts;
  assert.deepEqual([hit.mitre, hit.tactic, hit.user, hit.host], ['T1550.002', 'Lateral Movement', 'jsmith', 'FS01.corp.example']);
  assert.equal(hit.detail, '"jsmith" started something with the credentials of "administrator" on FS01.corp.example, 2m 00s after a suspected break-in on "jsmith" from 203.0.113.160');
  assert.equal(hit.evidence, 'event 4624, logon type 9, logon process seclogo, package Negotiate, network account administrator');
  assert.equal(admin.detail, '"dba-lee" started something with the credentials of "sql-admin" on FS01.corp.example');
  // Nothing to block for a local logon. The brute force already blocked the attacker.
  assert.deepEqual(actions.filter((a) => a.type === 'block').map((b) => b.ip), ['203.0.113.160']);
  for (const quiet of ['maria', 'aina', 'svc-backup', 'fs01$', 'system']) assert.ok(!alerts.some((a) => a.user === quiet), `${quiet} raises nothing`);
  const md = toMarkdown(det.snapshot());
  assert.match(md, /\| Logons with alternate credentials \| 2 \|/);
  assert.match(md, /```\n203\.0\.113\.160\n```/, 'the attacker is the only indicator');
  assert.match(md, /### `203\.0\.113\.160`[\s\S]*Alternate credentials used after a break-in/, 'it lands in the attacker\'s timeline');
});

test('4624 from XML and JSON: padded seclogo and Negotiate are recognised, and every other logon is left alone', () => {
  const expected = { type: 'admin', ts: T0, eventId: 4624, kind: 'alt-credentials', actor: 'jsmith', host: 'FS01', source: 'windows' };
  assert.deepEqual(parseWindowsDocument(JSON.stringify([json4624(T0, 'JSMITH')])), [expected], 'the account name is folded to lower case');
  assert.deepEqual(parseWindowsDocument(JSON.stringify([json4624(T0, 'jsmith', { process: 'SecLogo', pkg: ' negotiate ' })])), [expected]);
  // The same event as XML, with the padding Windows really writes.
  const xml = (extra) => `<Event><System><EventID>4624</EventID><TimeCreated SystemTime='2026-12-22T03:00:00.0000000Z'/><Computer>FS01</Computer></System><EventData><Data Name='TargetUserSid'>S-1-5-21-1-2-3-1131</Data><Data Name='TargetUserName'>jsmith</Data><Data Name='TargetDomainName'>CORP</Data><Data Name='LogonType'>9</Data><Data Name='LogonProcessName'>seclogo </Data><Data Name='AuthenticationPackageName'>Negotiate</Data><Data Name='IpAddress'>::1</Data>${extra}</EventData></Event>`;
  assert.deepEqual(parseWindowsXmlEvent(xml('')), expected);

  // Not the signature: another logon process, another package, or another logon type stay what they were before.
  const other = (o) => parseWindowsDocument(JSON.stringify([json4624(T0, 'jsmith', o)]))[0];
  assert.deepEqual([other({ process: 'Advapi  ' }).type, other({ process: 'Advapi  ' }).ok, other({ process: 'Advapi  ' }).logonType], ['auth', true, 9], 'a type 9 logon through another process is still a logon');
  assert.equal(other({ pkg: 'Kerberos' }).type, 'auth');
  assert.equal(other({ type: 2 }).type, 'auth', 'a console logon is not alternate credentials, whatever process wrote it');
  assert.equal(other({ type: 3, process: 'seclogo ' }).type, 'auth');
  assert.equal(other({ process: 'seclogo extra' }).type, 'auth', 'a look-alike process name does not count');

  // The computer itself, services and anonymous logons never make an alert.
  for (const o of [{ sid: 'S-1-5-18' }, { sid: 'S-1-5-19' }, { domain: 'NT AUTHORITY' }, { domain: 'Window Manager' }]) {
    assert.equal(parseWindowsDocument(JSON.stringify([json4624(T0, 'whoever', o)])).length, 0, JSON.stringify(o));
  }
  assert.equal(parseWindowsDocument(JSON.stringify([json4624(T0, 'FS01$')])).length, 0);
  assert.equal(parseWindowsDocument(JSON.stringify([json4624(T0, 'ANONYMOUS LOGON')])).length, 0);
  assert.equal(parseWindowsDocument(JSON.stringify([json4624(T0, '-')])).length, 0);
});

test('medium alone, high when the account was just guessed, and the link is never made backwards or to another account', () => {
  // No break-in: an admin who runs runas /netonly gets a medium alert with no address.
  const lone = run([alt(0, 'dba-lee')]);
  assert.deepEqual(lone.alerts.map((a) => [a.rule, a.severity, a.ip ?? null, a.user]), [['alt-credentials', 'medium', null, 'dba-lee']]);
  assert.equal(lone.actions.length, 0, 'there is no address to block');

  // After a break-in on the same account.
  const linked = run([...breakIn(), alt(120, 'jsmith')]);
  assert.deepEqual(of(linked.alerts, 'alt-credentials-after-breakin').map((a) => [a.severity, a.ip, a.link.user]), [['high', '203.0.113.160', 'jsmith']]);
  assert.equal(of(linked.alerts, 'alt-credentials').length, 0, 'one alert for the event, not two');

  // False positive guards.
  const other = run([...breakIn('jsmith'), alt(120, 'maria')]);
  assert.ok(of(other.alerts, 'alt-credentials-after-breakin').length === 0 && !of(other.alerts, 'alt-credentials')[0].ip, 'a break-in on one account is not pinned on another');
  const late = run([...breakIn(), alt(3 * 3600, 'jsmith')]);
  assert.equal(of(late.alerts, 'alt-credentials-after-breakin').length, 0, 'more than an hour later');
  assert.equal(of(late.alerts, 'alt-credentials')[0].severity, 'medium');
  const before = run([alt(0, 'jsmith'), ...breakIn('jsmith', '203.0.113.160', 120)]);
  assert.deepEqual(of(before.alerts, 'alt-credentials').map((a) => a.ip ?? null), [null], 'a logon before the break-in is not tied to it afterwards');
  const noActor = run([{ type: 'admin', ts: T0, kind: 'alt-credentials', host: 'FS01' }, alt(1, '')]);
  assert.equal(noActor.alerts.length, 0, 'no account name, no alert');
  assert.equal(noActor.det.snapshot().stats.altLogons ?? 0, 0);
});

test('repeats are one alert per account and computer, and another computer is its own alert', () => {
  // A DBA who runs runas /netonly many times in the morning is one medium alert, counted every time.
  const many = run([alt(0, 'dba-lee'), alt(60, 'dba-lee'), alt(120, 'dba-lee'), alt(130, 'dba-lee', { host: 'FS02' })]);
  assert.deepEqual(many.alerts.map((a) => [a.host, a.hits]), [['FS01', 3], ['FS02', 1]]);
  assert.equal(many.det.snapshot().stats.altLogons, 4);
  // Once the account was guessed, the later events are the high alert, and its link is kept.
  const mixed = run([...breakIn(), alt(100, 'jsmith'), alt(200, 'jsmith')]);
  const high = of(mixed.alerts, 'alt-credentials-after-breakin');
  assert.equal(high.length, 1);
  assert.equal(high[0].hits, 2);
  assert.equal(high[0].ip, '203.0.113.160');
});

test('hostile account and computer names stay inert in the report, the feed and a case file', () => {
  const hostile = 'evil`|](http://x.example)\n## Fake <script>alert(1)</script>';
  const events = [...breakIn(hostile), alt(20, hostile, { host: hostile + 'x'.repeat(100) })];
  const { det, alerts } = run(events);
  const md = toMarkdown(det.snapshot());
  assert.ok(!md.includes('\n## Fake'), 'a newline cannot start a new section');
  assert.ok(!md.includes('`|]'), 'a backtick or pipe cannot leave its code span');
  for (const line of md.split('\n')) {
    for (let i = line.indexOf('<script>'); i >= 0; i = line.indexOf('<script>', i + 1)) {
      assert.equal((line.slice(0, i).match(/`/g) || []).length % 2, 1, `outside a code span: ${line}`);
    }
  }
  assert.equal(of(alerts, 'alt-credentials-after-breakin').length, 1, 'the hostile account was still flagged');
  assert.ok(alerts.every((a) => a.detail.length <= 400 && a.evidence.length <= 400), 'nothing is cut short when saved to a case file');
  const c = parseCaseFile(toCaseFile({ alerts }, { stats: det.snapshot().stats }));
  assert.equal(c.skipped, 0);
  assert.equal(c.meta.stats.altLogons, 1);
  assert.equal(describeEvent(alt(0, 'jsmith')).text, 'Windows jsmith started something with alternate credentials on FS01');
  assert.ok(!describeEvent({ type: 'admin', kind: 'alt-credentials' }).text.includes('undefined'));
});

test('a case saved from the sample opens again with the same alerts, the same report and rule text from Tripline\'s own table', () => {
  const events = parseLog(readFileSync(new URL('../samples/passthehash.xml', import.meta.url), 'utf8'));
  const { det } = run(events);
  const snap = det.snapshot();
  const file = toCaseFile(snap, { source: 'samples/passthehash.xml', events: events.length, endedAt: events.at(-1).ts, stats: snap.stats });
  const c = parseCaseFile(file);
  assert.equal(c.skipped, 0);
  assert.equal(c.meta.stats.altLogons, 2);
  assert.deepEqual(c.alerts.map((a) => [a.rule, a.severity]), snap.alerts.map((a) => [a.rule, a.severity]));
  for (const rule of ['alt-credentials', 'alt-credentials-after-breakin']) {
    assert.equal(c.alerts.find((a) => a.rule === rule).explain, RULES[rule].explain);
  }
  // Downgrading the severity in the file does not change what Tripline reports.
  const tampered = file.replace('"rule":"alt-credentials-after-breakin"', '"rule":"alt-credentials-after-breakin","severity":"low"');
  assert.equal(parseCaseFile(tampered).alerts.find((a) => a.rule === 'alt-credentials-after-breakin').severity, 'high');
});
