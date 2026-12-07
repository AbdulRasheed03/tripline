// After the break-in: Security log cleared (1102) and members added to privileged groups (4728, 4732, 4756).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseLog } from '../src/parsers.js';
import { parseWindowsDocument, parseWindowsXmlEvent, isPrivilegedGroup } from '../src/windows.js';
import { createDetector } from '../src/engine.js';
import { toMarkdown, describeEvent } from '../src/report.js';
import { toFirewall } from '../src/firewall.js';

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

// As Get-WinEvent | Select-Object TimeCreated, Id, MachineName, Properties | ConvertTo-Json writes them.
const props = (values) => values.map((Value) => ({ Value }));
const DOMAIN = 'S-1-5-21-1004336348-1177238915-682003330';
const jsonAdd = (ms, id, { actor = 'it-admin', member = `CN=x,CN=Users,DC=corp,DC=example`, memberSid = `${DOMAIN}-1500`, group, sid, host } = {}) => ({
  TimeCreated: `/Date(${ms})/`, Id: id, ...(host ? { MachineName: host } : {}),
  Properties: props([member, memberSid, group, 'CORP', sid, `${DOMAIN}-1100`, actor, 'CORP', '0x1a2b3c', '-']),
});
const json1102 = (ms, actor, host) => ({ TimeCreated: `/Date(${ms})/`, Id: 1102, MachineName: host, Properties: props([`${DOMAIN}-1110`, actor, 'CORP', '0x1a2b3c']) });
const parse = (list) => parseWindowsDocument(JSON.stringify(list));
const T0 = Date.parse('2026-12-04T02:00:00Z');
const auth = (s, user, ip, ok) => ({ type: 'auth', ts: T0 + s * 1000, ip, user, ok, knownUser: true, source: 'windows' });

test('the sample persistence.xml: break-in, then admin rights and a wiped log, all tied to the attacker, and nothing for normal admin work', () => {
  const events = parseLog(readFileSync(new URL('../samples/persistence.xml', import.meta.url), 'utf8'));
  assert.equal(events.filter((e) => e.type === 'admin').length, 2, 'the Finance Share change is not a privileged group, so it is dropped');
  const { det, alerts, actions } = run(events);
  assert.deepEqual(alerts.map((a) => a.rule), ['brute-force', 'compromise-suspected', 'privileged-group-add', 'audit-log-cleared']);
  const add = alerts.find((a) => a.rule === 'privileged-group-add');
  assert.deepEqual([add.severity, add.mitre, add.tactic, add.ip, add.host, add.user], ['high', 'T1098.007', 'Persistence', '203.0.113.70', 'FS02.corp.example', 'helpdesk']);
  assert.equal(add.detail, '"helpdesk" added helpdesk to Administrators on FS02.corp.example, 1m 00s after a suspected break-in on "helpdesk" from 203.0.113.70');
  const wipe = alerts.find((a) => a.rule === 'audit-log-cleared');
  assert.deepEqual([wipe.severity, wipe.mitre, wipe.tactic, wipe.ip, wipe.user], ['critical', 'T1070.001', 'Defense Evasion', '203.0.113.70', 'helpdesk']);
  for (const quiet of ['it-admin', 'aina', 'lee, j']) assert.ok(!alerts.some((a) => a.user === quiet), `${quiet} did nothing wrong`);
  // Neither rule blocks anything: there is no address in these events, and the break-in already blocked the attacker.
  assert.deepEqual(actions.filter((a) => a.type === 'block').map((b) => [b.ip, b.reason]), [['203.0.113.70', 'brute-force']]);
  const md = toMarkdown(det.snapshot());
  assert.match(md, /\[T1070\.001\]\(https:\/\/attack\.mitre\.org\/techniques\/T1070\/001\/\)/);
  assert.match(md, /\[T1098\.007\]\(https:\/\/attack\.mitre\.org\/techniques\/T1098\/007\/\)/);
  assert.match(md, /\| Event log cleared \| 1 time\(s\) \|/);
  assert.match(md, /\| Members added to privileged groups \| 1 \|/);
  assert.match(md, /```\n203\.0\.113\.70\n```/, 'the attacker is the only indicator');
});

test('group changes from JSON: privileged groups by SID in any language, by name as a fallback, and ordinary groups ignored', () => {
  const events = parse([
    jsonAdd(T0, 4732, { group: 'Administratoren', sid: 'S-1-5-32-544', host: 'FS02' }), // German Windows: matched by SID
    jsonAdd(T0 + 1, 4728, { group: 'Domain Admins', sid: `${DOMAIN}-512`, member: 'CN=Lee\\, J,OU=Staff,DC=corp,DC=example' }),
    jsonAdd(T0 + 2, 4756, { group: 'Enterprise Admins', sid: `${DOMAIN}-519` }),
    jsonAdd(T0 + 3, 4732, { group: 'Backup Operators', sid: '', member: '-', memberSid: `${DOMAIN}-1600` }), // local member: SID only
    jsonAdd(T0 + 4, 4732, { group: 'DnsAdmins', sid: `${DOMAIN}-1101` }),
    // False positive guards: ordinary groups, a look-alike name, and an ordinary domain group whose RID only ends in 512.
    jsonAdd(T0 + 5, 4732, { group: 'Finance Share', sid: `${DOMAIN}-1301` }),
    jsonAdd(T0 + 6, 4728, { group: 'Domain Admins Readers', sid: `${DOMAIN}-1302` }),
    jsonAdd(T0 + 7, 4728, { group: 'Print Queue Users', sid: `${DOMAIN}-10512` }),
    jsonAdd(T0 + 8, 4732, { group: 'Administrators', sid: 'S-1-5-32-544', member: '-', memberSid: '-' }), // no member at all
    json1102(T0 + 9, 'Helpdesk', 'FS02.corp.example'),
  ]);
  assert.equal(events.length, 6);
  assert.deepEqual(events[0], { type: 'admin', ts: T0, eventId: 4732, actor: 'it-admin', host: 'FS02', source: 'windows', kind: 'group-add', group: 'Administratoren', member: 'x' });
  assert.equal(events[1].member, 'lee, j', 'an escaped comma in a distinguished name stays part of the name');
  assert.deepEqual(events.slice(2, 5).map((e) => [e.group, e.member]), [['Enterprise Admins', 'x'], ['Backup Operators', `${DOMAIN}-1600`], ['DnsAdmins', 'x']]);
  assert.deepEqual(events[5], { type: 'admin', ts: T0 + 9, eventId: 1102, actor: 'helpdesk', host: 'FS02.corp.example', source: 'windows', kind: 'log-cleared', log: 'Security' });
  assert.ok(isPrivilegedGroup('', 's-1-5-32-544'), 'SID case does not matter');
  assert.ok(!isPrivilegedGroup('Remote Desktop Users', 'S-1-5-32-555'));
});

test('1102 from XML reads the UserData block, and a 1102 with no account still raises the alert', () => {
  const xml = (user) => `<Event><System><EventID>1102</EventID><TimeCreated SystemTime='2026-12-04T02:00:00.0000000Z'/><Computer>DC01.corp.example</Computer></System><UserData><LogFileCleared xmlns='x'><SubjectUserSid>S-1-5-21-1</SubjectUserSid>${user}<SubjectDomainName>CORP</SubjectDomainName></LogFileCleared></UserData></Event>`;
  assert.deepEqual(parseWindowsXmlEvent(xml('<SubjectUserName>Mallory</SubjectUserName>')), { type: 'admin', ts: T0, eventId: 1102, actor: 'mallory', host: 'DC01.corp.example', source: 'windows', kind: 'log-cleared', log: 'Security' });
  const { alerts } = run([parseWindowsXmlEvent(xml(''))]);
  assert.deepEqual(alerts.map((a) => [a.rule, a.detail]), [['audit-log-cleared', 'an unknown account cleared the Security log on DC01.corp.example']]);
});

test('one alert per group per computer collects every member, and the break-in link needs the same account within an hour', () => {
  const add = (s, member, group = 'Administrators', host = 'FS02', actor = 'it-admin') => ({ type: 'admin', ts: T0 + s * 1000, kind: 'group-add', eventId: 4732, actor, host, group, member });
  const many = run([add(0, 'a'), add(60, 'b'), add(120, 'c'), add(180, 'd', 'Backup Operators'), add(240, 'e', 'Administrators', 'FS03')]);
  assert.deepEqual(many.alerts.map((a) => [a.host, a.detail.split(' added ')[1]]), [
    ['FS02', 'a, b, c to Administrators on FS02'], ['FS02', 'd to Backup Operators on FS02'], ['FS03', 'e to Administrators on FS03'],
  ]);
  assert.equal(many.alerts[0].count, 3);
  assert.equal(many.alerts[0].ip, undefined, 'with no break-in there is no address to point at');

  // A break-in on someone else, or more than an hour before, is not linked.
  const breakIn = [];
  for (let i = 0; i < 6; i++) breakIn.push(auth(i, 'helpdesk', '203.0.113.70', false));
  breakIn.push(auth(10, 'helpdesk', '203.0.113.70', true));
  const other = run([...breakIn, add(60, 'aina')]);
  assert.ok(!other.alerts.find((a) => a.rule === 'privileged-group-add').detail.includes('break-in'));
  const late = run([...breakIn, add(10 + 3601, 'helpdesk')]);
  assert.equal(late.alerts.find((a) => a.rule === 'privileged-group-add').ip, undefined);
  const linked = run([...breakIn, add(70, 'svc-new', 'Administrators', 'FS02', 'helpdesk')]);
  assert.equal(linked.alerts.find((a) => a.rule === 'privileged-group-add').ip, '203.0.113.70', 'the account that made the change was just broken into');

  // Group Policy re-adding members runs as the computer account. It still alerts, but says what it may be.
  const gpo = run([add(0, 'helpdesk', 'Administrators', 'FS02', 'fs02$')]);
  assert.match(gpo.alerts[0].evidence, /computer account itself, which is also what Group Policy looks like/);
  assert.deepEqual(gpo.actions, []);
});

test('hostile member, group and computer names stay inert in the report, feed and firewall export', () => {
  const hostile = 'evil`|](http://x.example)\n## Fake';
  const events = [
    { type: 'admin', ts: T0, kind: 'group-add', eventId: 4732, actor: hostile, host: hostile, group: 'Administrators', member: hostile },
    { type: 'admin', ts: T0 + 1, kind: 'log-cleared', eventId: 1102, actor: hostile, host: hostile },
  ];
  const { det, actions } = run(events);
  const md = toMarkdown(det.snapshot());
  assert.ok(!md.includes('\n## Fake'), 'a newline cannot start a new section');
  assert.ok(!md.includes('`|]'), 'a backtick or pipe cannot leave its code span');
  assert.equal(toFirewall(actions.filter((a) => a.type === 'block'), 'ufw').match(/^ufw /m), null);
  assert.equal(describeEvent(events[1]).text, `Windows Security log cleared by ${hostile} on ${hostile}`);
  assert.equal(describeEvent({ type: 'admin', kind: 'group-add', actor: 'helpdesk', member: 'helpdesk', group: 'Administrators', host: 'FS02' }).text, 'Windows helpdesk added helpdesk to Administrators on FS02');
  for (const e of [{ type: 'admin' }, { type: 'admin', kind: 'log-cleared' }]) assert.ok(!describeEvent(e).text.includes('undefined'), JSON.stringify(e));
});
