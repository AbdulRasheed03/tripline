// Kerberoasting (4769 with RC4 or DES) and AS-REP roasting (4768 without pre-authentication).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseLog } from '../src/parsers.js';
import { parseWindowsDocument } from '../src/windows.js';
import { createDetector } from '../src/engine.js';
import { toMarkdown, describeEvent } from '../src/report.js';
import { toFirewall } from '../src/firewall.js';

const run = (events) => {
  const det = createDetector();
  const alerts = new Map();
  const blocks = [];
  for (const e of [...events].sort((a, b) => a.ts - b.ts)) {
    const r = det.ingest(e);
    r.alerts.forEach((a) => alerts.set(a.id, a));
    blocks.push(...r.actions.filter((a) => a.type === 'block'));
  }
  return { det, blocks, alerts: [...alerts.values()] };
};

// As Get-WinEvent | Select-Object TimeCreated, Id, Properties | ConvertTo-Json writes them (positional fields).
const props = (values) => values.map((Value) => ({ Value }));
const json4769 = (ms, user, ip, service, { enc = 0x17, status = 0 } = {}) => ({
  TimeCreated: `/Date(${ms})/`, Id: 4769,
  Properties: props([user, 'CORP.EXAMPLE', service, 'S-1-5-21-1-1200', 0x40810000, enc, ip, 50300, status, '{0}', '-']),
});
const json4768 = (ms, user, ip, { enc = 0x12, pre = 2, status = 0 } = {}) => ({
  TimeCreated: `/Date(${ms})/`, Id: 4768,
  Properties: props([user, 'CORP.EXAMPLE', 'S-1-5-21-1-1104', 'krbtgt', 'S-1-5-21-1-502', 0x40810010, status, enc, pre, ip, 50211, '', '', '']),
});
const parse = (list) => parseWindowsDocument(JSON.stringify(list));
const T0 = Date.parse('2026-11-26T03:00:00Z');

test('the sample dc-roasting.xml: one Kerberoaster and one AS-REP roaster, and nothing for legacy apps or machines', () => {
  const events = parseLog(readFileSync(new URL('../samples/dc-roasting.xml', import.meta.url), 'utf8'));
  assert.equal(events.filter((e) => e.type === 'ticket').length, 13, 'AES tickets, krbtgt renewals, failures and machine accounts are dropped');
  assert.equal(events.filter((e) => e.type === 'auth').length, 3);
  const { alerts, blocks } = run(events);
  assert.deepEqual(alerts.map((a) => `${a.rule} ${a.ip}`).sort(), ['asrep-roasting 198.51.100.40', 'kerberoasting 203.0.113.61']);
  const roast = alerts.find((a) => a.rule === 'kerberoasting');
  assert.equal(roast.user, 'lina', 'the requesting account is named, without its realm');
  assert.deepEqual(roast.services, ['svc-sql', 'svc-web', 'svc-backup', 'svc-report']);
  assert.deepEqual(alerts.find((a) => a.rule === 'asrep-roasting').accounts, ['legacy-scan', 'm.tan']);
  assert.deepEqual(blocks.map((b) => b.ip).sort(), ['198.51.100.40', '203.0.113.61']);
  for (const quiet of ['192.0.2.30', '192.0.2.40', '192.0.2.41', '192.0.2.50', '192.0.2.21']) {
    assert.ok(!alerts.some((a) => a.ip === quiet), `${quiet} is a normal user, a legacy app or a machine account`);
  }
});

test('4769 and 4768 from JSON: realm stripped, IPv4-mapped folded, only crackable tickets kept', () => {
  const events = parse([
    json4769(T0, 'Lina@CORP.EXAMPLE', '::ffff:203.0.113.61', 'SVC-SQL'),
    json4769(T0 + 1, 'lina@CORP.EXAMPLE', '2001:db8::61', 'svc-web', { enc: 0x3 }),
    json4769(T0 + 2, 'lina@CORP.EXAMPLE', '203.0.113.61', 'svc-sql', { enc: 0x12 }), // AES
    json4769(T0 + 3, 'lina@CORP.EXAMPLE', '203.0.113.61', 'FS01$'), // computer account service
    json4769(T0 + 4, 'lina@CORP.EXAMPLE', '203.0.113.61', 'krbtgt'), // TGT renewal
    json4769(T0 + 5, 'lina@CORP.EXAMPLE', '203.0.113.61', 'svc-sql', { status: 0x1b }), // failed
    json4769(T0 + 6, 'WS01$@CORP.EXAMPLE', '192.0.2.50', 'svc-sql'), // a machine asking
    json4768(T0 + 7, 'Legacy-Scan', '::ffff:198.51.100.40', { enc: 0x17, pre: 0 }),
    json4768(T0 + 8, 'mei', '192.0.2.21', { pre: 2 }),
  ]);
  assert.deepEqual(events[0], { type: 'ticket', ts: T0, ip: '203.0.113.61', protocol: 'kerberos', source: 'windows', kind: 'tgs', user: 'lina', service: 'svc-sql', encryption: 'RC4' });
  assert.deepEqual([events[1].ip, events[1].encryption], ['2001:db8::61', 'DES']);
  assert.deepEqual(events[2], { type: 'ticket', ts: T0 + 7, ip: '198.51.100.40', protocol: 'kerberos', source: 'windows', kind: 'as', user: 'legacy-scan', encryption: 'RC4' });
  assert.equal(events[3].type, 'auth', 'a normal TGT is still a login');
  assert.equal(events.length, 4);
});

test('Kerberoasting fires on the third RC4 service in ten minutes, not before, and not for one service renewed all day', () => {
  const ip = '203.0.113.61';
  const two = run(parse([json4769(T0, 'lina', ip, 'svc-sql'), json4769(T0 + 1000, 'lina', ip, 'svc-web')]));
  assert.deepEqual(two.alerts, [], 'two services is under the threshold');
  const three = run(parse([json4769(T0, 'lina', ip, 'svc-sql'), json4769(T0 + 1000, 'lina', ip, 'svc-web'), json4769(T0 + 2000, 'lina', ip, 'svc-backup')]));
  assert.deepEqual(three.alerts.map((a) => [a.rule, a.severity, a.mitre]), [['kerberoasting', 'high', 'T1558.003']]);
  // False positive guards: a legacy app renewing one RC4 ticket, and three services spread over more than ten minutes.
  const legacy = [];
  for (let i = 0; i < 40; i++) legacy.push(json4769(T0 + i * 60_000, 'print-app', '192.0.2.40', 'svc-print'));
  assert.deepEqual(run(parse(legacy)).alerts, []);
  const slow = [0, 6, 12].map((m, i) => json4769(T0 + m * 60_000, 'aina', '192.0.2.30', ['svc-a', 'svc-b', 'svc-c'][i]));
  assert.deepEqual(run(parse(slow)).alerts, []);
  // An AES ticket handed straight to the engine is ignored too.
  const det = createDetector();
  for (const s of ['a', 'b', 'c', 'd']) assert.deepEqual(det.ingest({ type: 'ticket', ts: T0, ip, kind: 'tgs', user: 'x', service: s, encryption: 'AES' }).alerts, []);
});

test('AS-REP roasting: one alert collects every account, and a ticket without pre-auth is never a "successful login"', () => {
  const ip = '198.51.100.40';
  const list = [];
  // Ten wrong guesses first. Before this change the no-pre-auth ticket then counted as a login that worked.
  for (let i = 0; i < 10; i++) list.push({ TimeCreated: `/Date(${T0 + i * 1000})/`, Id: 4771, Properties: props(['m.tan', 'S-1-5-21-1-1105', 'krbtgt/CORP.EXAMPLE', 0x40810010, 0x18, 2, ip, 50210, '', '', '']) });
  list.push(json4768(T0 + 20_000, 'legacy-scan', ip, { enc: 0x17, pre: 0 }), json4768(T0 + 21_000, 'm.tan', ip, { enc: 0x17, pre: 0 }));
  const { alerts } = run(parse(list));
  const asrep = alerts.filter((a) => a.rule === 'asrep-roasting');
  assert.equal(asrep.length, 1);
  assert.deepEqual(asrep[0].accounts, ['legacy-scan', 'm.tan']);
  assert.match(asrep[0].detail, /2 accounts: legacy-scan, m\.tan/);
  assert.ok(!alerts.some((a) => a.rule === 'compromise-suspected'), 'the asker never proved the password');
});

test('report, feed and firewall: MITRE links, IPv6 blocks, and hostile service names stay inert', () => {
  const ip6 = '2001:db8::61';
  const hostile = 'svc`|x](http://evil.example)';
  const events = parse([json4769(T0, 'lina', ip6, 'svc-sql'), json4769(T0 + 1, 'lina', ip6, 'svc-web'), json4769(T0 + 2, 'lina', ip6, hostile), json4768(T0 + 3, 'old', '203.0.113.9', { enc: 0x17, pre: 0 })]);
  const { det, blocks } = run(events);
  const md = toMarkdown(det.snapshot());
  assert.match(md, /\[T1558\.003\]\(https:\/\/attack\.mitre\.org\/techniques\/T1558\/003\/\)/);
  assert.match(md, /\[T1558\.004\]\(https:\/\/attack\.mitre\.org\/techniques\/T1558\/004\/\)/);
  assert.match(md, /Crackable Kerberos tickets issued \| 4/);
  assert.ok(!md.includes('`|x]'), 'a backtick or pipe in a service name cannot break out of its code span');
  const nft = toFirewall(blocks, 'nftables');
  assert.match(nft, /blocked6 '\{ 2001:db8::61 \}'/);
  assert.match(nft, /blocked4 '\{ 203\.0\.113\.9 \}'/);
  assert.equal(describeEvent(events[0]).text, 'windows kerberos 2001:db8::61 lina got an RC4 ticket for svc-sql');
  assert.equal(describeEvent(events[3]).text, 'windows kerberos 203.0.113.9 got a ticket for old without pre-authentication (RC4)');
  for (const e of [...events, { type: 'ticket' }, { type: 'ticket', kind: 'as' }]) assert.ok(!describeEvent(e).text.includes('undefined'), JSON.stringify(e));
});
