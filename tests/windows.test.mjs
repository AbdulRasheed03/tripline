import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { parseLine, parseLog, decodeText } from '../src/parsers.js';
import { parseWindowsDocument, looksLikeFlattenedWinEvent } from '../src/windows.js';
import { createDetector } from '../src/engine.js';
import { toMarkdown } from '../src/report.js';

const run = (events) => {
  const det = createDetector();
  const alerts = new Map();
  for (const e of events.sort((a, b) => a.ts - b.ts)) for (const a of det.ingest(e).alerts) alerts.set(a.id, a);
  return { det, alerts: [...alerts.values()] };
};

// A 4625 as Get-WinEvent | Select-Object TimeCreated, Id, Properties | ConvertTo-Json writes it in Windows PowerShell 5.1.
const props = (values) => values.map((Value) => ({ Value }));
const json4625 = (ms, user, ip, subStatus = 3221225578) => ({
  TimeCreated: `/Date(${ms})/`, Id: 4625,
  Properties: props(['S-1-0-0', '-', '-', 0, 'S-1-0-0', user, 'CORP', 3221225581, '%%2313', subStatus, 10, 'User32', 'Negotiate', 'kali', '-', '-', 0, 0, '-', ip, 0]),
});
const json4624 = (ms, user, ip, { type = 10, sid = 'S-1-5-21-1-2-3-1104', domain = 'CORP' } = {}) => ({
  TimeCreated: new Date(ms).toISOString(), Id: 4624, // PowerShell 7 writes ISO dates
  Properties: props(['S-1-5-18', 'FS01$', 'CORP', 999, sid, user, domain, 1, type, 'User32', 'Negotiate', 'WS1', '{0}', '-', '-', 0, 1256, 'svchost.exe', ip, 50112]),
});

test('the sample security.xml: one alert per attacker, nothing for the user with a typo or for Windows itself', () => {
  const events = parseLog(readFileSync(new URL('../samples/security.xml', import.meta.url), 'utf8'));
  assert.equal(events.filter((e) => e.type === 'auth').length, 35, 'SYSTEM, DWM, machine and anonymous logons are dropped');
  assert.equal(events.filter((e) => e.type === 'lockout').length, 1);
  const { alerts } = run(events);
  const byRule = Object.fromEntries(alerts.map((a) => [a.rule, a.ip ?? a.user]));
  assert.deepEqual(byRule, {
    'brute-force': '203.0.113.77',
    'account-lockout': '203.0.113.77',
    'password-spray': '198.51.100.140',
    'compromise-suspected': '203.0.113.12',
  });
  const brute = alerts.find((a) => a.rule === 'brute-force');
  assert.equal(brute.user, 'administrator', 'Administrator, administrator and ADMINISTRATOR are one account');
  assert.equal(brute.count, 12);
  assert.ok(!alerts.some((a) => a.ip === '192.0.2.15'), 'aina mistyped once over RDP and is not flagged');
  assert.ok(!alerts.some((a) => String(a.ip).startsWith('::ffff:')), 'IPv4-mapped addresses fold into the plain address');
});

test('Get-WinEvent JSON: a whole array, one compressed object per line, numeric and hex SubStatus', () => {
  const t0 = Date.parse('2026-11-24T03:00:00Z');
  const arr = [json4625(t0, 'svc-sql', '203.0.113.50'), json4625(t0 + 1000, 'nobody', '203.0.113.50', 0xc0000064), json4624(t0 + 2000, 'svc-sql', '203.0.113.50'),
    { TimeCreated: `/Date(${t0 + 3000})/`, Id: 4740, Properties: props(['svc-sql', 'WS-FRONT', 'S-1-5-21-1-2-3-500', 'S-1-5-18', 'DC01$', 'CORP', 999]) }];
  const events = parseWindowsDocument(JSON.stringify(arr, null, 2));
  assert.equal(events.length, 4);
  assert.deepEqual(events[0], { type: 'auth', ts: t0, ip: '203.0.113.50', user: 'svc-sql', ok: false, knownUser: true, logonType: 10, source: 'windows' });
  assert.equal(events[1].knownUser, false, 'SubStatus 0xC0000064 means the account does not exist');
  assert.equal(events[2].ok, true);
  assert.deepEqual(events[3], { type: 'lockout', ts: t0 + 3000, user: 'svc-sql', host: 'WS-FRONT', source: 'windows' });
  // A single object (one event exported) and JSON lines work too.
  assert.equal(parseWindowsDocument(JSON.stringify(arr[0])).length, 1);
  assert.equal(parseLine(JSON.stringify(arr[2])).user, 'svc-sql');
  assert.equal(parseLog(arr.map((o) => JSON.stringify(o)).join('\n')).length, 4);
});

test('one XML event per line, as $_.ToXml() writes it, with entities and empty fields', () => {
  const xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4625</EventID><TimeCreated SystemTime='2026-11-24T03:00:00.1234567Z'/></System>"
    + "<EventData><Data Name='TargetUserName'>o&apos;brien&amp;co</Data><Data Name='SubStatus'>0xc000006a</Data><Data Name='LogonType'>3</Data><Data Name='WorkstationName'/><Data Name='IpAddress'>2001:db8::44</Data></EventData></Event>";
  const e = parseLine(xml);
  assert.equal(e.user, "o'brien&co");
  assert.equal(e.ip, '2001:db8::44');
  assert.equal(e.ts, Date.parse('2026-11-24T03:00:00.123Z'));
  assert.equal(parseLine(xml.replace('<Data Name=\'IpAddress\'>2001:db8::44</Data>', "<Data Name='IpAddress'>-</Data>")).ip, 'local', 'a console logon has no address');
});

test('false positive guards: logons Windows makes for itself and unrelated event IDs are ignored', () => {
  const t0 = Date.parse('2026-11-24T04:00:00Z');
  const noise = [
    json4624(t0, 'SYSTEM', '-', { type: 5, sid: 'S-1-5-18', domain: 'NT AUTHORITY' }),
    json4624(t0, 'backupjob', '-', { type: 4 }),
    json4624(t0, 'FS01$', '192.0.2.5', { type: 3 }),
    json4624(t0, 'ANONYMOUS LOGON', '192.0.2.6', { type: 3, sid: 'S-1-5-7' }),
    json4624(t0, 'DWM-2', '-', { type: 2, sid: 'S-1-5-90-0-2', domain: 'Window Manager' }),
    json4624(t0, 'UMFD-2', '-', { type: 2, sid: 'S-1-5-96-0-2', domain: 'Font Driver Host' }),
    json4624(t0, 'LocalSvc', '-', { type: 3, sid: 'S-1-5-19' }),
    { TimeCreated: `/Date(${t0})/`, Id: 4634, Properties: props(['S-1-5-21-1', 'aina', 'CORP', 1, 3]) }, // logoff
    { TimeCreated: `/Date(${t0})/`, Id: 4672, Properties: props(['S-1-5-21-1', 'aina', 'CORP', 1, 'SeDebugPrivilege']) },
  ];
  assert.deepEqual(parseWindowsDocument(JSON.stringify(noise)), []);
  // Plain Tripline JSON lines are not mistaken for Windows events.
  assert.equal(parseWindowsDocument('{"type":"auth","ip":"203.0.113.9","user":"x","ok":false}'), null);
});

test('a lone lockout is a medium alert that says it saw no failures, never high', () => {
  const { alerts } = run([{ type: 'lockout', ts: Date.parse('2026-11-24T05:00:00Z'), user: 'mei', host: 'MEI-PC', source: 'windows' }]);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].rule, 'account-lockout');
  assert.equal(alerts[0].severity, 'medium');
  assert.equal(alerts[0].ip, undefined);
  assert.match(alerts[0].evidence, /no failed logons/);
});

test('Windows PowerShell 5.1 UTF-16 files are decoded, not silently read as zero events', () => {
  const xml = readFileSync(new URL('../samples/security.xml', import.meta.url), 'utf8');
  const utf16 = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(xml, 'utf16le')]);
  assert.equal(parseLog(decodeText(utf16)).length, 36);
  const bomUtf8 = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(xml)]);
  assert.equal(parseLog(decodeText(bomUtf8)).length, 36);
});

test('plain ConvertTo-Json without Select-Object is recognised and the CLI explains how to export again', () => {
  const flat = JSON.stringify([{ Id: 4625, TimeCreated: '/Date(1795505081700)/', Properties: 'System.Diagnostics.Eventing.Reader.EventProperty System.Diagnostics.Eventing.Reader.EventProperty' }]);
  assert.ok(looksLikeFlattenedWinEvent(flat));
  assert.deepEqual(parseLog(flat), []);
  const file = join(mkdtempSync(join(tmpdir(), 'tripline-')), 'security.json');
  writeFileSync(file, flat);
  const r = spawnSync(process.execPath, [fileURLToPath(new URL('../cli/tripline.mjs', import.meta.url)), 'replay', file, '--no-color'], { encoding: 'utf8' });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /Select-Object TimeCreated, Id, Properties/);
});

test('the incident report names the caller computer for a lockout and neutralises a hostile account name', () => {
  const t0 = Date.parse('2026-11-24T06:00:00Z');
  const hostile = 'x`](http://evil.example)|# fake';
  const events = [];
  for (let i = 0; i < 8; i++) events.push({ ...json4625(t0 + i * 1000, hostile, '203.0.113.66') });
  events.push({ TimeCreated: `/Date(${t0 + 9000})/`, Id: 4740, Properties: props([hostile, 'WS|FRONT', 'S', 'S', 'DC01$', 'CORP', 1]) });
  const { det } = run(parseWindowsDocument(JSON.stringify(events)));
  const md = toMarkdown(det.snapshot());
  assert.match(md, /Windows locked an account/);
  assert.match(md, /Windows account lockouts \| 1/);
  assert.ok(!md.includes('`](http'), 'a backtick in the account name cannot close the code span');
  assert.ok(!md.includes('WS|FRONT'), 'a pipe in the caller computer cannot break the table');
});

test('the live feed describes Windows lockouts and logons, and web requests, without "undefined"', async () => {
  const { describeEvent } = await import('../src/report.js');
  const events = parseLog(readFileSync(new URL('../samples/security.xml', import.meta.url), 'utf8'));
  const lock = describeEvent(events.find((e) => e.type === 'lockout'));
  assert.deepEqual(lock, { kind: 'blk', text: 'Windows locked account administrator (caller FS01)' });
  const fail = describeEvent(events.find((e) => e.type === 'auth' && !e.ok));
  assert.equal(fail.kind, 'fail');
  assert.match(fail.text, /^windows \S+ \S+ failed$/);
  const web = describeEvent({ type: 'http', ip: '203.0.113.9', method: 'POST', path: '/wp-login.php', status: 200 });
  assert.deepEqual(web, { kind: 'http', text: '203.0.113.9 POST /wp-login.php -> 200' });
  assert.equal(describeEvent({ type: 'auth', ip: '127.0.0.66', user: 'admin', ok: false }).text, '127.0.0.66 admin failed', 'lab logins read as before');
  for (const e of [...events, { type: 'lockout', ts: 1 }, { type: 'http', ip: 'x' }]) assert.ok(!describeEvent(e).text.includes('undefined'), JSON.stringify(e));
});

// Domain controller events, as Get-WinEvent | Select-Object TimeCreated, Id, Properties | ConvertTo-Json writes them.
// Kerberos and NTLM status codes come out as plain numbers there.
const json4768 = (ms, user, ip, status = 0) => ({ TimeCreated: `/Date(${ms})/`, Id: 4768, Properties: props([user, 'CORP.EXAMPLE', 'S-1-0-0', 'krbtgt', 'S-1-5-21-1-502', 0x40810010, status, 0x12, 2, ip, 50211, '', '', '']) });
const json4771 = (ms, user, ip, status = 0x18) => ({ TimeCreated: `/Date(${ms})/`, Id: 4771, Properties: props([user, 'S-1-5-21-1-1104', 'krbtgt/CORP.EXAMPLE', 0x40810010, status, 2, ip, 50210, '', '', '']) });
const json4776 = (ms, user, ws, status) => ({ TimeCreated: new Date(ms).toISOString(), Id: 4776, Properties: props(['MICROSOFT_AUTHENTICATION_PACKAGE_V1_0', user, ws, status]) });

test('the sample dc-security.xml: a Kerberos spray that lands, user enumeration and an NTLM brute force, and nothing for the noise', () => {
  const events = parseLog(readFileSync(new URL('../samples/dc-security.xml', import.meta.url), 'utf8'));
  assert.equal(events.length, 36, 'machine accounts and clock skew are dropped before the engine sees them');
  const { alerts } = run(events);
  const got = alerts.map((a) => `${a.rule} ${a.ip}`).sort();
  assert.deepEqual(got, [
    'brute-force host:KALI',
    'compromise-suspected 203.0.113.45',
    'password-spray 198.51.100.23',
    'password-spray 203.0.113.45',
  ]);
  assert.equal(alerts.find((a) => a.rule === 'compromise-suspected').user, 'farid');
  for (const quiet of ['192.0.2.21', '192.0.2.22', '192.0.2.77']) assert.ok(!alerts.some((a) => a.ip === quiet), `${quiet} is a typo, a bad clock or a computer account`);
});

test('Kerberos 4768 and 4771 and NTLM 4776 from JSON: status codes, IPv4-mapped addresses and workstation names', () => {
  const t0 = Date.parse('2026-11-25T03:00:00Z');
  const events = parseWindowsDocument(JSON.stringify([
    json4771(t0, 'Devi', '::ffff:203.0.113.45'),
    json4768(t0 + 1, 'ghost', '::ffff:203.0.113.45', 0x6),
    json4768(t0 + 2, 'devi', '203.0.113.45', 0x0),
    json4768(t0 + 3, 'kumar', '2001:db8::9', 0x12),
    json4776(t0 + 4, 'svc-backup', '\\kali', 0xc000006a),
    json4776(t0 + 5, 'nobody', 'KALI', 0xc0000064),
    json4776(t0 + 6, 'svc-backup', '', 0),
  ]));
  assert.deepEqual(events[0], { type: 'auth', ts: t0, ip: '203.0.113.45', user: 'devi', protocol: 'kerberos', source: 'windows', ok: false, knownUser: true });
  assert.equal(events[1].knownUser, false, 'status 0x6 means the account does not exist');
  assert.equal(events[2].ok, true);
  assert.deepEqual([events[3].ip, events[3].ok], ['2001:db8::9', false], 'a disabled or locked account still counts as a guess');
  assert.deepEqual([events[4].ip, events[4].protocol, events[4].knownUser], ['host:KALI', 'ntlm', true], 'leading backslashes go, case folds');
  assert.equal(events[5].knownUser, false);
  assert.deepEqual([events[6].ip, events[6].ok], ['host:unknown', true]);
});

test('false positive guards: computer accounts, krbtgt, clock skew and expired passwords never count as guesses', () => {
  const t0 = Date.parse('2026-11-25T04:00:00Z');
  const noise = [];
  for (let i = 0; i < 30; i++) noise.push(json4771(t0 + i * 1000, 'WS-LAB07$', '192.0.2.77'));
  for (let i = 0; i < 10; i++) noise.push(json4771(t0 + i * 1000, 'hafiz', '192.0.2.22', 0x25)); // clock skew
  noise.push(json4771(t0, 'mei', '192.0.2.21', 0x17)); // password expired: the user knows it, Windows wants a new one
  noise.push(json4768(t0, 'krbtgt', '192.0.2.5', 0x6), json4768(t0, 'FS01$', '192.0.2.5', 0));
  noise.push(json4776(t0, 'aina', 'WS-AINA', 0xc0000071)); // expired password over NTLM
  noise.push(json4776(t0, 'FS01$', 'FS01', 0xc000006a));
  assert.deepEqual(parseWindowsDocument(JSON.stringify(noise)), []);
  // One typo followed by a ticket is a person, not an attacker.
  const { alerts } = run(parseWindowsDocument(JSON.stringify([json4771(t0, 'mei', '192.0.2.21'), json4768(t0 + 5000, 'mei', '192.0.2.21')])));
  assert.deepEqual(alerts, []);
});

test('an NTLM source is a computer name: firewall export skips it, the report and feed escape a hostile one', async () => {
  const { toFirewall } = await import('../src/firewall.js');
  const { describeEvent } = await import('../src/report.js');
  const t0 = Date.parse('2026-11-25T05:00:00Z');
  const hostile = 'KALI;rm -rf /|x`';
  const list = [];
  for (let i = 0; i < 9; i++) list.push(json4776(t0 + i * 1000, 'svc-backup', hostile, 0xc000006a));
  const events = parseWindowsDocument(JSON.stringify(list));
  const det = createDetector();
  const blocks = [];
  for (const e of events) blocks.push(...det.ingest(e).actions.filter((a) => a.type === 'block'));
  assert.equal(blocks.length, 1);
  for (const format of ['nftables', 'ufw', 'fail2ban', 'iptables']) {
    const out = toFirewall(blocks, format);
    const commands = out.split('\n').filter((l) => l && !l.startsWith('#'));
    assert.ok(!commands.some((l) => /KALI|rm -rf/i.test(l)), `${format}: a computer name never reaches a command`);
    assert.match(out, /# skipped .*computer name from an NTLM log/);
  }
  const md = toMarkdown(det.snapshot());
  assert.ok(!md.includes('|x`'), 'a pipe or backtick in the computer name cannot break the report');
  assert.equal(describeEvent(events[0]).text, `windows ntlm host:${hostile.toUpperCase()} svc-backup failed`);
});
