import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createDetector, RULES } from '../src/engine.js';
import { parseLog, decodeText } from '../src/parsers.js';
import { toMarkdown, attackerTimelines, timelineSummary } from '../src/report.js';
import { toCaseFile, parseCaseFile, caseSnapshot } from '../src/casefile.js';

const sample = (f) => fileURLToPath(new URL(`../samples/${f}`, import.meta.url));
const read = (f) => readFileSync(fileURLToPath(new URL(`../${f}`, import.meta.url)), 'utf8');

function replay(file, opts = {}) {
  const det = createDetector();
  const events = parseLog(decodeText(readFileSync(sample(file))), opts).sort((a, b) => a.ts - b.ts);
  const alerts = new Set();
  const blocks = [];
  for (const e of events) {
    const r = det.ingest(e);
    r.alerts.forEach((a) => alerts.add(a));
    blocks.push(...r.actions.filter((a) => a.type === 'block'));
  }
  return { events, alerts: [...alerts], blocks, snap: det.snapshot(events.at(-1).ts) };
}

// A made-up alert that looks like one from the engine, with rule text from the real rule table.
const fake = (rule, ip, firstSeen, extra = {}) => ({ id: extra.id || `A${firstSeen}`, rule, ...RULES[rule], ip, firstSeen, lastSeen: firstSeen, hits: 1, detail: 'x', ...extra });
const T0 = Date.UTC(2026, 11, 21, 1, 0, 0);

test('a Windows break-in reads as one story: guessing, login, PsExec, backdoor account, admin group, wiped logs', () => {
  const r = replay('backdoor.xml');
  const lines = attackerTimelines(r.alerts, { blocked: r.snap.blocked });
  const t = lines.find((x) => x.ip === '198.51.100.23');
  assert.ok(t);
  assert.deepEqual(t.steps.map((s) => s.title), [
    RULES['brute-force'].title, RULES['compromise-suspected'].title, RULES['service-command-exec'].title,
    RULES['account-created'].title, RULES['privileged-group-add'].title, RULES['audit-log-cleared'].title,
  ]);
  assert.deepEqual(t.steps.map((s) => s.offset), ['0s', '9s', '39s', '1m 39s', '1m 49s', '3m 39s']);
  assert.equal(t.worst, 'critical');
  assert.equal(t.brokeIn, true);
  assert.deepEqual(t.tactics, ['Credential Access', 'Initial Access', 'Execution', 'Persistence', 'Defense Evasion']);
  assert.deepEqual(t.hosts, ['APP01.corp.example']);
  assert.equal(lines[0].ip, '198.51.100.23', 'the worst attacker comes first');
  // False-positive guard: the admin's agent install and new starter, and the service made by an unknown
  // account, have no address. They must never be pinned on the attacker or on anyone else.
  const all = lines.flatMap((x) => x.steps.map((s) => s.id));
  for (const a of r.alerts.filter((x) => !x.ip)) assert.ok(!all.includes(a.id), `${a.id} ${a.rule}`);
  assert.match(timelineSummary(t), /^6 alerts over 3m 44s, worst critical\. Stages: Credential Access, then Initial Access, then Execution, then Persistence, then Defense Evasion\. It logged in after guessing\. Computers touched: APP01\.corp\.example\.$/);
});

test('the incident report adds a timeline for every address with two or more alerts, and only those', () => {
  const r = replay('access.log');
  const md = toMarkdown({ alerts: r.alerts, stats: r.snap.stats, attackers: r.snap.attackers, blocked: r.snap.blocked });
  const section = md.split('## Attacker timelines')[1]?.split('\n## ')[0];
  assert.ok(section, 'the section is there');
  const headed = [...section.matchAll(/^### `([^`]+)`$/gm)].map((m) => m[1]);
  const counts = new Map();
  for (const a of r.alerts) if (a.ip) counts.set(a.ip, (counts.get(a.ip) || 0) + 1);
  assert.deepEqual(new Set(headed), new Set([...counts].filter(([, n]) => n > 1).map(([ip]) => ip)));
  // False-positive guard: normal visitors in the sample never raise an alert, so they never get a timeline.
  for (const quiet of ['192.0.2.10', '192.0.2.11']) assert.ok(!headed.includes(quiet), quiet);
  // A log with one alert per address has nothing to tell: no empty section.
  const one = toMarkdown({ alerts: [fake('web-scanner', '203.0.113.4', T0)], stats: {} });
  assert.doesNotMatch(one, /Attacker timelines/);
});

test('steps follow the time each alert started, ties keep the alert number, and the block is attached', () => {
  const alerts = [
    fake('web-injection', '2001:db8::7', T0 + 5000, { id: 'A0003' }),
    fake('web-scanner', '2001:db8::7', T0, { id: 'A0002' }),
    fake('web-dir-bruteforce', '2001:db8::7', T0, { id: 'A0001' }),
    fake('port-scan', '198.51.100.3', T0 - 60_000, { id: 'A0004' }),
  ];
  const [first, second] = attackerTimelines(alerts, { blocked: [{ ip: '2001:db8::7', until: T0 + 900_000 }] });
  assert.equal(first.ip, '2001:db8::7', 'high beats medium even though it started later');
  assert.deepEqual(first.steps.map((s) => s.id), ['A0001', 'A0002', 'A0003']);
  assert.equal(first.blockedUntil, T0 + 900_000);
  assert.equal(first.tactics.join(','), 'Reconnaissance,Initial Access');
  assert.equal(second.blockedUntil, null);
  assert.equal(timelineSummary(second), '1 alert, worst medium. Stages: Discovery.');
  // A flood of alerts from one address is cut, and says how many were left out.
  const many = Array.from({ length: 230 }, (_, i) => fake('web-injection', '203.0.113.9', T0 + i, { id: `B${i}` }));
  const [big] = attackerTimelines(many);
  assert.equal(big.steps.length, 200);
  assert.equal(big.more, 30);
  assert.equal(big.alerts, 230);
});

test('hostile account and computer names cannot break the report or fake a section', () => {
  const evil = 'x` | [click](http://evil.example)\n# Fake section\n<img src=x onerror=alert(1)>';
  const alerts = [
    fake('brute-force', '203.0.113.66', T0, { user: evil, host: evil }),
    fake('compromise-suspected', '203.0.113.66', T0 + 3000, { user: evil, host: evil }),
  ];
  const md = toMarkdown({ alerts, stats: {} });
  const section = md.split('## Attacker timelines')[1].split('\n## ')[0];
  assert.doesNotMatch(md, /^# Fake section/m);
  // Every table row keeps exactly its five columns.
  for (const row of section.split('\n').filter((l) => l.startsWith('| +'))) assert.equal(row.split('|').length, 7, row);
  // Attacker text only ever appears inside a code span, where Markdown shows a link or a tag as plain text.
  assert.match(section, /click/);
  const outside = section.replace(/`[^`\n]*`/g, '');
  assert.doesNotMatch(outside, /click|evil|<img|Fake/);
});

test('a saved case gives the same timelines as the live replay', () => {
  const r = replay('schtasks.xml');
  const text = toCaseFile({ alerts: r.alerts, blocks: r.blocks, locks: [], attackers: r.snap.attackers },
    { source: 'samples/schtasks.xml', savedAt: T0, events: r.events.length, endedAt: r.events.at(-1).ts, stats: r.snap.stats });
  const snap = caseSnapshot(parseCaseFile(text));
  const strip = (lines) => lines.map((t) => ({ ip: t.ip, worst: t.worst, tactics: t.tactics, steps: t.steps.map((s) => [s.offset, s.title, s.user || null]) }));
  assert.deepEqual(strip(attackerTimelines(snap.alerts)), strip(attackerTimelines(r.alerts)));
  assert.ok(attackerTimelines(snap.alerts).some((t) => t.brokeIn));
});

test('the dashboard has a labelled timeline picker and builds it from the shared report module', () => {
  const html = read('web/index.html');
  assert.match(html, /<label for="tl-ip"[^>]*>Address<\/label>/);
  assert.match(html, /<select id="tl-ip"/);
  assert.match(html, /<ol id="timeline"/);
  const app = read('web/app.js');
  assert.match(app, /import \{[^}]*attackerTimelines[^}]*\} from '\.\/src\/report\.js'/);
  assert.doesNotMatch(app, /innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
  assert.match(read('.github/workflows/pages.yml'), /src\/report\.js/);
});
