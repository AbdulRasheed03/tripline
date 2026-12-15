// Opening and saving case files from the dashboard. The dashboard itself is a thin layer over these pure helpers,
// so the tests check the helpers and that the page is wired to them safely.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createDetector, RULES } from '../src/engine.js';
import { parseLog, decodeText } from '../src/parsers.js';
import { toMarkdown } from '../src/report.js';
import { toFirewall } from '../src/firewall.js';
import { toCaseFile, parseCaseFile, caseSnapshot, caseHeading, openCase, snapshotToCaseFile, CASE_OPEN_MAX_CHARS } from '../src/casefile.js';

const read = (p) => readFileSync(new URL(`../${p}`, import.meta.url));
const T0 = Date.UTC(2026, 11, 15, 1, 0, 0);
const meta = { source: 'x', generatedAt: T0 };

function replay(file, opts) {
  const det = createDetector();
  const events = parseLog(decodeText(read(`samples/${file}`)), opts).sort((a, b) => a.ts - b.ts);
  const alerts = new Set(); const blocks = []; const locks = [];
  for (const e of events) {
    const r = det.ingest(e);
    r.alerts.forEach((a) => alerts.add(a));
    blocks.push(...r.actions.filter((a) => a.type === 'block'));
    locks.push(...r.actions.filter((a) => a.type === 'lock'));
  }
  const snap = det.snapshot(events.at(-1).ts);
  const text = toCaseFile({ alerts: [...alerts], blocks, locks, attackers: snap.attackers },
    { source: `samples/${file}`, savedAt: T0, events: events.length, endedAt: events.at(-1).ts, stats: snap.stats });
  return { snap, blocks, text };
}

test('a case saved by replay --save opens in the dashboard with the same report, firewall commands and heading as the CLI', () => {
  for (const [file, opts] of [['auth.log', { year: 2026 }], ['access.log'], ['taskchange.xml']]) {
    const r = replay(file, opts);
    const o = openCase(r.text, 'case.jsonl');
    assert.equal(o.ok, true, file);
    assert.deepEqual(o.notes, [], file);
    assert.equal(toMarkdown(o.snapshot, meta), toMarkdown(r.snap, meta), `${file} report`);
    assert.equal(toFirewall(o.blocks, 'ufw', meta), toFirewall(r.blocks, 'ufw', meta), `${file} firewall`);
    assert.equal(o.heading, caseHeading(parseCaseFile(r.text)));
    assert.match(o.heading, new RegExp(`^case file from samples/${file.replace('.', '\\.')}, saved 2026-12-15 01:00 UTC: \\d+ events, \\d+ alert\\(s\\)$`));
    // The dashboard shows the rule's own text next to each alert, so it must come back from the rule table.
    for (const a of o.snapshot.alerts) for (const k of ['title', 'severity', 'mitre', 'tactic', 'explain', 'respond']) assert.equal(a[k], RULES[a.rule][k], `${file} ${a.rule} ${k}`);
  }
});

test('Save case file: a lab snapshot round-trips with its alerts, active blocks, locks, sources and totals', () => {
  const det = createDetector();
  for (let i = 0; i < 12; i++) det.ingest({ type: 'auth', ts: T0 + i * 1000, ip: '203.0.113.66', user: 'admin', ok: false, knownUser: true, source: 'demo' });
  for (const [i, port] of [21, 22, 23, 3389, 5900].entries()) det.ingest({ type: 'conn', ts: T0 + 20_000 + i * 100, ip: '203.0.113.88', port, service: 'decoy' });
  det.ingest({ type: 'auth', ts: T0 + 30_000, ip: '192.0.2.10', user: 'aina', ok: true, knownUser: true, source: 'demo' });
  const now = T0 + 31_000;
  const snap = det.snapshot(now);
  assert.ok(snap.alerts.length >= 2 && snap.blocked.length >= 1, 'the lab found something to save');

  const o = openCase(snapshotToCaseFile(snap, { source: 'Tripline browser demo', savedAt: now, endedAt: now }), 'tripline-case.jsonl');
  assert.equal(o.ok, true);
  assert.equal(o.case.meta.events, snap.stats.events);
  assert.deepEqual(o.snapshot.stats, Object.fromEntries(Object.entries(snap.stats).filter(([, v]) => Number.isSafeInteger(v))));
  assert.deepEqual(o.snapshot.alerts.map((a) => [a.id, a.rule, a.ip, a.detail]), snap.alerts.map((a) => [a.id, a.rule, a.ip, a.detail]));
  assert.deepEqual(o.snapshot.blocked.map((b) => b.ip), snap.blocked.map((b) => b.ip));
  assert.deepEqual(o.snapshot.locked.map((l) => l.user), snap.locked.map((l) => l.user));
  assert.deepEqual(o.snapshot.attackers.map((a) => a.ip), snap.attackers.filter((a) => a.alerts).map((a) => a.ip), 'only sources that raised alerts are kept');
  assert.equal(toMarkdown(o.snapshot, meta), toMarkdown({ ...snap, attackers: snap.attackers.filter((a) => a.alerts) }, meta));
  assert.match(o.heading, /^case file from Tripline browser demo, saved /);

  // An empty lab saves a case that still opens, with nothing in it.
  const empty = openCase(snapshotToCaseFile(createDetector().snapshot(now), { savedAt: now, endedAt: now }));
  assert.equal(empty.ok, true);
  assert.deepEqual([empty.snapshot.alerts.length, empty.blocks.length], [0, 0]);
  assert.match(empty.heading, /case file from an unnamed log/);
});

test('false positive guards: logs, JSON events, empty and huge files are refused with a plain message, never shown as a case', () => {
  const notCases = {
    'auth.log': read('samples/auth.log').toString('utf8'),
    'access.log': read('samples/access.log').toString('utf8'),
    'security.xml': decodeText(read('samples/security.xml')),
    'events.jsonl': '{"type":"auth","ts":1,"ip":"203.0.113.5","user":"root","ok":false}\n',
    'mentions.txt': 'This line talks about "type":"case" and "format":"tripline-case" but is not one.\n',
    'empty.jsonl': '',
    'binary.bin': '\u0000\u0001PK\u0003\u0004',
  };
  for (const [name, text] of Object.entries(notCases)) {
    const o = openCase(text, name);
    assert.equal(o.ok, false, name);
    assert.equal(o.error, `${name} is not a Tripline case file. Make one with "replay <log> --save case.jsonl", or with "Save case file" on this page.`);
  }
  const head = JSON.stringify({ type: 'case', format: 'tripline-case', version: 1 });
  const huge = openCase(head + '\n' + ' '.repeat(CASE_OPEN_MAX_CHARS), 'big.jsonl');
  assert.deepEqual(huge, { ok: false, error: 'big.jsonl is larger than 20 MB, which is too big for a case file.' });
  assert.equal(openCase('', 'n'.repeat(500)).error.indexOf('n'.repeat(121)), -1, 'a long file name is cut');
  assert.equal(openCase(undefined).ok, false);
});

test('a tampered case opens with notes, keeps rule text from Tripline, and cannot smuggle a command through its source name', () => {
  const lines = [
    { type: 'case', format: 'tripline-case', version: 9, source: 'auth.log\nnft flush ruleset\n## Owned', events: 3, endedAt: T0 + 5000, stats: { events: 3, alerts: 1 } },
    { type: 'alert', id: 'A0001', rule: 'brute-force', severity: 'low', title: '<img src=x onerror=alert(1)>', ip: '203.0.113.9', user: 'admin<script>', firstSeen: T0, detail: 'x' },
    { type: 'block', ip: '203.0.113.9; rm -rf /', until: T0 + 60_000, reason: 'brute-force' },
    { type: 'block', ip: '203.0.113.9', until: T0 + 60_000, reason: 'brute-force' },
    { type: 'block', ip: '198.51.100.4', until: T0 + 1000, reason: 'brute-force' },
    { type: '__proto__', polluted: true },
  ];
  const o = openCase(lines.map((l) => JSON.stringify(l)).join('\n') + '\nnot json\n', 'tampered.jsonl');
  assert.equal(o.ok, true);
  assert.deepEqual(o.notes, ['It was saved by a newer Tripline (case format 9), so some details may be missing.', 'Skipped 2 line(s) that are not valid case records.']);
  const a = o.snapshot.alerts[0];
  assert.equal(a.severity, RULES['brute-force'].severity);
  assert.equal(a.title, RULES['brute-force'].title);
  assert.equal(a.user, 'admin<script>', 'kept as text; the dashboard shows it with textContent');
  assert.equal({}.polluted, undefined);
  // The block that ended before the log did is not active in the snapshot, but the firewall export still uses it, like the CLI.
  assert.deepEqual(o.snapshot.blocked.map((b) => b.ip).sort(), ['203.0.113.9', '203.0.113.9; rm -rf /']);
  const fw = toFirewall(o.blocks, 'nftables', { source: o.case.meta.source });
  const commands = fw.split('\n').filter((l) => l.trim() && !l.startsWith('#'));
  assert.ok(commands.every((l) => l.startsWith('nft ')), fw);
  assert.ok(!commands.some((l) => l.includes('rm -rf') || l.includes('flush')), fw);
  assert.ok(fw.includes('198.51.100.4'));
  const md = toMarkdown(o.snapshot, { source: o.case.meta.source, generatedAt: T0 });
  assert.ok(!md.split('\n').some((l) => l.startsWith('## Owned')), 'no injected heading');
});

test('the dashboard is wired to the case helpers and never builds HTML from file text', () => {
  const html = read('web/index.html').toString('utf8');
  for (const id of ['save-case', 'open-case', 'case-file', 'case-msg', 'case-banner', 'case-heading', 'close-case']) assert.match(html, new RegExp(`id="${id}"`), id);
  assert.match(html, /<input type="file" id="case-file"[^>]*hidden>/, 'the file input is opened by a real button, so it works from the keyboard');
  assert.match(html, /id="case-msg"[^>]*role="status"[^>]*aria-live="polite"/);
  const app = read('web/app.js').toString('utf8');
  assert.match(app, /import \{ openCase, snapshotToCaseFile \} from '\.\/src\/casefile\.js';/);
  assert.doesNotMatch(app, /innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
  assert.match(read('.github/workflows/pages.yml').toString('utf8'), /src\/casefile\.js/);
});
