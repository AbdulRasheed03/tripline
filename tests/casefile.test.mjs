import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createDetector, RULES } from '../src/engine.js';
import { parseLog, decodeText } from '../src/parsers.js';
import { toMarkdown } from '../src/report.js';
import { toFirewall } from '../src/firewall.js';
import { toCaseFile, parseCaseFile, isCaseFile, caseSnapshot, CASE_LIMITS } from '../src/casefile.js';

const CLI = fileURLToPath(new URL('../cli/tripline.mjs', import.meta.url));
const sample = (f) => fileURLToPath(new URL(`../samples/${f}`, import.meta.url));

function replay(file, opts = {}) {
  const det = createDetector();
  const events = parseLog(decodeText(readFileSync(sample(file))), opts).sort((a, b) => a.ts - b.ts);
  const alerts = new Set();
  const blocks = [];
  const locks = [];
  for (const e of events) {
    const r = det.ingest(e);
    r.alerts.forEach((a) => alerts.add(a));
    blocks.push(...r.actions.filter((a) => a.type === 'block'));
    locks.push(...r.actions.filter((a) => a.type === 'lock'));
  }
  const snap = det.snapshot(events.at(-1).ts);
  return { events, alerts: [...alerts], blocks, locks, snap };
}

const save = (r, source) => toCaseFile({ alerts: r.alerts, blocks: r.blocks, locks: r.locks, attackers: r.snap.attackers },
  { source, savedAt: Date.UTC(2026, 11, 3), events: r.events.length, endedAt: r.events.at(-1).ts, stats: r.snap.stats });

test('a saved case opens again with the same alerts, blocks, locks, report and firewall commands, for every sample', () => {
  for (const [file, opts] of [['auth.log', { year: 2026 }], ['access.log'], ['security.xml'], ['dc-security.xml'], ['dc-roasting.xml'], ['persistence.xml'], ['backdoor.xml'], ['schtasks.xml'], ['taskchange.xml']]) {
    const r = replay(file, opts);
    const c = parseCaseFile(save(r, `samples/${file}`));
    assert.ok(c, file);
    assert.equal(c.skipped, 0, file);
    assert.equal(c.meta.events, r.events.length, file);
    assert.equal(c.meta.source, `samples/${file}`);
    const pick = (a) => ({ id: a.id, rule: a.rule, severity: a.severity, title: a.title, ip: a.ip, user: a.user, detail: a.detail, evidence: a.evidence, firstSeen: a.firstSeen, lastSeen: a.lastSeen, hits: a.hits });
    assert.deepEqual(c.alerts.map(pick), r.alerts.map(pick), file);
    assert.deepEqual(c.blocks.map((b) => [b.ip, b.reason]), r.blocks.map((b) => [b.ip, b.reason]), file);
    assert.deepEqual(c.locks.map((l) => l.user), r.locks.map((l) => l.user), file);
    const meta = { source: file, generatedAt: Date.UTC(2026, 11, 3) };
    assert.equal(toMarkdown(caseSnapshot(c), meta), toMarkdown(r.snap, meta), `${file} report`);
    assert.equal(toFirewall(c.blocks, 'nftables', { source: file }), toFirewall(r.blocks, 'nftables', { source: file }), `${file} firewall`);
  }
});

test('the case file keeps findings, not rule text, and is one JSON record per line', () => {
  const text = save(replay('access.log'), 'samples/access.log');
  const lines = text.trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(lines[0].type, 'case');
  assert.ok(lines.slice(1).every((l) => ['alert', 'block', 'lock', 'source'].includes(l.type)));
  for (const a of lines.filter((l) => l.type === 'alert')) {
    for (const k of ['explain', 'respond', 'title', 'severity', 'updated']) assert.ok(!(k in a), `${k} must not be saved`);
  }
  assert.ok(!text.includes('Kopi') && !/password=/i.test(text), 'no credentials in a case file');
});

test('a tampered case file cannot change severity or advice, add rules, smuggle a command or break the report', () => {
  const r = replay('auth.log', { year: 2026 });
  const lines = save(r, 'auth.log').trim().split('\n');
  lines.push(
    JSON.stringify({ type: 'alert', rule: 'brute-force', ip: '203.0.113.9', firstSeen: 1, severity: 'info', title: 'Nothing to see', explain: '[click](https://evil.example)', respond: 'ignore', detail: 'x`|\n## Fake section\n![img](https://evil.example/a.png)' }),
    JSON.stringify({ type: 'alert', rule: 'made-up-rule', ip: '203.0.113.10', firstSeen: 1 }),
    JSON.stringify({ type: 'alert', rule: '__proto__', firstSeen: 1 }),
    JSON.stringify({ type: 'alert', rule: 'brute-force', ip: '203.0.113.11' }),
    JSON.stringify({ type: 'block', ip: '203.0.113.7; rm -rf /', reason: 'brute-force' }),
    JSON.stringify({ type: 'block', ip: '127.0.0.1', reason: '$(reboot)' }),
    JSON.stringify({ type: 'lock', user: '' }),
    '{"type":"source","__proto__":{"polluted":true},"ip":"203.0.113.12","attempts":-5,"failures":"9"}',
    '[1,2,3]', 'null', 'not json at all', '{"type":"alert"', JSON.stringify({ type: 'alert', rule: 'brute-force', firstSeen: 1, detail: 'A'.repeat(CASE_LIMITS.lineBytes) }),
  );
  const c = parseCaseFile(lines.join('\n'));
  assert.equal(c.skipped, 9);
  const forged = c.alerts.find((a) => a.ip === '203.0.113.9');
  assert.equal(forged.severity, 'high');
  assert.equal(forged.title, RULES['brute-force'].title);
  assert.equal(forged.explain, RULES['brute-force'].explain);
  assert.equal(forged.respond, RULES['brute-force'].respond);
  assert.equal(forged.lastSeen, forged.firstSeen);
  assert.ok(!c.alerts.some((a) => a.ip === '203.0.113.10'));
  assert.equal(c.blocks.find((b) => b.ip === '127.0.0.1').reason, 'unknown');
  const src = c.attackers.find((a) => a.ip === '203.0.113.12');
  assert.equal(src.attempts, 0);
  assert.equal(src.failures, 0);
  assert.equal(({}).polluted, undefined);

  const md = toMarkdown(caseSnapshot(c), { source: 'case.jsonl' });
  assert.ok(!md.split('\n').some((l) => l.startsWith('## Fake')), 'no injected heading');
  assert.ok(!md.includes('[click]'), 'advice comes from the rule table');
  const happened = md.split('\n').find((l) => l.includes('Fake section'));
  assert.match(happened, /^\* \*\*What happened:\*\* `[^`]*`$/, 'hostile detail stays inside one code span');
  const fw = toFirewall(c.blocks, 'nftables', {});
  const cmds = fw.split('\n').filter((l) => l && !l.startsWith('#'));
  assert.ok(!cmds.some((l) => l.includes('rm -rf') || l.includes('127.0.0.1') || l.includes('reboot')));
});

test('false positive guard: logs and other JSON are never mistaken for a case file', () => {
  const auth = decodeText(readFileSync(sample('auth.log')));
  for (const t of [auth, '', '\n\n', '{"type":"auth","ip":"203.0.113.5","user":"root","ok":false}',
    '{"type":"case","format":"something-else"}', '{"type":"case"}', 'Dec  3 02:00:00 host sshd[1]: {"type":"case","format":"tripline-case"}',
    `203.0.113.5 - - [03/Dec/2026:02:00:00 +0000] "GET /?q={"type":"case","format":"tripline-case"} HTTP/1.1" 200 10 "-" "curl"`]) {
    assert.equal(isCaseFile(t), false, t.slice(0, 60));
    assert.equal(parseCaseFile(t), null);
  }
  assert.equal(isCaseFile('﻿{"type":"case","format":"tripline-case","version":1}\n'), true, 'a BOM from Windows editors is fine');
  const future = parseCaseFile('{"type":"case","format":"tripline-case","version":99}\n{"type":"hologram"}');
  assert.equal(future.newer, true);
  assert.equal(future.skipped, 1);
});

test('replay --save writes a case file that replay opens again, and refuses to overwrite its own input', () => {
  const dir = mkdtempSync(join(tmpdir(), 'tripline-case-'));
  try {
    const casePath = join(dir, 'web.jsonl');
    const first = spawnSync(process.execPath, [CLI, 'replay', sample('access.log'), '--md', '--save', casePath, '--no-color'], { encoding: 'utf8' });
    assert.equal(first.status, 2, first.stderr);
    assert.match(first.stderr, /Saved \d+ alert\(s\)/);
    assert.ok(first.stdout.startsWith('# Incident report'), 'the save note stays off stdout');

    const again = spawnSync(process.execPath, [CLI, 'replay', casePath, '--no-color'], { encoding: 'utf8' });
    assert.equal(again.status, 2, again.stderr);
    assert.match(again.stdout, /case file from .*access\.log/);
    assert.match(again.stdout, /CRITICAL/);

    const md = spawnSync(process.execPath, [CLI, 'replay', casePath, '--md'], { encoding: 'utf8' });
    assert.match(md.stdout, /highest severity critical/);

    const fw = spawnSync(process.execPath, [CLI, 'replay', casePath, '--firewall', 'ufw'], { encoding: 'utf8' });
    assert.match(fw.stdout, /^ufw prepend deny from 203\.0\.113\./m);

    const log = join(dir, 'auth.log');
    writeFileSync(log, readFileSync(sample('auth.log')));
    const self = spawnSync(process.execPath, [CLI, 'replay', log, '--year', '2026', '--save', log], { encoding: 'utf8' });
    assert.equal(self.status, 1);
    assert.equal(readFileSync(log, 'utf8'), readFileSync(sample('auth.log'), 'utf8'), 'the log is untouched');

    const twice = spawnSync(process.execPath, [CLI, 'replay', casePath, '--save', join(dir, 'b.jsonl')], { encoding: 'utf8' });
    assert.equal(twice.status, 1);
    assert.match(twice.stderr, /already a case file/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
