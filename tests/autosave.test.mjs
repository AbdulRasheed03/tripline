// The live lab keeps a case file as it goes (serve --save), and picks it up again after a restart.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { request } from 'node:http';
import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createDetector, RULES } from '../src/engine.js';
import { toCaseFile, parseCaseFile } from '../src/casefile.js';
import { createLab } from '../server/lab.mjs';

const T0 = Date.UTC(2026, 11, 18, 1, 0, 0);
const fail = (ip, user, ts) => ({ type: 'auth', ts, ip, user, ok: false, knownUser: true });

function bruteForce(det, ip, start, n = 10) {
  for (let i = 0; i < n; i++) det.ingest(fail(ip, 'admin', start + i * 1000));
}

function saveCase(det, now) {
  const snap = det.snapshot(now);
  return toCaseFile({ alerts: det.alerts, blocks: snap.blocked, locks: snap.locked, attackers: snap.attackers }, { source: 'live lab', savedAt: now, endedAt: now, events: snap.stats.events, stats: snap.stats });
}

test('restore brings back alerts, blocks and counters, and new alerts carry on from the next id', () => {
  const first = createDetector();
  bruteForce(first, '203.0.113.45', T0);
  const now = T0 + 15_000;
  assert.ok(first.isBlocked('203.0.113.45', now));
  const c = parseCaseFile(saveCase(first, now));

  const second = createDetector();
  const done = second.restore(c, now + 1000);
  assert.equal(done.alerts, first.alerts.length);
  assert.equal(done.blocks, 1);
  assert.ok(second.isBlocked('203.0.113.45', now + 1000), 'the attacker is still blocked after the restart');
  const snap = second.snapshot(now + 1000);
  assert.equal(snap.stats.alerts, first.alerts.length);
  assert.equal(snap.stats.failures, 10);
  assert.equal(snap.attackers[0].ip, '203.0.113.45');
  assert.equal(snap.attackers[0].users, 1);
  assert.equal(snap.alerts[0].title, RULES[snap.alerts[0].rule].title, 'titles come from the rule table');

  // A new attacker after the restart gets the next id, not a clash with A0001.
  bruteForce(second, '198.51.100.7', now + 2000);
  const ids = second.alerts.map((a) => a.id);
  assert.equal(new Set(ids).size, ids.length, `ids must stay unique: ${ids}`);
  assert.ok(second.alerts.at(-1).id > first.alerts.at(-1).id);
});

test('false positive guard: a block that ran out before the restart does not come back', () => {
  const first = createDetector();
  bruteForce(first, '203.0.113.45', T0);
  const c = parseCaseFile(saveCase(first, T0 + 15_000));
  const later = createDetector();
  const done = later.restore(c, T0 + 60 * 60_000);
  assert.equal(done.blocks, 0);
  assert.equal(later.isBlocked('203.0.113.45', T0 + 60 * 60_000), null);
  assert.equal(done.alerts, 1, 'the alert is still history worth keeping');
});

test('an edited case file cannot block an address or lock an account for ever', () => {
  const now = T0;
  const forever = now + 10 * 365 * 24 * 3600_000;
  const text = [
    JSON.stringify({ type: 'case', format: 'tripline-case', version: 1 }),
    JSON.stringify({ type: 'block', ip: '192.0.2.10', until: forever, reason: 'brute-force' }),
    JSON.stringify({ type: 'lock', user: 'aina', until: forever, reason: 'distributed-brute-force' }),
    JSON.stringify({ type: 'alert', id: 'A9x', rule: 'not-a-rule', firstSeen: now }),
  ].join('\n');
  const det = createDetector();
  const done = det.restore(parseCaseFile(text), now);
  assert.equal(done.alerts, 0, 'an unknown rule is skipped');
  assert.equal(det.isBlocked('192.0.2.10', now).until, now + det.config.blockMs);
  assert.equal(det.isLocked('aina', now).until, now + det.config.lockMs);
  assert.equal(det.isBlocked('192.0.2.10', now + det.config.blockMs + 1), null);
});

function http(port, method, path, body = '', headers = {}) {
  return new Promise((resolveP, reject) => {
    const req = request({ host: '127.0.0.1', port, method, path, headers: { 'Content-Length': Buffer.byteLength(body), ...headers } }, (res) => {
      let text = '';
      res.on('data', (c) => { text += c; });
      res.on('end', () => resolveP({ status: res.statusCode, text }));
    });
    req.on('error', reject);
    req.end(body);
  });
}
const SECRET = 'Never-Saved-7731!';
const login = (port, user, pass, source) => http(port, 'POST', '/login', `username=${encodeURIComponent(user)}&password=${encodeURIComponent(pass)}`, {
  'Content-Type': 'application/x-www-form-urlencoded', 'X-Tripline-Lab-Source': source,
});
const quietLab = (saveTo) => createLab({ port: 0, quiet: true, decoys: [], saveTo });

test('the live lab saves as it goes, never saves a password, and a restarted lab still blocks the attacker', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'tripline-autosave-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'lab-case.jsonl');

  const lab = quietLab(file);
  const info = await lab.start();
  assert.equal(info.restored, null, 'a new file has nothing to pick up');
  assert.ok(parseCaseFile(await readFile(file, 'utf8')), 'the file exists from the start');
  for (let i = 0; i < 10; i++) await login(info.port, 'admin', `${SECRET}${i}`, '127.0.0.9');
  assert.equal((await login(info.port, 'admin', 'x', '127.0.0.9')).status, 403);
  await lab.stop();

  const saved = await readFile(file, 'utf8');
  assert.ok(!saved.includes(SECRET), 'passwords never reach the case file');
  const c = parseCaseFile(saved);
  assert.equal(c.meta.source, 'live lab');
  assert.ok(c.alerts.some((a) => a.rule === 'brute-force' && a.ip === '127.0.0.9'));
  assert.ok(c.blocks.some((b) => b.ip === '127.0.0.9'));

  const again = quietLab(file);
  const info2 = await again.start();
  t.after(() => again.stop());
  assert.ok(info2.restored.alerts >= 1);
  assert.equal(info2.restored.blocks, 1);
  assert.equal((await login(info2.port, 'admin', 'x', '127.0.0.9')).status, 403, 'still blocked after the restart');
  assert.equal((await login(info2.port, 'aina', 'wrong', '127.0.0.10')).status, 401, 'other addresses are not affected');
  const state = JSON.parse((await http(info2.port, 'GET', '/api/state')).text);
  assert.ok(state.alerts.some((a) => a.rule === 'brute-force' && a.ip === '127.0.0.9'), 'the dashboard shows the earlier alert');

  // Reset clears the file too, so a reset lab does not come back with the old alerts.
  assert.equal((await http(info2.port, 'POST', '/api/reset', '{}', { 'Content-Type': 'application/json' })).status, 200);
  assert.equal(parseCaseFile(await readFile(file, 'utf8')).alerts.length, 0);
});

test('the lab refuses to start when --save points at a file that is not a case file, and leaves it alone', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'tripline-autosave-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'auth.log');
  const log = 'Dec 18 01:00:00 web sshd[1]: Failed password for admin from 203.0.113.45 port 1 ssh2\n';
  await writeFile(file, log);
  const lab = quietLab(file);
  await assert.rejects(lab.start(), /not a Tripline case file/);
  assert.equal(await readFile(file, 'utf8'), log);
});
