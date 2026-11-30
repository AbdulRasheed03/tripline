import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { createDetector } from '../src/engine.js';
import { toFirewall } from '../src/firewall.js';

const T0 = Date.parse('2026-11-30T02:00:00Z');
const get = (ip, path, status, i = 0) => ({ type: 'http', ts: T0 + i * 1000, ip, method: 'GET', path, status, ua: 'curl/8.5.0' });

test('an address that was served a secret file is blocked', () => {
  const det = createDetector();
  const out = det.ingest(get('203.0.113.140', '/.env', 200));
  assert.ok(out.alerts.some((a) => a.rule === 'web-secret-exposed' && a.severity === 'critical'));
  assert.deepEqual(out.actions.map((a) => [a.type, a.ip, a.reason]), [['block', '203.0.113.140', 'web-secret-exposed']]);
  assert.ok(det.isBlocked('203.0.113.140', T0 + 1000));
  // The block lands in the firewall export, which is what the dashboard button downloads.
  assert.match(toFirewall(det.snapshot(T0 + 1000).blocked, 'ufw'), /ufw prepend deny from 203\.0\.113\.140 comment 'tripline web-secret-exposed'/);
});

test('false positive guards: probes that failed, admin pages and auto-block off do not block', () => {
  const det = createDetector();
  assert.deepEqual(det.ingest(get('198.51.100.9', '/.git/config', 404)).actions, [], 'a probe that got 404 is recon, not a leak');
  for (const [i, path] of ['/server-status', '/phpinfo.php', '/phpmyadmin/'].entries()) {
    const out = det.ingest(get('192.0.2.50', path, 200, i + 1));
    assert.ok(out.alerts.some((a) => a.rule === 'web-secret-exposed'), `${path} still raises the critical alert`);
    assert.deepEqual(out.actions, [], `${path} is an admin page an admin may open, so no block`);
  }
  const off = createDetector({ autoBlock: false });
  assert.deepEqual(off.ingest(get('203.0.113.141', '/backup.sql', 200)).actions, []);
  // Encoded and nested paths are still caught: the engine decodes before matching.
  assert.equal(createDetector().ingest(get('2001:db8::9', '/app/%2eenv', 200)).actions[0]?.ip, '2001:db8::9');
});

test('the Pages workflow copies every shared module the dashboard imports', () => {
  const pages = readFileSync(new URL('../.github/workflows/pages.yml', import.meta.url), 'utf8');
  const web = new URL('../web/', import.meta.url);
  const imported = new Set();
  for (const f of readdirSync(web).filter((n) => n.endsWith('.js'))) {
    for (const m of readFileSync(new URL(f, web), 'utf8').matchAll(/from '\.\/src\/([\w.-]+\.js)'/g)) imported.add(m[1]);
  }
  assert.ok(imported.has('firewall.js'));
  for (const f of imported) assert.match(pages, new RegExp(`src/${f.replace('.', '\.')}`), `pages.yml must copy src/${f}`);
});
