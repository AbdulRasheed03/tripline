import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createDetector, serverScript } from '../src/engine.js';
import { parseLine } from '../src/parsers.js';
import { toMarkdown } from '../src/report.js';
import { toFirewall } from '../src/firewall.js';

const T0 = Date.UTC(2026, 11, 17, 2, 0, 0);
const req = (ip, method, path, status, ts = T0) => ({ type: 'http', ts, ip, method, path, status, ua: 'Mozilla/5.0' });
const rulesOf = (det, events) => {
  const seen = new Map();
  for (const e of events) for (const a of det.ingest(e).alerts) seen.set(a.id, a);
  return [...seen.values()];
};
const quiet = (events, why) => assert.deepEqual(rulesOf(createDetector(), events).map((a) => a.rule), [], why);

test('serverScript sees through the tricks used to slip a script past an upload filter', () => {
  const cases = [
    ['/shell.jsp/', '/shell.jsp'],          // Tomcat CVE-2017-12617
    ['/shell.jsp ', '/shell.jsp'],          // %20 after decoding
    ['/up/shell.asp;.jpg', '/up/shell.asp'], // IIS semicolon
    ['/up/shell.php\0.jpg', '/up/shell.php'], // null byte after decoding
    ['/up/shell.php::$DATA', '/up/shell.php'], // NTFS stream
    ['/up/SHELL.PHTML', '/up/SHELL.PHTML'],
    ['/a//b/x.aspx.', '/a/b/x.aspx'],
    ['\\uploads\\x.php5', '/uploads/x.php5'],
  ];
  for (const [path, script] of cases) assert.equal(serverScript(path)?.script, script, JSON.stringify(path));
  for (const path of ['/', '/uploads/photo.jpg', '/uploads/shell.php.jpg', '/blog/how-to-upload-php-files', '/static/js/app.js', '/api/orders/42', '/docs/php']) {
    assert.equal(serverScript(path), null, path);
  }
});

test('a script written with PUT is a critical alert, and using it is a second one that remembers who wrote it', () => {
  const det = createDetector();
  const a = rulesOf(det, [
    req('198.51.100.90', 'PUT', '/shell.jsp/', 201, T0),
    req('203.0.113.91', 'GET', '/shell.jsp?cmd=id', 200, T0 + 30_000),
    req('203.0.113.91', 'GET', '/shell.jsp?cmd=uname%20-a', 200, T0 + 40_000),
  ]);
  assert.deepEqual(a.map((x) => x.rule), ['web-shell-upload', 'web-shell-access']);
  const [up, use] = a;
  assert.equal(up.severity, 'critical');
  assert.equal(up.mitre, 'T1505.003');
  assert.match(up.detail, /198\.51\.100\.90 wrote the script \/shell\.jsp .*PUT \(answered 201\)/);
  assert.equal(use.severity, 'critical');
  assert.equal(use.ip, '203.0.113.91');
  assert.equal(use.count, 2, 'two requests to the shell are one alert');
  assert.match(use.detail, /written with PUT by 198\.51\.100\.90 30s earlier/);
  assert.match(use.detail, /Commands in the query: cmd=id, cmd=uname -a/);
  assert.ok(det.isBlocked('198.51.100.90', T0 + 50_000), 'the uploader is blocked');
  assert.ok(det.isBlocked('203.0.113.91', T0 + 50_000), 'the user of the shell is blocked');
});

test('a refused PUT of a script is a high alert that lists every script tried, and IPv6 works', () => {
  const det = createDetector();
  const a = rulesOf(det, [
    req('2001:db8::77', 'PUT', '/dav/test.php', 405, T0),
    req('2001:db8::77', 'PUT', '/1.jsp/', 403, T0 + 1000),
    req('2001:db8::77', 'PUT', '/x.aspx', 404, T0 + 2000),
  ]);
  assert.equal(a.length, 1);
  assert.equal(a[0].rule, 'web-shell-upload-attempt');
  assert.equal(a[0].severity, 'high');
  assert.match(a[0].detail, /tried to write 3 script\(s\) with PUT: \/dav\/test\.php, \/1\.jsp, \/x\.aspx \(latest answered 404\)/);
  assert.ok(det.isBlocked('2001:db8::77', T0 + 3000));
  assert.match(toFirewall(det.snapshot(T0 + 3000).blocked, 'nftables'), /2001:db8::77/);
});

test('a script that runs inside an upload folder, or has a web shell name, is a web shell', () => {
  for (const path of [
    '/wp-content/uploads/2026/12/avatar.php?cmd=whoami',
    '/uploads/invoice.php5',
    '/images/logo.phtml',
    '/sites/default/files/x.php',
    '/img/a.asp;.jpg',
    '/uploads/a%2Ephp',               // encoded dot
    '/Uploads/Shell.PHP',
    '/c99.php',
    '/tomcatwar.jsp?pwd=j&cmd=whoami', // the Spring4Shell proof of concept's shell, when it answers 200
    '/wso2.php',
  ]) {
    for (const method of ['GET', 'POST']) {
      const det = createDetector();
      const a = rulesOf(det, [req('203.0.113.150', method, path, 200)]);
      assert.ok(a.some((x) => x.rule === 'web-shell-access'), `${method} ${path}`);
      assert.ok(det.isBlocked('203.0.113.150', T0 + 1000), path);
    }
  }
});

test('web shell false-positive guards: pictures, REST PUTs, normal scripts, failed probes', () => {
  quiet([req('192.0.2.10', 'GET', '/wp-content/uploads/2026/11/kopi-menu.jpg', 200)], 'a picture in uploads');
  quiet([req('192.0.2.10', 'GET', '/uploads/receipt.php.jpg', 200)], 'a picture with .php in its name is served as a picture');
  quiet([req('192.0.2.11', 'PUT', '/api/orders/42', 200), req('192.0.2.11', 'PUT', '/files/notes.txt', 201)], 'REST and WebDAV PUTs of non-scripts');
  quiet([req('192.0.2.12', 'POST', '/assets/php/contact.php', 200), req('192.0.2.12', 'GET', '/media/get.php?resource=x', 200)], 'template contact forms and Magento media');
  quiet([req('192.0.2.12', 'GET', '/index.php?page=about', 200), req('192.0.2.12', 'GET', '/wp-content/plugins/forms/submit.php', 200)], 'normal scripts outside upload folders');
  quiet([req('192.0.2.12', 'GET', '/admin/command.php?cmd=status', 200)], 'a command parameter alone is not a web shell');
  quiet([req('192.0.2.13', 'GET', '/uploads/shell.php', 404), req('192.0.2.13', 'GET', '/c99.php', 404), req('192.0.2.13', 'POST', '/uploads/x.php', 403)], 'probes that failed');
  quiet([req('192.0.2.14', 'GET', '/blog/how-to-upload-php-files-safely', 200), req('192.0.2.14', 'GET', '/shell-scripting-guide', 200)], 'blog posts about shells');
  // A PUT that was refused is never remembered as an upload, so a later 200 for the same name (a real page) stays quiet.
  const det = createDetector();
  const a = rulesOf(det, [req('203.0.113.5', 'PUT', '/report.php', 405, T0), req('192.0.2.15', 'GET', '/report.php', 200, T0 + 5000)]);
  assert.deepEqual(a.map((x) => x.rule), ['web-shell-upload-attempt']);
  assert.ok(!det.isBlocked('192.0.2.15', T0 + 6000), 'the visitor is not blocked');
});

test('from real access log lines, and hostile shell names and commands cannot break the report', () => {
  const lines = [
    '198.51.100.31 - - [17/Dec/2026:02:00:00 +0800] "PUT /x%60rm%20-rf%60%7C.jsp/ HTTP/1.1" 201 0 "-" "curl/8.5"',
    '198.51.100.31 - - [17/Dec/2026:02:00:05 +0800] "GET /x%60rm%20-rf%60%7C.jsp?cmd=%3Cscript%3Ealert(1)%3C/script%3E%7C%60id%60 HTTP/1.1" 200 9 "-" "curl/8.5"',
  ];
  const det = createDetector();
  const a = rulesOf(det, lines.map((l) => parseLine(l)));
  assert.ok(a.some((x) => x.rule === 'web-shell-upload'));
  assert.ok(a.some((x) => x.rule === 'web-shell-access'));
  const md = toMarkdown(det.snapshot(Date.parse('2026-12-17T02:00:10+08:00')), { source: 'test', generatedAt: T0 });
  assert.ok(!md.includes('`rm -rf`'), 'backticks from the attacker are stripped');
  assert.ok(!md.includes('`id`'), 'backticks from the attacker are stripped');
  for (const line of md.split('\n').filter((l) => l.includes('<script>'))) {
    const before = line.slice(0, line.indexOf('<script>'));
    assert.equal((before.match(/`/g) || []).length % 2, 1, `inside a code span: ${line}`);
  }
  // The alert table keeps its six columns and the attacker timeline its five: an attacker pipe cannot add one.
  const rows = md.split('\n').filter((l) => l.startsWith('|') && l.includes('T1505.003'));
  assert.ok(rows.some((r) => /^\| \d+ \|/.test(r)) && rows.some((r) => r.startsWith('| +')), 'both tables have rows');
  for (const row of rows) assert.equal(row.split(/(?<!\\)\|/).length, row.startsWith('| +') ? 7 : 8, row);
});
