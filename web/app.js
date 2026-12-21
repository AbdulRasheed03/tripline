// Tripline dashboard. Talks to the live server over Server-Sent Events when it is running,
// otherwise runs the whole lab in the browser (demo mode, used on GitHub Pages).
// Everything that came from an attacker (usernames, payloads) is inserted with textContent, never as HTML.

import { SEVERITY_RANK } from './src/engine.js';
import { toMarkdown, describeEvent, attackerTimelines, timelineSummary } from './src/report.js';
import { toFirewall } from './src/firewall.js';
import { openCase, snapshotToCaseFile } from './src/casefile.js';

const $ = (s) => document.querySelector(s);
const SCENARIO_LABELS = {
  scan: ['Port scan', 'T1046'], brute: ['Brute force', 'T1110.001'], spray: ['Password spray', 'T1110.003'],
  distributed: ['Distributed', 'T1110'], injection: ['Login injection', 'T1190'], slow: ['Low and slow', 'T1110.001'], tour: ['Full tour', ''],
};

function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === 'class') n.className = v;
    else if (k === 'text') n.textContent = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v);
  }
  for (const c of kids.flat()) if (c != null && c !== false) n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return n;
}

const time = (ts) => new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
// A saved case can span days, so its alerts show the date as well.
const when = (ts) => (state.case ? new Date(ts).toLocaleString([], { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' }) : time(ts));
const mitreUrl = (id) => `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;

// ---------- state ----------
// state.case is an opened case file. While it is set, the alerts, totals and sources show the case, not the lab.
const state = { mode: null, hello: null, alerts: new Map(), stats: {}, snapshot: null, case: null };
const buckets = new Map(); // second -> { ok, fail, blk, conn }
let lab = null;            // demo lab, or null in live mode

function bucket(ts) {
  const s = Math.floor(ts / 1000);
  if (!buckets.has(s)) buckets.set(s, { ok: 0, fail: 0, blk: 0, conn: 0 });
  return buckets.get(s);
}

// ---------- message handling (same for live and demo) ----------
function onMessage(kind, data) {
  if (kind === 'hello') { state.hello = data; renderHello(); }
  else if (kind === 'snapshot') { state.alerts.clear(); data.alerts.forEach((a) => state.alerts.set(a.id, a)); state.stats = data.stats; state.snapshot = data; buckets.clear(); $('#feed').replaceChildren(); renderAll(); }
  else if (kind === 'alert') { state.alerts.set(data.id, data); renderAlerts(); if (!data.updated) flash(data); }
  else if (kind === 'stats') { state.stats = data; renderCounters(); }
  else if (kind === 'event') feed(data);
  else if (kind === 'action') feedAction(data);
}

function feed(e) {
  const b = bucket(e.ts || Date.now());
  const { kind, text } = describeEvent(e);
  if (kind in b) b[kind]++; // web requests are listed but not counted in the login chart
  pushFeed(el('li', { class: kind === 'http' ? '' : kind }, el('span', { class: 't', text: time(e.ts || Date.now()) }), ' ', el('span', { text })));
}

function feedAction(a) {
  const text = a.type === 'block' ? `BLOCKED ${a.ip} (${a.reason})` : `LOCKED account ${a.user} (${a.reason})`;
  pushFeed(el('li', { class: 'act' }, el('span', { class: 't', text: time(Date.now()) }), ' ', el('span', { text })));
}

function pushFeed(li) {
  const f = $('#feed');
  f.prepend(li);
  while (f.children.length > 120) f.lastChild.remove();
}

// ---------- rendering ----------
function renderHello() {
  const h = state.hello;
  $('#ver').textContent = 'v' + h.version;
  $('#mode').replaceChildren(
    el('span', { class: `pill ${h.mode}`, text: h.mode === 'live' ? 'Live' : 'Demo' }),
    ' ',
    h.mode === 'live' ? `server on ${location.host}` : 'running in your browser',
  );
  $('#accounts').textContent = h.accounts.join(', ');
  $('#autoblock').checked = h.autoBlock;
  $('#running').textContent = h.running ? `Running: ${SCENARIO_LABELS[h.running]?.[0] || h.running}...` : '';
  const box = $('#scenarios');
  box.replaceChildren(...h.scenarios.map((name) => {
    const [title, mitre] = SCENARIO_LABELS[name] || [name, ''];
    return el('button', { class: 'scenario', type: 'button', disabled: h.running ? '' : null, onclick: () => simulate(name) },
      el('b', { text: title }), mitre ? el('span', { text: mitre }) : null);
  }));
  renderHowto();
}

function renderHowto() {
  const live = state.hello.mode === 'live';
  const port = location.port || '80';
  const box = $('#howto');
  if (live) {
    box.replaceChildren(
      el('h2', { class: 'label', text: 'Attack it from a terminal' }),
      el('p', { class: 'note', text: 'Tripline sees real tools too. Run these on this machine:' }),
      el('pre', { class: 'cmd', text: `node cli/tripline.mjs attack tour\n\nhydra -l admin -P wordlist.txt -s ${port} 127.0.0.1 \\\n  http-post-form "/login:username=^USER^&password=^PASS^:F=Invalid"\n\nnmap -sT -p 2000-10000 127.0.0.1` }),
      el('p', { class: 'note' }, 'The full portal page is at ', el('a', { href: '/portal', text: '/portal' }), '.'),
    );
  } else {
    box.replaceChildren(
      el('h2', { class: 'label', text: 'Run it for real' }),
      el('p', { class: 'note', text: 'This page runs a simulated lab. The real one is a Node.js server you can attack with Hydra, curl and nmap, or point at a Linux server\'s SSH log:' }),
      el('pre', { class: 'cmd', text: 'git clone https://github.com/AbdulRasheed03/tripline\ncd tripline\nnode cli/tripline.mjs serve' }),
    );
  }
}

function renderCounters() {
  const s = state.case ? state.case.snapshot.stats : state.stats;
  $('#c-attempts').textContent = (s.auth || 0) + (s.blockedAttempts || 0);
  $('#c-failed').textContent = s.failures || 0;
  $('#c-alerts').textContent = s.alerts || 0;
  $('#c-blocked').textContent = s.blockedAttempts || 0;
}

function renderAlerts() {
  const list = [...(state.case ? state.case.snapshot.alerts : state.alerts.values())].sort((a, b) => b.lastSeen - a.lastSeen);
  $('#alert-count').textContent = list.length ? `(${list.length})` : '';
  const ol = $('#alerts');
  renderTimeline();
  if (!list.length) { ol.replaceChildren(el('li', { class: 'empty', text: state.case ? 'This case has no alerts.' : 'Quiet so far. Try a few wrong passwords.' })); return; }
  ol.replaceChildren(...list.map((a) => el('li', { class: `alert sev-${a.severity}`, 'data-id': a.id },
    el('div', { class: 'a-head' },
      el('span', { class: 'sev', text: a.severity }),
      el('b', { class: 'a-title', text: a.title }),
      el('a', { class: 'tag', href: mitreUrl(a.mitre), target: '_blank', rel: 'noopener noreferrer', title: `MITRE ATT&CK: ${a.tactic}`, text: a.mitre }),
      el('span', { class: 'a-time', text: `${when(a.lastSeen)}${a.hits > 1 ? `  x${a.hits}` : ''}` })),
    el('p', { class: 'a-detail', text: a.detail }),
    el('details', {}, el('summary', { text: 'Why this matters and what to do' }),
      el('p', { text: a.explain }), el('p', {}, el('b', { text: 'Response: ' }), a.respond)))));
}

// Per-attacker timeline. The picker keeps the chosen address while new alerts arrive.
// Addresses, accounts and computer names are attacker text, so they only ever go in with textContent.
function renderTimeline() {
  const snap = state.case ? state.case.snapshot : state.snapshot;
  const alerts = state.case ? state.case.snapshot.alerts : [...state.alerts.values()];
  const lines = attackerTimelines(alerts, { blocked: snap?.blocked || [] });
  const pick = $('#tl-ip');
  const keep = pick.value;
  pick.replaceChildren(...lines.slice(0, 50).map((t) => el('option', { value: t.ip, text: `${t.ip} (${t.alerts} alert${t.alerts === 1 ? '' : 's'}, ${t.worst})` })));
  pick.disabled = !lines.length;
  const t = lines.find((x) => x.ip === keep) || lines[0];
  if (t) pick.value = t.ip;
  const ol = $('#timeline');
  if (!t) {
    $('#tl-summary').textContent = '';
    ol.replaceChildren(el('li', { class: 'empty', text: state.case ? 'No alert in this case names an address.' : 'Each attacker\'s alerts show here in order, from the first probe to the last change.' }));
    return;
  }
  $('#tl-summary').textContent = timelineSummary(t);
  const steps = t.steps.map((s) => el('li', { class: `tl-step sev-${s.severity}` },
    el('span', { class: 'tl-when' }, el('b', { text: `+${s.offset}` }), el('span', { class: 'a-time', text: when(s.ts) })),
    el('div', { class: 'tl-what' },
      el('div', { class: 'a-head' },
        el('span', { class: 'sev', text: s.severity }),
        el('b', { class: 'a-title', text: s.title }),
        s.mitre ? el('a', { class: 'tag', href: mitreUrl(s.mitre), target: '_blank', rel: 'noopener noreferrer', title: `MITRE ATT&CK: ${s.tactic}`, text: s.mitre }) : null),
      el('p', { class: 'a-detail', text: s.detail }))));
  if (t.more) steps.push(el('li', { class: 'empty', text: `${t.more} more alert(s) not shown.` }));
  ol.replaceChildren(...steps);
}

// Clicking an address in the Sources table opens its timeline.
function showTimeline(ip) {
  const pick = $('#tl-ip');
  if (![...pick.options].some((o) => o.value === ip)) return;
  pick.value = ip;
  renderTimeline();
  pick.focus();
}

function renderChart() {
  const now = Math.floor(Date.now() / 1000);
  for (const k of buckets.keys()) if (k < now - 70) buckets.delete(k);
  let max = 4;
  for (let s = now - 59; s <= now; s++) { const b = buckets.get(s); if (b) max = Math.max(max, b.ok + b.fail + b.blk + b.conn); }
  const cols = [];
  let total = 0;
  for (let s = now - 59; s <= now; s++) {
    const b = buckets.get(s) || { ok: 0, fail: 0, blk: 0, conn: 0 };
    total += b.ok + b.fail + b.blk + b.conn;
    const seg = (n, cls) => (n ? el('span', { class: `seg ${cls}` }) : null);
    const col = el('div', { class: 'col' }, seg(b.conn, 'conn'), seg(b.blk, 'blk'), seg(b.fail, 'fail'), seg(b.ok, 'ok'));
    [...col.children].forEach((c) => { const n = b[c.classList[1]]; c.style.setProperty('--h', `${(n / max) * 100}%`); });
    cols.push(col);
  }
  const chart = $('#chart');
  chart.replaceChildren(...cols);
  chart.setAttribute('aria-label', `${total} attempts and connections in the last 60 seconds`);
}

function renderAttackers() {
  const snap = state.case ? state.case.snapshot : state.snapshot;
  if (!snap) return;
  // A case is frozen at the end of its log, so a block counts as active if it outlived the log.
  const ended = state.case ? state.case.case.meta.endedAt : null;
  const now = state.case ? ended ?? -Infinity : Date.now();
  const rows = snap.attackers.slice(0, 12).map((a) => {
    const left = a.blockedUntil ? Math.max(0, Math.ceil((a.blockedUntil - now) / 1000)) : 0;
    const blockedText = state.case ? 'blocked' : `blocked ${left}s`;
    return el('tr', { class: left ? 'is-blocked' : '' },
      el('td', { class: 'mono' }, a.alerts > 0
        ? el('button', { class: 'linkish', type: 'button', title: 'Show this address in the attacker timeline', onclick: () => showTimeline(String(a.ip)), text: a.ip })
        : a.ip),
      el('td', { text: String(a.attempts) }),
      el('td', { text: String(a.failures) }),
      el('td', { text: a.ports ? `${a.users} + ${a.ports} ports` : String(a.users) }),
      el('td', {}, left ? el('span', { class: 'status blk', text: blockedText }) : a.successes ? el('span', { class: 'status ok', text: 'logged in' }) : el('span', { class: 'status', text: 'watching' })));
  });
  $('#attackers tbody').replaceChildren(...(rows.length ? rows : [el('tr', {}, el('td', { colspan: '5', class: 'empty', text: state.case ? 'No sources raised alerts in this case.' : 'No traffic yet.' }))]));
}

function renderAll() { renderCounters(); renderAlerts(); renderAttackers(); renderChart(); }

function flash(a) {
  if (state.case) return;
  if (SEVERITY_RANK[a.severity] < SEVERITY_RANK.high) return;
  document.body.classList.remove('flash');
  void document.body.offsetWidth;
  document.body.classList.add('flash');
}

// ---------- actions ----------
async function post(path, body) {
  const r = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify(body || {}) });
  return { status: r.status, data: await r.json().catch(() => ({})) };
}

async function simulate(name) {
  if (lab) lab.simulate(name);
  else await post('/api/simulate', { scenario: name });
}

async function login(user, pass) {
  if (lab) return lab.login(user, pass);
  const r = await post('/login', { username: user, password: pass });
  return { status: r.status, message: r.data.message || `HTTP ${r.status}` };
}

function wire() {
  $('#login').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const res = await login($('#user').value, $('#pass').value);
    const out = $('#login-result');
    out.className = `result s${res.status}`;
    out.textContent = res.status === 403 || res.status === 423 ? `${res.message} Press "Reset lab" to start over.` : res.message;
    $('#pass').value = '';
    $('#pass').focus();
  });
  $('#autoblock').addEventListener('change', async (e) => {
    if (lab) lab.setAutoBlock(e.target.checked);
    else await post('/api/config', { autoBlock: e.target.checked });
  });
  const stamp = () => new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
  const save = (text, type, name) => {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = el('a', { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  const labSnapshot = async () => (lab ? lab.snapshot() : (await fetch('/api/state')).json());
  const currentSnapshot = async () => (state.case ? state.case.snapshot : labSnapshot());
  const labName = () => (lab ? 'Tripline browser demo' : `Tripline lab on ${location.host}`);
  const sourceName = () => (state.case ? state.case.case.meta.source || state.case.file : labName());
  $('#report').addEventListener('click', async () => {
    save(toMarkdown(await currentSnapshot(), { source: sourceName() }), 'text/markdown', `tripline-incident-${stamp()}.md`);
  });
  // Plain text, not .sh, so nobody runs it by double-clicking. The commands are for a person to review.
  // In the live lab every attacker is on 127.0.0.x, so the file explains why those are skipped.
  $('#firewall').addEventListener('click', async () => {
    const format = $('#fw-format').value;
    // A case uses every block it recorded, like replay --firewall does. The lab uses the blocks active right now.
    const blocks = state.case ? state.case.blocks : (await currentSnapshot()).blocked || [];
    save(toFirewall(blocks, format, { source: sourceName() }), 'text/plain', `tripline-block-${format}-${stamp()}.txt`);
  });
  // Case files. Saving uses the lab, even while a case is open, so a case is never saved over itself by accident.
  $('#save-case').addEventListener('click', async () => {
    const snap = await labSnapshot();
    save(snapshotToCaseFile(snap, { source: labName(), savedAt: Date.now(), endedAt: Date.now() }), 'application/x-ndjson', `tripline-case-${stamp()}.jsonl`);
    caseMsg(`Saved ${snap.alerts.length} alert(s) and ${(snap.blocked || []).length} active block(s).`);
  });
  $('#open-case').addEventListener('click', () => $('#case-file').click());
  $('#case-file').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    e.target.value = ''; // so picking the same file again still fires
    if (file) showCase(file.name, file.size > CASE_FILE_MAX ? null : await file.text());
  });
  $('#close-case').addEventListener('click', closeCase);
  $('#tl-ip').addEventListener('change', renderTimeline);
  $('#reset').addEventListener('click', async () => {
    $('#login-result').textContent = '';
    if (lab) lab.reset(); else await post('/api/reset');
  });
}

// ---------- case files ----------
const CASE_FILE_MAX = 20 * 1024 * 1024;

function caseMsg(text, error = false) {
  const m = $('#case-msg');
  m.textContent = text;
  m.classList.toggle('err', error);
}

// Everything in a case file is untrusted: openCase() checks it, and it is shown with textContent like attacker text.
function showCase(file, text) {
  const opened = text === null ? { ok: false, error: `${file} is larger than 20 MB, which is too big for a case file.` } : openCase(text, file);
  if (!opened.ok) { caseMsg(opened.error, true); return; }
  state.case = { ...opened, file };
  caseMsg(`Opened ${file}.`);
  const heading = opened.heading;
  $('#case-heading').textContent = heading.charAt(0).toUpperCase() + heading.slice(1);
  $('#case-notes').textContent = opened.notes.join(' ');
  $('#case-notes').hidden = !opened.notes.length;
  $('#case-banner').hidden = false;
  document.body.classList.add('case-open');
  renderAll();
  $('#case-banner').focus();
}

function closeCase() {
  state.case = null;
  $('#case-banner').hidden = true;
  document.body.classList.remove('case-open');
  caseMsg('');
  renderAll();
  $('#open-case').focus();
}

// ---------- start ----------
async function connectLive() {
  try {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 1500);
    const r = await fetch('/api/hello', { signal: ctl.signal });
    clearTimeout(t);
    if (!r.ok) return false;
    const h = await r.json();
    if (h.mode !== 'live') return false;
  } catch { return false; }
  const es = new EventSource('/events');
  for (const kind of ['hello', 'snapshot', 'event', 'alert', 'action', 'stats']) {
    es.addEventListener(kind, (m) => onMessage(kind, JSON.parse(m.data)));
  }
  es.onerror = () => { $('#mode').textContent = 'Reconnecting to the server...'; };
  // The attackers table needs per-address detail, which the stream does not carry on every event.
  setInterval(async () => { try { state.snapshot = await (await fetch('/api/state')).json(); renderAttackers(); } catch { /* server gone */ } }, 1500);
  return true;
}

async function start() {
  wire();
  if (!(await connectLive())) {
    const { createDemoLab } = await import('./demo.js');
    lab = createDemoLab(onMessage);
    onMessage('hello', lab.hello());
    onMessage('snapshot', lab.snapshot());
    setInterval(() => { state.snapshot = lab.snapshot(); renderAttackers(); }, 1000);
  }
  setInterval(renderChart, 1000);
  renderChart();
}

start();
