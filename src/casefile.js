// Case files: save what a replay found, open it again later.
// Pure: it only builds and reads text. The CLI does the file I/O.
//
// The format is JSON Lines. The first line says what the file is, then one line per alert, block, lock and source:
//   {"type":"case","format":"tripline-case","version":1,"tripline":"1.9.0","source":"auth.log","savedAt":...,"events":118,"stats":{...}}
//   {"type":"alert","id":"A0001","rule":"brute-force","ip":"203.0.113.45","user":"admin","firstSeen":...,"detail":"..."}
//   {"type":"block","ip":"203.0.113.45","until":...,"reason":"brute-force"}
//   {"type":"lock","user":"admin","until":...,"reason":"distributed-brute-force"}
//   {"type":"source","ip":"203.0.113.45","attempts":40,"failures":39,...}
// One record per line means a case can be grepped, appended to and read by jq or a SIEM without special tools.
//
// A case file can be edited by anyone who can reach it, so reading one is treated like reading a log:
// every field is checked and cut to size, unknown rules and broken lines are skipped and counted, and the
// title, severity, MITRE technique and advice always come from Tripline's own rule table, never from the file.
// Addresses still go through the strict check in firewall.js before they can reach a command,
// and the incident report still escapes every value.

import { RULES, VERSION } from './engine.js';

export const CASE_FORMAT = 'tripline-case';
export const CASE_VERSION = 1;
export const CASE_LIMITS = { lineBytes: 16384, records: 50000 };

const STAT_KEYS = ['events', 'auth', 'failures', 'successes', 'conns', 'http', 'lockouts', 'tickets', 'logClears', 'accountsCreated', 'servicesInstalled', 'tasksCreated', 'tasksChanged', 'tasksDeleted', 'altLogons', 'explicitLogons', 'groupAdds', 'alerts', 'blockedAttempts'];
const ALERT_TEXT = { key: 200, ip: 64, user: 128, host: 64, detail: 400, evidence: 400 };
const SOURCE_NUMS = ['attempts', 'failures', 'successes', 'users', 'ports', 'requests', 'alerts'];

const text = (v, max) => (typeof v === 'string' && v.length ? v.slice(0, max) : undefined);
const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
const count = (v) => (Number.isSafeInteger(v) && v >= 0 ? v : 0);
const drop = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));
const ruleName = (v) => (typeof v === 'string' && Object.hasOwn(RULES, v) ? v : null);

// meta: { source, savedAt, events, endedAt, stats }. endedAt is the time of the last event, so a reopened case knows which blocks were still active. Alerts are saved without the rule's advice text, which comes back from RULES.
export function toCaseFile({ alerts = [], blocks = [], locks = [], attackers = [] }, meta = {}) {
  const stats = {};
  for (const k of STAT_KEYS) if (meta.stats && Number.isSafeInteger(meta.stats[k])) stats[k] = meta.stats[k];
  const lines = [{
    type: 'case', format: CASE_FORMAT, version: CASE_VERSION, tripline: VERSION,
    source: meta.source ? String(meta.source) : undefined, savedAt: num(meta.savedAt), events: num(meta.events), endedAt: num(meta.endedAt), stats,
  }];
  for (const a of alerts) {
    lines.push({
      type: 'alert', id: a.id, rule: a.rule, key: a.key, ip: a.ip, user: a.user, host: a.host,
      firstSeen: a.firstSeen, lastSeen: a.lastSeen, hits: a.hits, count: a.count, detail: a.detail, evidence: a.evidence,
    });
  }
  for (const b of blocks) lines.push({ type: 'block', ip: b.ip, until: b.until, reason: b.reason });
  for (const l of locks) lines.push({ type: 'lock', user: l.user, until: l.until, reason: l.reason });
  for (const s of attackers) {
    if (!s.alerts) continue;
    lines.push({ type: 'source', ip: s.ip, ...Object.fromEntries(SOURCE_NUMS.map((k) => [k, s[k]])), firstSeen: s.firstSeen, lastSeen: s.lastSeen, blockedUntil: s.blockedUntil });
  }
  return lines.map((l) => JSON.stringify(drop(l))).join('\n') + '\n';
}

// Is this text a case file? Only the first line is looked at, so a big log is not parsed twice.
export function isCaseFile(textIn) {
  const first = String(textIn ?? '').replace(/^﻿/, '').split('\n', 1)[0].trim();
  if (!first.startsWith('{') || first.length > CASE_LIMITS.lineBytes) return false;
  try {
    const h = JSON.parse(first);
    return h?.type === 'case' && h.format === CASE_FORMAT;
  } catch { return false; }
}

// Returns null when the text is not a case file, so the caller can treat it as a log instead.
export function parseCaseFile(textIn) {
  if (!isCaseFile(textIn)) return null;
  const lines = String(textIn).replace(/^﻿/, '').split(/\r?\n/);
  const h = JSON.parse(lines[0]);
  const out = {
    meta: {
      version: count(h.version), tripline: text(h.tripline, 20), source: text(h.source, 300),
      savedAt: num(h.savedAt), events: count(h.events), endedAt: num(h.endedAt), stats: {},
    },
    alerts: [], blocks: [], locks: [], attackers: [], skipped: 0,
  };
  for (const k of STAT_KEYS) if (h.stats && Number.isSafeInteger(h.stats[k]) && h.stats[k] >= 0) out.meta.stats[k] = h.stats[k];
  if (out.meta.version > CASE_VERSION) out.newer = true;

  let records = 0;
  for (const line of lines.slice(1)) {
    if (!line.trim()) continue;
    if (++records > CASE_LIMITS.records || line.length > CASE_LIMITS.lineBytes) { out.skipped++; continue; }
    let r;
    try { r = JSON.parse(line); } catch { out.skipped++; continue; }
    const kept = r && typeof r === 'object' && !Array.isArray(r) ? readRecord(r, out) : false;
    if (!kept) out.skipped++;
  }
  return out;
}

function readRecord(r, out) {
  if (r.type === 'alert') {
    const rule = ruleName(r.rule);
    const firstSeen = num(r.firstSeen);
    if (!rule || firstSeen === undefined) return false;
    const fields = {};
    for (const [k, max] of Object.entries(ALERT_TEXT)) fields[k] = text(r[k], max);
    const lastSeen = num(r.lastSeen);
    out.alerts.push(drop({
      id: text(r.id, 16) || `A${String(out.alerts.length + 1).padStart(4, '0')}`,
      rule, ...RULES[rule], ...fields,
      firstSeen, lastSeen: lastSeen !== undefined && lastSeen >= firstSeen ? lastSeen : firstSeen,
      hits: Math.max(1, count(r.hits)), count: count(r.count) || undefined, updated: false,
    }));
    return true;
  }
  if (r.type === 'block') {
    const ip = text(r.ip, 64);
    if (!ip) return false;
    out.blocks.push(drop({ type: 'block', ip, until: num(r.until), reason: ruleName(r.reason) || 'unknown' }));
    return true;
  }
  if (r.type === 'lock') {
    const user = text(r.user, 128);
    if (!user) return false;
    out.locks.push(drop({ type: 'lock', user, until: num(r.until), reason: ruleName(r.reason) || 'unknown' }));
    return true;
  }
  if (r.type === 'source') {
    const ip = text(r.ip, 64);
    if (!ip) return false;
    out.attackers.push({
      ip, ...Object.fromEntries(SOURCE_NUMS.map((k) => [k, count(r[k])])),
      firstSeen: num(r.firstSeen) ?? null, lastSeen: num(r.lastSeen) ?? null, blockedUntil: num(r.blockedUntil) ?? null,
    });
    return true;
  }
  return false;
}

// The shape toMarkdown() expects, so a saved case gives the same incident report as the original replay.
// Like the live snapshot, it lists only blocks and locks still active when the log ended. The firewall export uses them all.
export function caseSnapshot(c) {
  const active = (x) => c.meta.endedAt === undefined || (x.until ?? Infinity) > c.meta.endedAt;
  return {
    stats: { ...c.meta.stats },
    attackers: c.attackers,
    alerts: c.alerts,
    blocked: c.blocks.filter(active).map(({ ip, until, reason }) => ({ ip, until, reason })),
    locked: c.locks.filter(active).map(({ user, until, reason }) => ({ user, until, reason })),
  };
}

// One line that says what a case is. The CLI prints it, and the dashboard shows it above an opened case.
export function caseHeading(c) {
  const when = c.meta.savedAt ? `, saved ${new Date(c.meta.savedAt).toISOString().slice(0, 16).replace('T', ' ')} UTC` : '';
  return `case file from ${c.meta.source || 'an unnamed log'}${when}: ${c.meta.events} events, ${c.alerts.length} alert(s)`;
}

// The dashboard reads a file the visitor picked, so it gets one call that never throws:
// either everything it needs to show the case, or a plain sentence saying why it cannot.
export const CASE_OPEN_MAX_CHARS = 20 * 1024 * 1024;
export function openCase(textIn, name = 'This file') {
  const label = String(name).slice(0, 120);
  const t = String(textIn ?? '');
  if (t.length > CASE_OPEN_MAX_CHARS) return { ok: false, error: `${label} is larger than 20 MB, which is too big for a case file.` };
  const c = parseCaseFile(t);
  if (!c) return { ok: false, error: `${label} is not a Tripline case file. Make one with "replay <log> --save case.jsonl", or with "Save case file" on this page.` };
  const notes = [];
  if (c.newer) notes.push(`It was saved by a newer Tripline (case format ${c.meta.version}), so some details may be missing.`);
  if (c.skipped) notes.push(`Skipped ${c.skipped} line(s) that are not valid case records.`);
  return { ok: true, case: c, snapshot: caseSnapshot(c), blocks: c.blocks, heading: caseHeading(c), notes };
}

// The dashboard's "Save case file": the same format as replay --save, built from a live or demo snapshot.
// A snapshot only holds blocks and locks that are still active, so those are the ones saved.
export function snapshotToCaseFile(snap, meta = {}) {
  return toCaseFile({
    alerts: snap.alerts || [], blocks: snap.blocked || [], locks: snap.locked || [], attackers: snap.attackers || [],
  }, { ...meta, stats: snap.stats, events: meta.events ?? snap.stats?.events });
}
