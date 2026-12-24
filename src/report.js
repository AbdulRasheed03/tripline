// Incident report in Markdown, ready to paste into a ticket (Jira, ServiceNow, GitHub issue).
// Pure function of a detector snapshot, so the CLI, the server and the browser demo all produce the same report.
// Everything that came from an attacker is neutralised: no backticks, pipes or newlines, and always inside a code span,
// so a hostile username or URL cannot inject links, images or fake sections into the ticket.

import { SEVERITY_RANK, fmtSpan, VERSION } from './engine.js';

const safe = (v, max = 160) => {
  const s = String(v ?? '').replace(/[`|\r\n\t]/g, ' ').replace(/\s+/g, ' ').trim();
  return s.length > max ? s.slice(0, max) + '...' : s;
};
const code = (v, max) => '`' + (safe(v, max) || '-') + '`';
const iso = (ts) => (ts ? new Date(ts).toISOString().replace('.000Z', 'Z') : '-');
// A Windows lockout names the caller computer, not an address.
const source = (a) => a.ip || (a.host ? `host ${a.host}` : '');
const mitreLink = (id) => (id ? `[${id}](https://attack.mitre.org/techniques/${id.replace('.', '/')}/)` : '-');

// The kill chain order ATT&CK uses, so a summary reads "Credential Access, then Initial Access, then Persistence".
const TACTIC_ORDER = ['Reconnaissance', 'Discovery', 'Credential Access', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Defense Evasion', 'Lateral Movement', 'Collection', 'Exfiltration', 'Impact'];
const TIMELINE_STEPS_MAX = 200;

// One timeline per attacking address: its alerts in the order they started, with the time since its first alert.
// Windows alerts that follow a break-in carry the attacker's address (engine.js links them), so the failed logins
// and the changes made on the computer afterwards land in the same story. Alerts with no address (a service made by
// an unknown account) belong to no attacker and are left out. Pure, so the report and the dashboard agree.
// Sorted worst severity first, then by who started first. `blocked` is the snapshot's list of active blocks.
export function attackerTimelines(alerts, { blocked = [] } = {}) {
  const until = new Map(blocked.filter((b) => b && b.ip).map((b) => [String(b.ip), b.until]));
  const groups = new Map();
  for (const a of alerts || []) {
    if (!a || !a.ip || !Number.isFinite(a.firstSeen)) continue;
    const ip = String(a.ip);
    if (!groups.has(ip)) groups.set(ip, []);
    groups.get(ip).push(a);
  }
  const out = [];
  for (const [ip, list] of groups) {
    list.sort((x, y) => x.firstSeen - y.firstSeen || String(x.id).localeCompare(String(y.id)));
    const first = list[0].firstSeen;
    const last = Math.max(...list.map((a) => (Number.isFinite(a.lastSeen) ? a.lastSeen : a.firstSeen)));
    const worst = list.reduce((w, a) => ((SEVERITY_RANK[a.severity] ?? -1) > (SEVERITY_RANK[w] ?? -1) ? a.severity : w), 'low');
    const tactics = [...new Set(list.map((a) => a.tactic).filter(Boolean))]
      .sort((x, y) => (TACTIC_ORDER.indexOf(x) + 1 || 99) - (TACTIC_ORDER.indexOf(y) + 1 || 99));
    const hosts = [...new Set(list.map((a) => a.host).filter(Boolean))];
    const steps = list.slice(0, TIMELINE_STEPS_MAX).map((a) => ({
      id: a.id, ts: a.firstSeen, offset: fmtSpan(a.firstSeen - first), severity: a.severity, title: a.title,
      mitre: a.mitre, tactic: a.tactic, user: a.user, host: a.host, detail: a.detail, hits: a.hits,
    }));
    out.push({
      ip, first, last, span: fmtSpan(last - first), worst, tactics, hosts, steps,
      alerts: list.length, more: list.length - steps.length,
      brokeIn: list.some((a) => a.rule === 'compromise-suspected'),
      blockedUntil: until.get(ip) ?? null,
    });
  }
  return out.sort((x, y) => (SEVERITY_RANK[y.worst] ?? -1) - (SEVERITY_RANK[x.worst] ?? -1) || y.alerts - x.alerts || x.first - y.first);
}

// One plain sentence about a timeline, for the report and the dashboard.
// Host names come from logs, so the Markdown report leaves them out here ({ hosts: false }) and adds them in code spans.
export function timelineSummary(t, { hosts = true } = {}) {
  const n = `${t.alerts} alert${t.alerts === 1 ? '' : 's'}`;
  const over = t.alerts > 1 ? ` over ${t.span}` : '';
  const path = t.tactics.length ? ` Stages: ${t.tactics.join(', then ')}.` : '';
  const broke = t.brokeIn ? ' It logged in after guessing.' : '';
  const on = hosts && t.hosts.length ? ` Computers touched: ${t.hosts.slice(0, 5).join(', ')}${t.hosts.length > 5 ? ', ...' : ''}.` : '';
  return `${n}${over}, worst ${t.worst}.${path}${broke}${on}`;
}

export function toMarkdown(snapshot, meta = {}) {
  const alerts = [...(snapshot.alerts || [])].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.firstSeen - b.firstSeen);
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  alerts.forEach((a) => { if (a.severity in counts) counts[a.severity]++; });
  const worst = alerts[0]?.severity || 'none';
  const first = Math.min(...alerts.map((a) => a.firstSeen));
  const last = Math.max(...alerts.map((a) => a.lastSeen));
  const s = snapshot.stats || {};
  const L = [];

  L.push(`# Incident report: ${alerts.length ? `${alerts.length} alert(s), highest severity ${worst}` : 'no alerts'}`);
  L.push('');
  L.push(`Generated by Tripline ${VERSION} at ${iso(meta.generatedAt || Date.now())}${meta.source ? ` from ${code(meta.source, 120)}` : ''}.`);
  L.push('');
  L.push('## Summary');
  L.push('');
  L.push('| | |');
  L.push('|:--|:--|');
  L.push(`| Alerts | ${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, ${counts.low} low |`);
  if (alerts.length) L.push(`| Activity window | ${iso(first)} to ${iso(last)} (${fmtSpan(last - first)}) |`);
  if (s.auth || s.blockedAttempts) L.push(`| Login attempts | ${s.auth || 0} (${s.failures || 0} failed, ${s.successes || 0} succeeded, ${s.blockedAttempts || 0} turned away) |`);
  if (s.http) L.push(`| Web requests | ${s.http} |`);
  if (s.conns) L.push(`| Decoy connections | ${s.conns} |`);
  if (s.lockouts) L.push(`| Windows account lockouts | ${s.lockouts} |`);
  if (s.tickets) L.push(`| Crackable Kerberos tickets issued | ${s.tickets} |`);
  if (s.logClears) L.push(`| Event log cleared | ${s.logClears} time(s) |`);
  if (s.accountsCreated) L.push(`| User accounts created | ${s.accountsCreated} |`);
  if (s.servicesInstalled) L.push(`| Services installed | ${s.servicesInstalled} |`);
  if (s.tasksCreated) L.push(`| Scheduled tasks created | ${s.tasksCreated} |`);
  if (s.tasksChanged) L.push(`| Scheduled tasks changed | ${s.tasksChanged} |`);
  if (s.tasksDeleted) L.push(`| Scheduled tasks deleted | ${s.tasksDeleted} |`);
  if (s.altLogons) L.push(`| Logons with alternate credentials | ${s.altLogons} |`);
  if (s.explicitLogons) L.push(`| Explicit credential uses (another account) | ${s.explicitLogons} |`);
  if (s.groupAdds) L.push(`| Members added to privileged groups | ${s.groupAdds} |`);
  L.push(`| Sources involved | ${new Set(alerts.map((a) => a.ip).filter(Boolean)).size} |`);
  L.push('');

  if (counts.critical) {
    L.push('> **Act first:** at least one alert is critical. Disable the affected accounts or sessions before investigating further.');
    L.push('');
  }

  if (alerts.length) {
    L.push('## Alerts');
    L.push('');
    L.push('| # | Severity | Alert | Source | MITRE ATT&CK | First seen |');
    L.push('|:--|:--|:--|:--|:--|:--|');
    alerts.forEach((a, i) => L.push(`| ${i + 1} | ${a.severity} | ${safe(a.title)} | ${code(source(a), 45)} | ${mitreLink(a.mitre)} | ${iso(a.firstSeen)} |`));
    L.push('');
    alerts.forEach((a, i) => {
      L.push(`### ${i + 1}. ${safe(a.title)} (${a.severity})`);
      L.push('');
      L.push(`* **Source:** ${code(source(a), 45)}${a.user ? `, account ${code(a.user, 60)}` : ''}`);
      L.push(`* **Technique:** ${mitreLink(a.mitre)} (${a.tactic})`);
      L.push(`* **Seen:** ${iso(a.firstSeen)} to ${iso(a.lastSeen)}${a.hits > 1 ? `, matched ${a.hits} times` : ''}`);
      L.push(`* **What happened:** ${code(a.detail, 220)}`);
      if (a.evidence) L.push(`* **Evidence:** ${code(a.evidence, 220)}`);
      L.push(`* **Why it matters:** ${a.explain}`);
      L.push(`* **Recommended response:** ${a.respond}`);
      L.push('');
    });
  }

  // Only addresses with two or more alerts tell a story. One alert is already in the table above.
  const timelines = attackerTimelines(alerts, { blocked: snapshot.blocked }).filter((t) => t.alerts > 1);
  if (timelines.length) {
    L.push('## Attacker timelines');
    L.push('');
    L.push('Each address with more than one alert, in the order its alerts started. Windows changes made after a break-in are listed under the address that broke in.');
    L.push('');
    timelines.slice(0, 20).forEach((t) => {
      L.push(`### ${code(t.ip, 45)}`);
      L.push('');
      const on = t.hosts.length ? ` Computers touched: ${t.hosts.slice(0, 5).map((h) => code(h, 60)).join(', ')}${t.hosts.length > 5 ? ', ...' : ''}.` : '';
      L.push(`${timelineSummary(t, { hosts: false })}${on} First alert ${iso(t.first)}.`);
      L.push('');
      L.push('| After | Severity | Alert | Account | MITRE ATT&CK |');
      L.push('|:--|:--|:--|:--|:--|');
      t.steps.forEach((s) => L.push(`| +${s.offset} | ${s.severity} | ${safe(s.title)} | ${s.user ? code(s.user, 60) : '-'} | ${mitreLink(s.mitre)} |`));
      if (t.more) L.push(`| | | ${t.more} more alert(s) not shown | | |`);
      L.push('');
    });
    if (timelines.length > 20) { L.push(`${timelines.length - 20} more address(es) with several alerts are in the alerts table.`); L.push(''); }
  }

  const attackers = (snapshot.attackers || []).filter((a) => a.alerts > 0);
  if (attackers.length) {
    L.push('## Sources');
    L.push('');
    L.push('| Address | Attempts | Failed | Succeeded | Accounts | Alerts | Blocked until |');
    L.push('|:--|--:|--:|--:|--:|--:|:--|');
    attackers.forEach((a) => L.push(`| ${code(a.ip, 45)} | ${a.attempts} | ${a.failures} | ${a.successes} | ${a.users} | ${a.alerts} | ${a.blockedUntil ? iso(a.blockedUntil) : '-'} |`));
    L.push('');
  }

  if (snapshot.locked?.length) {
    L.push('## Locked accounts');
    L.push('');
    snapshot.locked.forEach((l) => L.push(`* ${code(l.user, 60)} until ${iso(l.until)} (${safe(l.reason)})`));
    L.push('');
  }

  L.push('## Indicators');
  L.push('');
  L.push('Addresses to block or hunt for in other logs:');
  L.push('');
  L.push('```');
  // Only values shaped like IPv4 or IPv6 addresses: a crafted log line must not be able to close the code fence.
  const ips = [...new Set(alerts.map((a) => a.ip).filter((ip) => /^[0-9a-f:.]{3,45}$/i.test(String(ip || ''))))];
  L.push(ips.length ? ips.join('\n') : '(none)');
  L.push('```');
  L.push('');
  return L.join('\n');
}

// One line for the dashboard's live feed. Pure, so it is tested without a browser.
// Returns the text and a kind: ok, fail, blk (turned away or locked), conn (decoy), http, ticket (Kerberos) or admin (log cleared, group change).
// The dashboard puts the text in with textContent, so attacker text is never parsed as HTML.
export function describeEvent(e) {
  const tag = e.source === 'ssh' || e.source === 'windows' ? `${e.source}${e.protocol ? ` ${e.protocol}` : ''} ` : '';
  if (e.type === 'conn') return { kind: 'conn', text: `${e.ip} touched decoy ${e.service || ''} port ${e.port}` };
  if (e.type === 'lockout') return { kind: 'blk', text: `Windows locked account ${e.user || '?'}${e.host ? ` (caller ${e.host})` : ''}` };
  if (e.type === 'admin') {
    const by = e.actor || '?';
    const on = e.host ? ` on ${e.host}` : '';
    if (e.kind === 'log-cleared') return { kind: 'admin', text: `Windows ${e.log || 'Security'} log cleared by ${by}${on}` };
    if (e.kind === 'account-created') return { kind: 'admin', text: `Windows ${by} created account ${e.user || '?'}${on}` };
    if (e.kind === 'service-installed') {
      const cmd = String(e.imagePath || '?');
      return { kind: 'admin', text: `Windows service ${e.service || '?'} installed${e.actor ? ` by ${e.actor}` : ''}${on}: ${cmd.length > 80 ? cmd.slice(0, 80) + '...' : cmd}` };
    }
    if (e.kind === 'task-created' || e.kind === 'task-changed') {
      const cmd = String(e.command || (e.com ? '(COM handler)' : '?'));
      const verb = e.kind === 'task-created' ? 'created' : 'changed';
      return { kind: 'admin', text: `Windows task ${e.task || '?'} ${verb} by ${by}${on}: ${cmd.length > 80 ? cmd.slice(0, 80) + '...' : cmd}` };
    }
    if (e.kind === 'task-deleted') return { kind: 'admin', text: `Windows task ${e.task || '?'} deleted by ${by}${on}` };
    if (e.kind === 'alt-credentials') return { kind: 'admin', text: `Windows ${by} started something with ${e.account ? `the credentials of ${e.account}` : 'alternate credentials'}${on}` };
    if (e.kind === 'explicit-credentials') return { kind: 'admin', text: `Windows ${by} used the credentials of ${e.account || '?'}${e.server ? ` against ${e.server}` : ''}${on}` };
    return { kind: 'admin', text: `Windows ${by} added ${e.member || '?'} to ${e.group || '?'}${on}` };
  }
  if (e.type === 'ticket') {
    const enc = e.encryption || '?';
    const ip = e.ip || '?';
    return e.kind === 'as'
      ? { kind: 'ticket', text: `${tag}${ip} got a ticket for ${e.user || '?'} without pre-authentication (${enc})` }
      : { kind: 'ticket', text: `${tag}${ip} ${e.user || '?'} got an ${enc} ticket for ${e.service || '?'}` };
  }
  if (e.type === 'http') {
    const path = String(e.path || '/');
    return { kind: 'http', text: `${e.ip} ${e.method || 'GET'} ${path.length > 80 ? path.slice(0, 80) + '...' : path} -> ${e.status ?? '?'}` };
  }
  const user = e.user || '?';
  if (e.blocked) return { kind: 'blk', text: `${tag}${e.ip} ${user} turned away (blocked)` };
  if (e.locked) return { kind: 'blk', text: `${tag}${e.ip} ${user} turned away (account locked)` };
  if (e.ok) return { kind: 'ok', text: `${tag}${e.ip} ${user} LOGIN OK` };
  return { kind: 'fail', text: `${tag}${e.ip} ${user} failed${e.injection ? ` [${e.injection}]` : ''}` };
}
