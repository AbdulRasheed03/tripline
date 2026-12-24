// Windows Security log support.
// Turns logon events into the same Tripline events the SSH parser makes, so every existing rule
// (brute force, spraying, distributed, low and slow, success after failures) works on RDP, SMB and
// console logons without a single new detection rule.
//
//   4625  An account failed to log on       -> { type: 'auth', ok: false }
//   4624  An account was successfully logged on -> { type: 'auth', ok: true }
//   4740  A user account was locked out    -> { type: 'lockout' }
//
// Domain controllers log the password check itself, not the logon, so three more IDs are read there:
//   4768  Kerberos TGT requested       Status 0x0 -> success, 0x6 (no such account) or 0x12 (account disabled or locked) -> failure
//   4771  Kerberos pre-auth failed     Status 0x18 (wrong password) or 0x12 -> failure
//   4776  NTLM credential validation   Status 0x0 -> success, 0xC000006A, 0xC0000064, 0xC0000234, 0xC0000072 -> failure
// Other status codes (clock skew 0x25, expired password 0x17, and so on) are a broken client, not a guess, so they are skipped.
//
// Two Kerberos events become { type: 'ticket' } instead, because they are about stealing a ticket to crack offline:
//   4769  Service ticket granted with RC4 or DES   -> { kind: 'tgs' }   (Kerberoasting, T1558.003)
//   4768  TGT granted with PreAuthType 0           -> { kind: 'as' }    (AS-REP roasting, T1558.004)
// Two more kinds are what an intruder does after getting in, and become { type: 'admin' }:
//   1102  The audit log was cleared                       -> { kind: 'log-cleared' }  (T1070.001)
//   4728, 4732, 4756  A member was added to a global, local or universal security group
//                                                         -> { kind: 'group-add' }    (T1098.007)
//   104   The System log (or another log) was cleared     -> { kind: 'log-cleared', log: 'System' }  (T1070.001)
//   4720  A user account was created                      -> { kind: 'account-created' } (T1136)
//   4697, 7045  A service was installed (Security log, System log)
//                                                         -> { kind: 'service-installed' } (T1543.003, T1569.002)
//   4698  A scheduled task was created                    -> { kind: 'task-created' }  (T1053.005)
//   4699  A scheduled task was deleted                    -> { kind: 'task-deleted' }  (T1070.009 when it follows its 4698 within minutes)
//   4702  A scheduled task was updated                    -> { kind: 'task-changed' }  (T1053.005 when it now runs a command or a new program)
//   4624  with LogonType 9, logon process seclogo and package Negotiate (alternate credentials)
//                                                         -> { kind: 'alt-credentials' }  (T1550.002 hint: mimikatz sekurlsa::pth, but also runas /netonly)
//   4648  A logon was attempted using explicit credentials -> { kind: 'explicit-credentials' }  (who typed whose password, and against which server)
// Only privileged groups count (Administrators, Domain Admins, Backup Operators and so on). They are matched by SID,
// which is the same in every language, with the English name as a fallback. Adding someone to "Finance" is not an alert.
// 4698 carries the whole task definition as XML (TaskContent), and 4702 the new one (TaskContentNew). Only what it runs (<Exec><Command> and <Arguments>),
// who it runs as and whether it is hidden are kept. A task with no <Exec> (a COM handler) keeps an empty command.
// 7045 does not name the account that installed the service, only its SID in <Security UserID=...>. 4697 does,
// when "Audit Security System Extension" is on, so a break-in link needs 4697.
// A 4768 without pre-authentication is not a login: whoever asked never proved they knew the password.
// AES tickets, computer accounts (FS01$), krbtgt renewals and failed requests are dropped, because a busy
// domain controller writes thousands of those an hour and none of them can be cracked cheaply.
// 4776 carries no address, only the computer name the client sent. That name becomes the source, prefixed
// with "host:" so it can never be mistaken for an address (firewall export skips it).
//
// Two export formats are read:
//   XML:  Get-WinEvent ... | ForEach-Object { $_.ToXml() }, wevtutil qe Security /f:xml,
//         or Event Viewer "Save All Events As..." XML. Fields are named (<Data Name='IpAddress'>).
//   JSON: Get-WinEvent ... | Select-Object TimeCreated, Id, Properties | ConvertTo-Json
//         Fields are positional (Properties[19].Value is the address in a 4625).
// Pure functions, no I/O.

export const WINDOWS_EVENT_IDS = [104, 1102, 4624, 4625, 4697, 4720, 4728, 4732, 4740, 4756, 4768, 4769, 4771, 4776, 7045, 4698, 4699, 4702, 4648];
const GROUP_ADD_IDS = new Set([4728, 4732, 4756]);
const ADMIN_IDS = new Set([104, 1102, 4697, 4698, 4699, 4702, 4720, 7045, ...GROUP_ADD_IDS]);

// Positions of the fields we need inside Properties, per event ID (from the event schema).
const POSITION = {
  4625: { TargetUserName: 5, TargetDomainName: 6, SubStatus: 9, LogonType: 10, WorkstationName: 13, IpAddress: 19 },
  4624: { TargetUserSid: 4, TargetUserName: 5, TargetDomainName: 6, LogonType: 8, LogonProcessName: 9, AuthenticationPackageName: 10, WorkstationName: 11, IpAddress: 18, TargetOutboundUserName: 22 },
  4648: { SubjectUserSid: 0, SubjectUserName: 1, SubjectDomainName: 2, TargetUserName: 5, TargetDomainName: 6, TargetServerName: 8 },
  4740: { TargetUserName: 0, TargetDomainName: 1 },
  4768: { TargetUserName: 0, TargetDomainName: 1, Status: 6, TicketEncryptionType: 7, PreAuthType: 8, IpAddress: 9 },
  4769: { TargetUserName: 0, ServiceName: 2, TicketEncryptionType: 5, IpAddress: 6, Status: 8 },
  4771: { TargetUserName: 0, Status: 4, IpAddress: 6 },
  4776: { TargetUserName: 1, Workstation: 2, Status: 3 },
  1102: { SubjectUserSid: 0, SubjectUserName: 1, SubjectDomainName: 2 },
  104: { SubjectUserName: 0, SubjectDomainName: 1, Channel: 2 },
  4720: { TargetUserName: 0, TargetDomainName: 1, TargetSid: 2, SubjectUserSid: 3, SubjectUserName: 4, SubjectDomainName: 5 },
  4697: { SubjectUserSid: 0, SubjectUserName: 1, SubjectDomainName: 2, ServiceName: 4, ServiceFileName: 5, ServiceAccount: 8 },
  7045: { ServiceName: 0, ImagePath: 1, AccountName: 4 },
  4698: { SubjectUserSid: 0, SubjectUserName: 1, SubjectDomainName: 2, TaskName: 4, TaskContent: 5 },
  4699: { SubjectUserSid: 0, SubjectUserName: 1, SubjectDomainName: 2, TaskName: 4 },
  4702: { SubjectUserSid: 0, SubjectUserName: 1, SubjectDomainName: 2, TaskName: 4, TaskContentNew: 5 },
};
const GROUP_POSITION = { MemberName: 0, MemberSid: 1, TargetUserName: 2, TargetDomainName: 3, TargetSid: 4, SubjectUserSid: 5, SubjectUserName: 6, SubjectDomainName: 7 };
for (const id of GROUP_ADD_IDS) POSITION[id] = GROUP_POSITION;

// Groups whose members can take over the computer or the domain.
// Built-in: Administrators, Account Operators, Server Operators, Print Operators, Backup Operators.
const PRIVILEGED_SIDS = new Set(['S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551']);
// Domain: Domain Admins (512), Schema Admins (518), Enterprise Admins (519), Group Policy Creator Owners (520), Key Admins (526), Enterprise Key Admins (527).
const PRIVILEGED_DOMAIN_RID = /^S-1-5-21-\d+-\d+-\d+-(512|518|519|520|526|527)$/i;
// DnsAdmins has no fixed RID, so it is matched by name. So is every other group when the export lost the SID.
const PRIVILEGED_NAMES = /^(administrators|domain admins|enterprise admins|schema admins|account operators|server operators|print operators|backup operators|group policy creator owners|key admins|enterprise key admins|dnsadmins)$/i;

export function isPrivilegedGroup(name, sid) {
  const s = String(sid ?? '').trim().toUpperCase();
  return PRIVILEGED_SIDS.has(s) || PRIVILEGED_DOMAIN_RID.test(s) || PRIVILEGED_NAMES.test(String(name ?? '').trim());
}

// "CN=Lee\, J,OU=Staff,DC=corp,DC=example" -> "lee, j". Local groups log "-" as the name, so the SID is used instead.
function memberName(dn, sid) {
  const text = String(dn ?? '').trim();
  const cn = /^CN=((?:\\.|[^,])*)/i.exec(text);
  const name = cn ? cn[1].replace(/\\(.)/g, '$1').trim() : text === '-' ? '' : text;
  if (name) return name.toLowerCase().slice(0, 128);
  const s = String(sid ?? '').trim();
  return s && s !== '-' ? s.slice(0, 128) : '';
}

// Kerberos result codes (RFC 4120) and NTLM NTSTATUS codes that mean "someone tried a password or a name".
const KDC_OK = 0x0;
const KDC_UNKNOWN_PRINCIPAL = 0x6;
const KDC_REVOKED = 0x12; // disabled, locked out or outside logon hours
const KDC_PREAUTH_FAILED = 0x18; // wrong password
const NTLM_OK = 0x0;
// Ticket encryption types (RFC 3961 / 4757). Only these can be cracked fast enough to matter; AES (0x11, 0x12) cannot.
const WEAK_CIPHERS = new Map([[0x1, 'DES'], [0x3, 'DES'], [0x17, 'RC4'], [0x18, 'RC4']]);
const NTLM_FAIL = new Map([[0xc000006a, true], [0xc0000064, false], [0xc0000234, true], [0xc0000072, true]]); // status -> account exists

const NO_SUCH_USER = 0xc0000064;
// Logon types that are the machine talking to itself: 0 system, 4 batch (scheduled task), 5 service.
const NOISE_LOGON_TYPES = new Set([0, 4, 5]);
const SERVICE_SIDS = new Set(['S-1-5-18', 'S-1-5-19', 'S-1-5-20']); // SYSTEM, LOCAL SERVICE, NETWORK SERVICE
// Logon type 9 (NewCredentials) through the Secondary Logon service ("seclogo") with the Negotiate package. This is what
// mimikatz sekurlsa::pth leaves behind when it starts a process with a stolen NTLM hash, and also what runas /netonly does.
const ALT_LOGON_TYPE = 9;
const ALT_LOGON_PROCESS = /^\s*seclogo\s*$/i;
const ALT_LOGON_PACKAGE = /^\s*negotiate\s*$/i;
const VIRTUAL_DOMAINS = /^(window manager|font driver host|nt authority|nt service)$/i;

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
const unxml = (s) => String(s).replace(/&(amp|lt|gt|quot|apos);/g, (_, n) => ENTITIES[n]);

function toNumber(v) {
  if (typeof v === 'number') return v;
  const s = String(v ?? '').trim();
  if (/^0x[0-9a-f]+$/i.test(s)) return parseInt(s, 16);
  return /^\d+$/.test(s) ? Number(s) : NaN;
}

function toTs(v) {
  if (v == null) return NaN;
  if (typeof v === 'number') return v;
  if (typeof v === 'object') return toTs(v.value ?? v.DateTime);
  const ms = /\/Date\((-?\d+)(?:[+-]\d{4})?\)\//.exec(v); // Windows PowerShell 5.1 writes "\/Date(1764000000000)\/"
  return ms ? Number(ms[1]) : Date.parse(v);
}

// "-" and empty mean "no address". Strip the IPv4-mapped prefix so ::ffff:203.0.113.5 and 203.0.113.5 are one source.
function cleanIp(v) {
  const s = String(v ?? '').trim();
  if (!s || s === '-') return null;
  return s.replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i, '$1');
}

// Map one event (id, time, named fields) to a Tripline event, or null if it is not one we use.
export function fromWindowsFields(id, ts, f) {
  id = Number(id);
  if (!WINDOWS_EVENT_IDS.includes(id) || !Number.isFinite(ts)) return null;
  // Windows account names are case-insensitive: ADMINISTRATOR and administrator are the same target.
  const user = String(f.TargetUserName ?? '').trim().toLowerCase();
  const clean = user === '-' ? '' : user;

  if (ADMIN_IDS.has(id)) return fromAdminChange(id, ts, f);
  if (id === 4648) return fromExplicitCredentials(ts, f);

  if (id === 4740) {
    if (!clean) return null;
    return { type: 'lockout', ts, user: clean, host: String(f.TargetDomainName ?? '').trim().slice(0, 64), source: 'windows' };
  }

  if (id === 4768 || id === 4769 || id === 4771 || id === 4776) return fromDomainController(id, ts, clean, f);

  const logonType = toNumber(f.LogonType);
  const ip = cleanIp(f.IpAddress) || 'local';
  if (id === 4625) {
    return { type: 'auth', ts, ip, user: clean, ok: false, knownUser: toNumber(f.SubStatus) !== NO_SUCH_USER, logonType, source: 'windows' };
  }
  // 4624: drop the thousands of logons Windows makes for itself, so only people (or attackers) remain.
  if (NOISE_LOGON_TYPES.has(logonType)) return null;
  if (!clean || clean.endsWith('$') || clean === 'anonymous logon') return null;
  if (SERVICE_SIDS.has(String(f.TargetUserSid ?? '').trim()) || VIRTUAL_DOMAINS.test(String(f.TargetDomainName ?? '').trim())) return null;
  // Alternate credentials: type 9 through the Secondary Logon service. Not somebody logging on to this computer, so it is
  // not a login. The account named is the one that asked for it (who ran the tool), never the account whose hash was used.
  if (logonType === ALT_LOGON_TYPE && ALT_LOGON_PROCESS.test(String(f.LogonProcessName ?? '')) && ALT_LOGON_PACKAGE.test(String(f.AuthenticationPackageName ?? ''))) {
    // "Network Account Name" (4624 version 2): whose credentials will be used on the network. Older Windows leaves it out.
    const account = accountName(f.TargetOutboundUserName);
    return { type: 'admin', ts, eventId: 4624, kind: 'alt-credentials', actor: clean.slice(0, 128), ...(account ? { account } : {}), host: String(f.Computer ?? '').trim().slice(0, 64), source: 'windows' };
  }
  return { type: 'auth', ts, ip, user: clean, ok: true, knownUser: true, logonType, source: 'windows' };
}

// Lower case, without the realm of a UPN (jsmith@corp.example), and "" for the "-" Windows writes when there is none.
function accountName(v) {
  const s = String(v ?? '').trim().toLowerCase().split('@')[0].slice(0, 128);
  return s === '-' ? '' : s;
}

// 4648 is routine: Windows writes it for itself at every interactive logon and scheduled task. Only a person (or a
// program running as one) using a different person's account is kept.
function fromExplicitCredentials(ts, f) {
  const actor = accountName(f.SubjectUserName);
  const account = accountName(f.TargetUserName);
  const actorDomain = String(f.SubjectDomainName ?? '').trim();
  const domain = String(f.TargetDomainName ?? '').trim();
  const builtIn = (name, dom) => !name || name.endsWith('$') || name === 'system' || name === 'local service' || name === 'network service' || name === 'anonymous logon' || VIRTUAL_DOMAINS.test(dom);
  if (builtIn(actor, actorDomain) || builtIn(account, domain) || SERVICE_SIDS.has(String(f.SubjectUserSid ?? '').trim())) return null;
  // Typing your own password again is not news. The same name in another domain is another account.
  if (actor === account && (!domain || !actorDomain || domain.toLowerCase() === actorDomain.toLowerCase())) return null;
  const server = String(f.TargetServerName ?? '').trim().slice(0, 64);
  return {
    type: 'admin', ts, eventId: 4648, kind: 'explicit-credentials', actor, account,
    server: server === '-' || /^localhost$/i.test(server) ? '' : server,
    host: String(f.Computer ?? '').trim().slice(0, 64), source: 'windows',
  };
}

// Who did it (the Subject) and on which computer. There is no address: the computer writes these about itself.
function fromAdminChange(id, ts, f) {
  const actor = String(f.SubjectUserName ?? '').trim().toLowerCase();
  const base = { type: 'admin', ts, eventId: id, actor: actor === '-' ? '' : actor.slice(0, 128), host: String(f.Computer ?? '').trim().slice(0, 64), source: 'windows' };
  if (id === 1102) return { ...base, kind: 'log-cleared', log: 'Security' };
  if (id === 104) {
    // Other programs also write event 104 to the System log. The Eventlog service's own 104 always names the log it cleared.
    const log = String(f.Channel ?? '').trim().replace(/[^\w\- /]/g, '').slice(0, 64);
    return log ? { ...base, kind: 'log-cleared', log } : null;
  }
  if (id === 4720) {
    const user = String(f.TargetUserName ?? '').trim().toLowerCase().slice(0, 128);
    if (!user || user === '-' || user.endsWith('$')) return null; // a computer account is not a person's login
    // Local group changes (4732) name the member by SID only, so keep it to put the name back later.
    const sid = String(f.TargetSid ?? '').trim();
    return { ...base, kind: 'account-created', user, ...(/^S-1-[\d-]{1,120}$/i.test(sid) ? { sid: sid.toUpperCase() } : {}) };
  }
  if (id === 4697 || id === 7045) {
    const service = String(f.ServiceName ?? '').trim().slice(0, 128);
    const imagePath = String(f.ImagePath ?? f.ServiceFileName ?? '').trim().slice(0, 1024);
    if (!service || !imagePath) return null;
    const account = String(f.AccountName ?? f.ServiceAccount ?? '').trim().slice(0, 128);
    return { ...base, kind: 'service-installed', service, imagePath, account };
  }
  if (id === 4698) {
    const task = String(f.TaskName ?? '').trim().slice(0, 256);
    if (!task || task === '-') return null;
    return { ...base, kind: 'task-created', task, ...taskAction(f.TaskContent) };
  }
  if (id === 4699) {
    // Only the name matters: the engine matches it to the 4698 that made the task. The definition it carries is not read.
    const task = String(f.TaskName ?? '').trim().slice(0, 256);
    return task && task !== '-' ? { ...base, kind: 'task-deleted', task } : null;
  }
  if (id === 4702) {
    // Only the new definition is logged. The engine compares it with what the task ran before, when it saw that.
    const task = String(f.TaskName ?? '').trim().slice(0, 256);
    if (!task || task === '-') return null;
    return { ...base, kind: 'task-changed', task, ...taskAction(f.TaskContentNew) };
  }
  const group = String(f.TargetUserName ?? '').trim();
  const groupSid = String(f.TargetSid ?? '').trim();
  if (!isPrivilegedGroup(group, groupSid)) return null;
  const member = memberName(f.MemberName, f.MemberSid);
  if (!member) return null;
  return { ...base, kind: 'group-add', group: (group || groupSid).slice(0, 64), member };
}

// What a task runs, read from its XML definition. The definition is attacker text: it is only searched, never parsed as
// markup, and every value is cut to size. Several <Exec> actions are joined with " ; " so each one gets checked.
const SYSTEM_PRINCIPAL = /^(s-1-5-18|system|nt authority\\system|localsystem)$/i;
export function taskAction(xml) {
  const s = String(xml ?? '').slice(0, 32768);
  const runs = [];
  for (const m of s.matchAll(/<Exec\b[^>]*>([\s\S]*?)<\/Exec>/gi)) {
    const command = /<Command>([^<]*)<\/Command>/i.exec(m[1]);
    const args = /<Arguments>([^<]*)<\/Arguments>/i.exec(m[1]);
    const line = [command?.[1], args?.[1]].map((v) => unxml(v ?? '').trim()).filter(Boolean).join(' ');
    if (line) runs.push(line);
    if (runs.length >= 4) break;
  }
  const runAs = unxml(/<UserId>([^<]*)<\/UserId>/i.exec(s)?.[1] ?? '').trim().slice(0, 128);
  return {
    command: runs.join(' ; ').slice(0, 1024),
    runAs: SYSTEM_PRINCIPAL.test(runAs) ? 'SYSTEM' : runAs,
    hidden: /<Hidden>\s*true\s*<\/Hidden>/i.test(s),
    com: !runs.length && /<ComHandler\b/i.test(s),
  };
}

function fromDomainController(id, ts, user, f) {
  if (id === 4769) user = user.split('@')[0]; // 4769 names the requester with its realm: alice@CORP.EXAMPLE
  // Computer accounts (WS01$) fail pre-auth whenever their password drifts out of sync. That is not an attack.
  if (!user || user.endsWith('$') || user === 'krbtgt') return null;
  const status = toNumber(f.Status);
  if (id === 4776) {
    const name = String(f.Workstation ?? '').trim().replace(/^\\+/, '').toUpperCase().slice(0, 64);
    const ip = name && name !== '-' ? `host:${name}` : 'host:unknown';
    if (status === NTLM_OK) return { type: 'auth', ts, ip, user, ok: true, knownUser: true, protocol: 'ntlm', source: 'windows' };
    if (!NTLM_FAIL.has(status)) return null;
    return { type: 'auth', ts, ip, user, ok: false, knownUser: NTLM_FAIL.get(status), protocol: 'ntlm', source: 'windows' };
  }
  const ip = cleanIp(f.IpAddress) || 'local';
  const cipher = toNumber(f.TicketEncryptionType);
  const ticket = { type: 'ticket', ts, ip, protocol: 'kerberos', source: 'windows' };
  if (id === 4769) {
    // TargetUserName is the account asking (alice@CORP.EXAMPLE). ServiceName is the account whose password the ticket is encrypted with.
    const service = String(f.ServiceName ?? '').trim().toLowerCase().slice(0, 128);
    if (status !== KDC_OK || !WEAK_CIPHERS.has(cipher)) return null;
    if (!service || service.endsWith('$') || service === 'krbtgt' || service.startsWith('krbtgt/')) return null;
    return { ...ticket, kind: 'tgs', user, service, encryption: WEAK_CIPHERS.get(cipher) };
  }
  // PreAuthType 0 with a ticket issued: the account has "Do not require Kerberos preauthentication" set, and anyone can ask for it.
  if (id === 4768 && status === KDC_OK && toNumber(f.PreAuthType) === 0) {
    return { ...ticket, kind: 'as', user, encryption: WEAK_CIPHERS.get(cipher) || (cipher === 0x11 || cipher === 0x12 ? 'AES' : 'unknown') };
  }
  const base = { type: 'auth', ts, ip, user, protocol: 'kerberos', source: 'windows' };
  if (id === 4768 && status === KDC_OK) return { ...base, ok: true, knownUser: true };
  if (id === 4768 && status === KDC_UNKNOWN_PRINCIPAL) return { ...base, ok: false, knownUser: false };
  if (status === KDC_REVOKED || (id === 4771 && status === KDC_PREAUTH_FAILED)) return { ...base, ok: false, knownUser: true };
  return null;
}

// One <Event>...</Event> element as XML text.
export function parseWindowsXmlEvent(xml) {
  const id = /<EventID[^>]*>\s*(\d+)\s*<\/EventID>/.exec(xml);
  if (!id) return null;
  const time = /<TimeCreated\s+SystemTime\s*=\s*['"]([^'"]+)['"]/.exec(xml);
  const fields = {};
  for (const m of xml.matchAll(/<Data\s+Name\s*=\s*['"](\w+)['"]\s*(?:\/>|>([^<]*)<\/Data>)/g)) fields[m[1]] = unxml(m[2] ?? '');
  // 1102 keeps its fields in <UserData><LogFileCleared><SubjectUserName>...</SubjectUserName>, not in <Data Name=...>.
  const userData = /<UserData>([\s\S]*?)<\/UserData>/.exec(xml);
  // 104 adds <Channel>System</Channel>, the log that was cleared.
  if (userData) for (const m of userData[1].matchAll(/<(Subject\w+|Channel)>([^<]*)<\/\1>/g)) fields[m[1]] ??= unxml(m[2]);
  const computer = /<Computer>([^<]*)<\/Computer>/.exec(xml);
  if (computer) fields.Computer = unxml(computer[1]);
  return fromWindowsFields(id[1], toTs(time?.[1]), fields);
}

// One object from Get-WinEvent | Select-Object TimeCreated, Id, Properties | ConvertTo-Json.
export function parseWindowsJsonEvent(o) {
  if (!o || typeof o !== 'object' || !('Id' in o)) return null;
  const pos = POSITION[Number(o.Id)];
  if (!pos || !Array.isArray(o.Properties)) return null;
  const fields = {};
  for (const [name, i] of Object.entries(pos)) {
    const p = o.Properties[i];
    const v = p && typeof p === 'object' ? p.Value : p;
    fields[name] = v && typeof v === 'object' ? v.Value ?? '' : v; // a SID may serialize as { Value: 'S-1-5-18', ... }
  }
  if (typeof o.MachineName === 'string') fields.Computer = o.MachineName; // there when MachineName was selected too
  return fromWindowsFields(o.Id, toTs(o.TimeCreated), fields);
}

// A whole exported file. Returns an array of events, or null when the text is not a Windows export.
export function parseWindowsDocument(text) {
  const s = String(text).replace(/^﻿/, '').trim();
  if (/<Event[\s>]/.test(s) && /<EventID/.test(s)) {
    return [...s.matchAll(/<Event[\s>][\s\S]*?<\/Event>/g)].map((m) => parseWindowsXmlEvent(m[0])).filter(Boolean);
  }
  if (s.startsWith('[') || s.startsWith('{')) {
    let data;
    try { data = JSON.parse(s); } catch { return null; }
    const list = Array.isArray(data) ? data : [data];
    if (!list.length || !list.every((o) => o && typeof o === 'object' && 'Id' in o)) return null;
    return list.map(parseWindowsJsonEvent).filter(Boolean);
  }
  return null;
}

// True when the export used plain ConvertTo-Json without Select-Object, which turns every field into a type name.
export function looksLikeFlattenedWinEvent(text) {
  return /System\.Diagnostics\.Eventing\.Reader\.EventProperty/.test(String(text));
}
