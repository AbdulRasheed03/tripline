// Tripline detection engine.
// Pure logic: events go in, alerts and response actions come out. No timers, no I/O, no Node APIs,
// so the exact same code runs in the live server, the log watcher, the browser demo and the tests.
// Time always comes from event.ts (milliseconds), which makes every rule replayable and testable.
//
// Event shapes:
//   { type: 'auth', ts, ip, user, ok, knownUser?, injection?, source? }
//   { type: 'conn', ts, ip, port, service? }
//   { type: 'http', ts, ip, method, path, status, ua?, referer? }  (web server access logs)
//   { type: 'lockout', ts, user, host? }                       (Windows event 4740: the OS locked an account)
//   { type: 'ticket', ts, ip, kind: 'tgs'|'as', user, service?, encryption }  (Kerberos 4769 RC4/DES, 4768 without pre-auth)
//   { type: 'admin', ts, kind: 'log-cleared'|'group-add', actor, host?, group?, member?, log?, eventId? }  (Windows 1102, 104, 4728/4732/4756)
//   { type: 'admin', ts, kind: 'account-created', actor, user, host? }                         (Windows 4720)
//   { type: 'admin', ts, kind: 'service-installed', actor, service, imagePath, account?, host? } (Windows 7045, 4697)
//   { type: 'admin', ts, kind: 'task-created', actor, task, command, runAs?, hidden?, com?, host? } (Windows 4698)
//   { type: 'admin', ts, kind: 'task-deleted', actor, task, host? }                            (Windows 4699)
//   { type: 'admin', ts, kind: 'task-changed', actor, task, command, runAs?, hidden?, com?, host? } (Windows 4702)
//   { type: 'admin', ts, kind: 'alt-credentials', actor, account?, host? }                     (Windows 4624, logon type 9 through seclogo)
//   { type: 'admin', ts, kind: 'explicit-credentials', actor, account, server?, host? }        (Windows 4648)
// Passwords are never part of an event. Callers only pass the *name* of an injection pattern if one was seen.

export const VERSION = '1.20.0';

export const DEFAULTS = {
  bruteForce: { failures: 8, windowMs: 60_000 },          // one IP, one account, fast
  spray: { users: 5, maxPerUser: 3, windowMs: 300_000 },  // one IP, many accounts, few tries each
  distributed: { failures: 12, ips: 4, windowMs: 300_000 }, // many IPs, one account
  slow: { failures: 20, windowMs: 3_600_000 },             // one IP, under the fast threshold, over an hour
  compromise: { failures: 5, windowMs: 600_000 },          // a success right after many failures
  scan: { ports: 4, windowMs: 60_000 },                    // one IP touching several decoy ports
  web: { notFound: 20, windowMs: 60_000 },                 // one IP collecting 404s: guessing paths
  webLogin: { posts: 10, windowMs: 60_000 },               // one IP posting to a login page again and again
  explicitSpray: { accounts: 5, windowMs: 300_000 },   // one signed-in user, many other accounts (4648)
  kerberoast: { services: 3, windowMs: 600_000 },          // one IP asking for RC4 tickets to several service accounts
  asrep: { windowMs: 3_600_000 },                          // how long one AS-REP roasting alert keeps collecting accounts
  persistence: { windowMs: 3_600_000 },                    // a log clear, new account, new service, new task or group change this soon after a suspected compromise is tied to it
  taskLifetime: { maxMs: 600_000 },                        // a scheduled task deleted this soon after it was created was only there to run something once
  autoBlock: true,
  blockMs: 300_000,
  lockMs: 300_000,
  cooldownMs: 60_000, // repeat hits of the same alert inside this time update it instead of creating a new one
};

export const RULES = {
  'brute-force': {
    title: 'Brute force against one account', severity: 'high', mitre: 'T1110.001', tactic: 'Credential Access',
    explain: 'One address is guessing passwords for the same account, fast. Real users mistype a few times, not dozens.',
    respond: 'Block the address, check whether any attempt succeeded, and make sure the account has MFA.',
  },
  'password-spray': {
    title: 'Password spraying across many accounts', severity: 'high', mitre: 'T1110.003', tactic: 'Credential Access',
    explain: 'One address is trying a few common passwords against many different accounts, staying under per-account lockout limits.',
    respond: 'Block the address, find every account it tried, and force a password reset on any that later logged in.',
  },
  'distributed-brute-force': {
    title: 'Distributed brute force on one account', severity: 'high', mitre: 'T1110', tactic: 'Credential Access',
    explain: 'Several addresses are guessing the same account. Blocking one address does not help, so the account is locked instead.',
    respond: 'Keep the temporary lock, contact the account owner, and look for the same addresses in other logs.',
  },
  'slow-brute-force': {
    title: 'Low and slow brute force', severity: 'medium', mitre: 'T1110.001', tactic: 'Credential Access',
    explain: 'Failures are spread out to stay under the per-minute threshold, but over an hour they add up.',
    respond: 'Treat it like a normal brute force. Slow attacks are deliberate, not accidents.',
  },
  'compromise-suspected': {
    title: 'Successful login after many failures', severity: 'critical', mitre: 'T1078', tactic: 'Initial Access',
    explain: 'An address that failed many times just logged in. The attacker probably found the password.',
    respond: 'Disable the session and the account now, reset the password, and review everything the account did.',
  },
  'login-injection': {
    title: 'Injection attempt in the login form', severity: 'high', mitre: 'T1190', tactic: 'Initial Access',
    explain: 'The username or password field contained SQL or script syntax. Someone is testing the form for a bypass.',
    respond: 'Block the address and confirm the login code uses parameterised queries and output encoding.',
  },
  'port-scan': {
    title: 'Port scan hit the decoy services', severity: 'medium', mitre: 'T1046', tactic: 'Discovery',
    explain: 'One address connected to several decoy ports that no real user has any reason to touch.',
    respond: 'Block the address and expect follow-up attacks on whatever real services it found.',
  },
  'web-scanner': {
    title: 'Vulnerability scanner hitting the web server', severity: 'medium', mitre: 'T1595.002', tactic: 'Reconnaissance',
    explain: 'The User-Agent belongs to an automated attack or scanning tool (for example sqlmap, Nikto or Nuclei). Someone is mapping weaknesses.',
    respond: 'Block the address and check what the scanner found: look for 200 responses to unusual paths in the same window.',
  },
  'web-dir-bruteforce': {
    title: 'Directory brute forcing', severity: 'medium', mitre: 'T1595.003', tactic: 'Reconnaissance',
    explain: 'One address is requesting many pages that do not exist. That is a wordlist tool guessing hidden admin panels, backups and APIs.',
    respond: 'Block the address and review any paths in the burst that returned 200, 301 or 403. Those are the ones it found.',
  },
  'web-login-bruteforce': {
    title: 'Brute force against a web login page', severity: 'high', mitre: 'T1110', tactic: 'Credential Access',
    explain: 'One address is submitting a login form over and over. A person who forgot their password tries a few times, not ten in a minute. Access logs do not show the username, so this could be one account or many (spraying or credential stuffing).',
    respond: 'Block the address and check the application log for the accounts it tried. Any 302 or 303 answer in the burst may be a login that worked, so look at that session first.',
  },
  'web-injection': {
    title: 'Injection or traversal attempt in a URL', severity: 'high', mitre: 'T1190', tactic: 'Initial Access',
    explain: 'The request path or query string contains SQL, script, template or path traversal syntax. Someone is trying to break the application.',
    respond: 'Block the address, then check the application log for the same request. A 200 or 500 response deserves a closer look.',
  },
  'web-rce-exploit': {
    title: 'Java remote code execution exploit (Log4Shell or Spring4Shell)', severity: 'critical', mitre: 'T1190', tactic: 'Initial Access',
    explain: 'The request carries a known exploit for a Java library bug: Log4Shell (CVE-2021-44228), a ${jndi:...} string that makes a vulnerable Log4j call out to the attacker\'s server, or Spring4Shell (CVE-2022-22965), a class.module.classLoader parameter that writes a web shell. Log4Shell hides anywhere that gets logged, such as the User-Agent or Referer, and is often disguised with ${lower:j} or ${::-j} tricks. The HTTP status says nothing about success: the attack works while the request is logged.',
    respond: 'Block the address. Check whether the server made any outbound LDAP, RMI or DNS connection to the callback host in the alert, and look for new .jsp files in the web root. Patch Log4j to 2.17.1 or later and Spring to 5.3.18 or later.',
  },
  'web-sensitive-probe': {
    title: 'Probe for secrets or admin files', severity: 'medium', mitre: 'T1083', tactic: 'Discovery',
    explain: 'The address asked for files that should never be public, such as .env, .git/config or database dumps. These leak passwords and keys when they exist.',
    respond: 'Make sure none of the probed files returned 200. If one did, rotate every secret it contained.',
  },
  'web-secret-exposed': {
    title: 'Secret or admin file was served', severity: 'critical', mitre: 'T1552.001', tactic: 'Credential Access',
    explain: 'A file that should never be public (such as .env or .git/config) was returned with a success status. Anything inside it is now in the attacker\'s hands.',
    respond: 'Remove the file from the web root now, rotate every password, key and token it contained, and check the logs for other addresses that fetched it.',
  },
  'web-shell-upload': {
    title: 'Script uploaded to the web server (possible web shell)', severity: 'critical', mitre: 'T1505.003', tactic: 'Persistence',
    explain: 'The web server accepted an HTTP PUT that wrote a server-side script (such as .php, .jsp or .aspx). Browsers never do this. It is how the Tomcat PUT bug (CVE-2017-12617) and badly set up WebDAV folders are turned into a web shell: a page that runs any command the attacker sends.',
    respond: 'Block the address and delete the file from the web root now. Check whether anyone requested it afterwards, turn off PUT (readonly=true on Tomcat, no WebDAV on public folders), and look for other new files written around the same time.',
  },
  'web-shell-upload-attempt': {
    title: 'Attempt to upload a script with PUT', severity: 'high', mitre: 'T1190', tactic: 'Initial Access',
    explain: 'Someone tried to write a server-side script to the web server with HTTP PUT, and the server refused it. Scanners and exploits for the Tomcat PUT bug (CVE-2017-12617) and open WebDAV folders do this to plant a web shell.',
    respond: 'Block the address and confirm PUT is turned off for every public path. The server said no this time, so check that no other request from the address got a 2xx answer.',
  },
  'web-shell-access': {
    title: 'Web shell used', severity: 'critical', mitre: 'T1505.003', tactic: 'Persistence',
    explain: 'A server-side script that should not exist answered with a success status: a script inside an upload or image folder, a file with a well-known web shell name (c99, r57, wso, b374k, cmd.jsp, tomcatwar.jsp), or a script that was uploaded with PUT earlier. Upload folders hold pictures and documents, not code, so a script there that runs is almost always a web shell planted through an upload form.',
    respond: 'Treat the web server as compromised. Take the file offline (keep a copy for evidence), block the address, and read every request to it: the query string often shows the commands that were run. Then find how it got there (upload form, plugin bug, PUT) and stop scripts from running in upload folders.',
  },
  'account-lockout': {
    title: 'Windows locked an account', severity: 'medium', mitre: 'T1110', tactic: 'Credential Access',
    explain: 'Windows locked the account after too many wrong passwords (event 4740). One lockout can be a user who forgot a changed password. Several, or one right after a burst of failures, is someone guessing.',
    respond: 'Check the caller computer and the failed logons (4625) just before it. Unlock only after you know who was guessing, or the attacker gets a fresh set of tries.',
  },
  'kerberoasting': {
    title: 'Kerberoasting: weak service tickets requested', severity: 'high', mitre: 'T1558.003', tactic: 'Credential Access',
    explain: 'One address asked the domain controller for RC4 or DES service tickets to several service accounts in a short time. Any domain user can do this, and each ticket can be cracked offline to recover that service account\'s password. Modern clients ask for AES.',
    respond: 'Block the address and treat the requesting account as compromised. Give every listed service account a long random password (or a gMSA), and turn off RC4 for them.',
  },
  'asrep-roasting': {
    title: 'AS-REP roasting: ticket issued without pre-authentication', severity: 'high', mitre: 'T1558.004', tactic: 'Credential Access',
    explain: 'The domain controller gave out a ticket for an account that has "Do not require Kerberos preauthentication" set. The asker never proved they knew the password, and part of the answer can be cracked offline.',
    respond: 'Block the address, turn pre-authentication back on for every listed account, and reset their passwords. If a legacy system needs it, give that account a long random password.',
  },
  'audit-log-cleared': {
    title: 'A Windows event log was cleared', severity: 'critical', mitre: 'T1070.001', tactic: 'Defense Evasion',
    explain: 'Someone wiped the Security log (event 1102) or the System log (event 104). Intruders do this to erase the record of what they did. Admins almost never need to, because the logs roll over on their own.',
    respond: 'Treat the computer as compromised. Find out who the account belongs to and whether they meant to do it. Pull the copy your log collector or SIEM already has, because the local history is gone.',
  },
  'privileged-group-add': {
    title: 'Account added to a privileged group', severity: 'high', mitre: 'T1098.007', tactic: 'Persistence',
    explain: 'An account was added to a group that controls the computer or the domain, such as Administrators or Domain Admins (event 4728, 4732 or 4756). Attackers do this to keep their access after a password reset. It is also a normal admin task, so check it against a change ticket.',
    respond: 'Ask the person who made the change whether it was planned. If nobody can explain it, remove the member, disable both accounts and look at everything they did since.',
  },
  'account-created': {
    title: 'New user account created', severity: 'medium', mitre: 'T1136', tactic: 'Persistence',
    explain: 'A new user account was created (event 4720). An intruder makes their own account so they can come back after the stolen password is changed. It is also everyday admin work, so check it against a joiner ticket.',
    respond: 'Ask who created it and why. If nobody can explain it, disable it, and check whether it was added to a privileged group or used to log in.',
  },
  'service-installed': {
    title: 'New service installed', severity: 'medium', mitre: 'T1543.003', tactic: 'Persistence',
    explain: 'A new Windows service was installed (event 7045 or 4697). Services start with the computer and usually run as SYSTEM, so attackers use them to keep access. Software installs and updates create them too.',
    respond: 'Check that the program path belongs to software someone meant to install. An unknown program, or one in a temporary or user folder, needs a closer look.',
  },
  'service-command-exec': {
    title: 'Service created to run a command (PsExec style)', severity: 'critical', mitre: 'T1569.002', tactic: 'Execution',
    explain: 'A new service runs a command line, not a normal program: a shell, encoded PowerShell, a script host, a file on an admin share, or the PsExec helper. This is how PsExec, Impacket and many attack tools run commands as SYSTEM on a computer they reached over the network (T1021.002). Real software almost never installs a service like this.',
    respond: 'Treat the computer as compromised. Find the account and address that logged on just before (4624 type 3), disable that account, and check every other computer it reached the same way.',
  },
  'task-created': {
    title: 'New scheduled task created', severity: 'medium', mitre: 'T1053.005', tactic: 'Persistence',
    explain: 'A new scheduled task was created (event 4698). Tasks can run a program at startup, at logon or every few minutes, often as SYSTEM, so attackers use them to come back. Software updaters and admins create them too.',
    respond: 'Check that the program belongs to software someone meant to install, and that the account that made it should be making tasks on this computer.',
  },
  'task-command-exec': {
    title: 'Scheduled task created to run a command (atexec style)', severity: 'critical', mitre: 'T1053.005', tactic: 'Execution',
    explain: 'A new scheduled task runs a command line, not a normal program: a shell one-liner that writes its output to a file, encoded or downloading PowerShell, a Windows tool attackers use to run code, a file on an admin share or a program in a temporary folder. Impacket atexec and many intruders run commands this way, because a task runs as SYSTEM and can be deleted a second later.',
    respond: 'Treat the computer as compromised. Look for event 4699 (task deleted) right after, find the account and address that logged on just before (4624 type 3), disable that account, and check every other computer it reached the same way.',
  },
  'task-short-lived': {
    title: 'Scheduled task deleted right after it was created', severity: 'high', mitre: 'T1070.009', tactic: 'Defense Evasion',
    explain: 'A scheduled task was deleted (event 4699) minutes or seconds after it was created (event 4698). Impacket atexec and many intruders make a task, let it run one command as SYSTEM, and delete it so nothing is left in Task Scheduler. Real software keeps its tasks. A few installers do make a one-time task, so check what it ran.',
    respond: 'Read the command in the evidence: it ran at least once. Find the account and address that logged on just before (4624 type 3), look for the output file it wrote (atexec leaves one in the Windows Temp folder), and check other computers for the same pattern.',
  },
  'task-changed-command': {
    title: 'Scheduled task changed to run a command', severity: 'critical', mitre: 'T1053.005', tactic: 'Persistence',
    explain: 'An existing scheduled task was changed (event 4702) and now runs a command line: a shell one-liner, encoded or downloading PowerShell, a Windows tool attackers use to run code, a file on an admin share or a program in a temporary folder. Changing a task that is already there, often a Microsoft one, is quieter than making a new one, because nothing new appears in Task Scheduler.',
    respond: 'Treat the computer as compromised. Put the task back the way it was (the evidence shows what it ran before, when Tripline saw it), find the account and address that logged on just before (4624 type 3), disable that account, and check other computers for the same task.',
  },
  'task-changed': {
    title: 'Scheduled task changed to run a different command', severity: 'medium', mitre: 'T1053.005', tactic: 'Persistence',
    explain: 'An existing scheduled task now runs a different command (event 4702), or was changed by an account that was just broken into. Pointing a trusted task at a new program lets an intruder come back as SYSTEM without making anything new. Updaters also change their own tasks when they move to a new folder.',
    respond: 'Compare the old and new command in the evidence. Check that the new one belongs to software someone meant to update, and that the account that made the change should be editing tasks on this computer.',
  },
  'alt-credentials': {
    title: 'Logon with alternate credentials (possible pass-the-hash)', severity: 'medium', mitre: 'T1550.002', tactic: 'Lateral Movement',
    explain: 'An account started something with other credentials (event 4624, logon type 9, through the seclogo service). Attackers do this with a stolen password hash, so they never need the password (pass-the-hash, for example mimikatz sekurlsa::pth). It is also what an admin does with runas /netonly, so on its own it proves nothing.',
    respond: 'Ask the account\'s owner whether they ran runas /netonly or a similar tool. If not, treat the account named as the network account as stolen. Event 4648 on the same computer shows which server it was used against. Then check where that account logged on next (4624 type 3 on other computers).',
  },
  'alt-credentials-after-breakin': {
    title: 'Alternate credentials used after a break-in (pass-the-hash hint)', severity: 'high', mitre: 'T1550.002', tactic: 'Lateral Movement',
    explain: 'An account that was just guessed (Tripline saw a successful login after many failures) started something with other credentials (event 4624, logon type 9, through the seclogo service). That is how an intruder moves on with a stolen password hash, for example mimikatz sekurlsa::pth. The same event is also what runas /netonly writes, but not minutes after a break-in.',
    respond: 'Treat the computer as compromised. The alert names the account whose credentials were used when Windows logged it, and event 4648 on the same computer shows where. Reset that account and every account that logged on to this computer, and check where the stolen credentials were used next (4624 type 3 on other computers).',
  },
  'explicit-creds-after-breakin': {
    title: 'Another account\'s credentials used after a break-in', severity: 'high', mitre: 'T1078', tactic: 'Lateral Movement',
    explain: 'An account that was just guessed (or whose credentials were just guessed) was part of a logon with explicit credentials (event 4648): one account typed or replayed the name and password of another. After a break-in this is how an intruder moves to a second account or another server.',
    respond: 'Treat both accounts as compromised and reset them. Check the server named in the alert for a logon by that account (4624) and see what it did there.',
  },
  'explicit-creds-spray': {
    title: 'One user tried many accounts\' credentials', severity: 'high', mitre: 'T1110.003', tactic: 'Credential Access',
    explain: 'One signed-in account used the credentials of many different accounts within a few minutes (event 4648). A password spraying script run from inside the network looks like this. People rarely do it by hand.',
    respond: 'Find out what was running on that computer under that account. Disable the account if nobody can explain it, and check which of the tried accounts then logged on successfully (4624).',
  },
  'honeypot-touch': {
    title: 'Connection to a decoy service', severity: 'low', mitre: 'T1046', tactic: 'Discovery',
    explain: 'Nothing legitimate runs on this port, so any connection is reconnaissance or a mistake.',
    respond: 'Note the address. On its own it is weak, but it often comes right before an attack.',
  },
};

export const SEVERITY_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

// Injection patterns checked on the raw form fields by the caller. Returns a label or null.
const INJECTION = [
  // A quote has to close the string first. That keeps ordinary passwords such as "Kopi2026#" out of it.
  [/['"]\s*(or|and)\b\s*['"]?\w*['"]?\s*(=|like\b)\s*['"]?\w*/i, 'SQL tautology'],
  // Whitespace or an inline comment between the words, so a slug like /blog/union-select-guide is not flagged.
  [/\bunion(\s|\/\*.*?\*\/)+(all(\s|\/\*.*?\*\/)+)?select\b/i, 'SQL UNION'],
  [/['"]\s*(--|#|\/\*)/, 'SQL comment terminator'],
  [/;\s*(drop|delete|insert|update|exec|shutdown)\b/i, 'Stacked SQL query'],
  [/\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(/i, 'Time-based SQL'],
  [/<\s*script|on(error|load|mouseover)\s*=|javascript:/i, 'Script injection'],
  [/\$\{jndi:|\{\{.*\}\}|\$\{.*\}/i, 'Template or JNDI injection'],
  [/\$where|\{\s*"\$(ne|gt|regex)"/i, 'NoSQL operator'],
  [/(\.\.\/){2,}|\.\.\\|\/etc\/(passwd|shadow)\b|\bwin\.ini\b/i, 'Path traversal'],
  [/[;|`]\s*(cat|id|whoami|wget|curl|nc|bash|sh|powershell)\b|\$\((id|whoami|cat)\b/i, 'Command injection'],
];

const SCANNER_UA = /\b(sqlmap|nikto|nmap|masscan|nuclei|zgrab|gobuster|dirbuster|dirb|ffuf|feroxbuster|wpscan|acunetix|nessus|openvas|wfuzz|hydra|whatweb|jaeles|xray|commix|arachni|w3af|skipfish|zmeu)\b/i;
// Login endpoints, matched on the whole last path segment so /blog/how-to-login-safely is not one.
// /oauth/token is left out on purpose: service clients refresh tokens there all day.
const LOGIN_PATH = /(^|\/)(wp-login\.php|xmlrpc\.php|login|log-in|logon|signin|sign-in|sign_in|auth|authenticate|session|sessions|j_security_check|login\.(php|aspx?|jsp|html?|do|action)|administrator\/index\.php)\/?$/i;
// Admin pages are in SENSITIVE_PATH too, but an admin may open them on purpose. A 200 for one of these
// is still a critical alert, it just does not block the address, so the admin is not locked out of their own server.
const ADMIN_PAGE = /(^|\/)(server-status|phpinfo\.php|phpmyadmin\/?)$/i;
const SENSITIVE_PATH = /(^|\/)(\.env(\.\w+)?|\.git\/(config|HEAD)|\.svn\/|\.aws\/credentials|\.ssh\/|id_rsa|wp-config\.php(\.bak|~|\.old)?|config\.php\.bak|database\.sql|dump\.sql|backup\.(zip|tar\.gz|sql)|\.htpasswd|server-status|phpinfo\.php|phpmyadmin\/?|actuator\/(env|heapdump)|web\.config)$/i;

// Web shells. A server-side script is found by the extension of the last path segment, after removing the tricks
// used to slip a script past an upload filter: "shell.asp;.jpg" (IIS), "shell.jsp/" and "shell.jsp%20" (Tomcat
// CVE-2017-12617), "shell.php%00.jpg" (null byte) and "shell.php::$DATA" (NTFS stream).
const SCRIPT_EXT = /\.(php[3-8]?|phtml|phar|pht|jspx?|jspf|aspx?|ashx|asmx|cfml?|cgi|pl|war)$/i;
// Folders that hold uploads and pictures, never code. Generic names such as /assets/, /files/ and /media/ are left
// out on purpose: website templates ship /assets/php/contact.php and Magento serves /media/get.php.
const UPLOAD_DIR = /(^|\/)(uploads?|wp-content\/uploads|userfiles|user_uploads|attachments?|images?|img|pictures?|avatars?|tmp|temp|sites\/[^/]+\/files)\//i;
const SHELL_NAME = /^(shell|cmd|cmdasp|c99|c100|r57|wso\d*|b374k|alfa|alfashell|webshell|tomcatwar|indoxploit)\.[a-z0-9]+$/i;
const SHELL_PARAM = /[?&](cmd|exec|command|execute|pwd)=([^&#]{0,60})/i;

// Returns { script, folder, name } for a request path that names a server-side script, or null.
// `bare` is the URL-decoded path without its query string.
export function serverScript(bare) {
  let p = String(bare ?? '').slice(0, 2048).replace(/\\/g, '/');
  p = p.split('\0')[0].split('::$')[0];
  p = p.replace(/[\s./]+$/, '');
  const slash = p.lastIndexOf('/');
  const folder = p.slice(0, slash + 1);
  const name = p.slice(slash + 1).split(';')[0].replace(/[\s.]+$/, '');
  if (!name || !SCRIPT_EXT.test(name)) return null;
  return { script: (folder + name).replace(/\/{2,}/g, '/'), folder, name };
}

function decodeSafe(s) {
  let out = String(s ?? '');
  for (let i = 0; i < 2; i++) { try { const d = decodeURIComponent(out.replace(/\+/g, ' ')); if (d === out) break; out = d; } catch { break; } }
  return out;
}

// Log4Shell payloads are usually disguised so a plain "${jndi:" search misses them:
//   ${${lower:j}ndi:...}   ${${::-j}${::-n}di:...}   ${${env:X:-j}ndi${env:X:-:}...}   ${${date:'j'}ndi:...}
// Log4j resolves the innermost ${...} first, so we do the same, a bounded number of times,
// until a lookup whose body starts with "jndi:" appears. Returns that body ("jndi:ldap://host/a") or null.
const INNER_LOOKUP = /\$\{([^${}]*)\}/g;
function resolveLookup(body) {
  let m = /^(?:lower|upper):(.*)$/is.exec(body);
  if (m) return m[1];
  m = /^date:'([^']*)'$/is.exec(body);
  if (m) return m[1];
  const def = body.indexOf(':-'); // ${env:NAME:-x}, ${sys:NAME:-x}, ${::-x}: the default value is what an attacker controls
  if (def >= 0) return body.slice(def + 2);
  return ''; // an unknown lookup such as ${hostName} resolves to something the attacker does not choose
}
export function findJndi(text) {
  let s = String(text ?? '').slice(0, 4096);
  if (!s.includes('${')) return null;
  for (let i = 0; i < 25; i++) {
    let found = null;
    const next = s.replace(INNER_LOOKUP, (all, body) => {
      if (/^\s*jndi\s*:/i.test(body)) { found ??= body.trim(); return ''; }
      return resolveLookup(body);
    });
    if (found) return found;
    if (next === s) return null;
    s = next;
  }
  return null;
}
// The callback host is an indicator of compromise worth sharing. It is attacker text, so keep only host characters.
function jndiCallback(body) {
  const m = /^jndi\s*:\s*([a-z]+)\s*:\s*\/\/([^/\s?#]{1,200})/i.exec(body);
  if (!m) return { proto: '', host: '' };
  return { proto: m[1].toLowerCase().slice(0, 10), host: m[2].replace(/[^A-Za-z0-9.\-:[\]_]/g, '').slice(0, 100) };
}
// Spring4Shell: a request parameter that walks from a bound object to Tomcat's class loader.
const SPRING4SHELL = /\bclass\s*(\.|\[\s*['"]?)\s*module\s*(['"]?\s*\]\s*)?(\.|\[\s*['"]?)\s*classLoader\b/i;

// Which known Java RCE exploit, if any, a request carries. Looks at the path and every logged header we have.
export function detectJavaExploit(fields) {
  for (const [where, raw] of fields) {
    const text = decodeSafe(String(raw ?? '').slice(0, 4096));
    const jndi = findJndi(text);
    if (jndi) return { exploit: 'Log4Shell', cve: 'CVE-2021-44228', where, ...jndiCallback(jndi) };
    if (where === 'URL' && SPRING4SHELL.test(text)) return { exploit: 'Spring4Shell', cve: 'CVE-2022-22965', where, proto: '', host: '' };
  }
  return null;
}

// A service whose "program" is really a command line. Returns a short reason, or null for a normal program path.
// PsExec installs PSEXESVC. Impacket psexec uploads a random 8 letter program to the Windows folder, and smbexec
// runs "%COMSPEC% /Q /c echo ... > \\127.0.0.1\C$\__output". Many other tools use cmd /c or powershell -enc.
const SERVICE_COMMANDS = [
  [/\b(psexesvc|paexec\w*|remcomsvc|csexecsvc)\b/i, 'the PsExec helper service'],
  [/\b(powershell|pwsh)(\.exe)?["']?\s(.*\s)?-(e|ec|en|enc|encodedcommand)\s/i, 'an encoded PowerShell command'],
  [/%comspec%|\bcmd(\.exe)?["']?\s+(\/\w\s+)*\/[ck]\b/i, 'a command shell one-liner'],
  // The program itself, not a folder that happens to be called "PowerShell Universal".
  [/(^|["'\s\\/])(powershell|pwsh)(\.exe["']?(\s|$)|["']?\s+[-/])/i, 'PowerShell'],
  [/\b(mshta|rundll32|regsvr32|certutil|bitsadmin|wscript|cscript)(\.exe)?\b/i, 'a Windows tool attackers use to run code'],
  [/\\\\[^\\]+\\(admin|[a-z]|ipc)\$/i, 'a file on an admin share'],
  [/%temp%|\\windows\\temp\\|\\users\\public\\|\\appdata\\/i, 'a program in a temporary or user folder'],
  [/^"?(%systemroot%|[a-z]:\\windows)\\(?!(explorer|helppane)\.exe)[a-z]{8}\.exe"?$/i, 'a random 8 letter program in the Windows folder (Impacket psexec)'],
];
export function suspiciousServiceCommand(imagePath) {
  const s = String(imagePath ?? '').slice(0, 1024);
  for (const [re, reason] of SERVICE_COMMANDS) if (re.test(s)) return reason;
  return null;
}

// The same idea for a scheduled task, tuned for what admins really schedule. A task that runs a script from
// C:\Scripts, an updater in AppData (OneDrive, Teams) or "cmd /c backup.bat" is normal. Impacket atexec runs
// "cmd.exe /C whoami > %windir%\Temp\abcd.tmp 2>&1", so a shell one-liner only counts with a redirect or a chain.
const TASK_COMMANDS = [
  [/\b(powershell|pwsh)(\.exe)?["']?\s(.*\s)?-(e|ec|en|enc|encodedcommand)\s/i, 'an encoded PowerShell command'],
  [/\b(iex|invoke-expression|downloadstring|downloadfile|downloaddata|invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer|frombase64string)\b|net\.webclient|\s-w(indowstyle)?\s+h(idden)?\b/i, 'PowerShell that downloads or hides code'],
  [/(%comspec%|\bcmd(\.exe)?["']?\s+(\/\w\s+)*\/[ck]\b).*([>|]|&&?|\^)/i, 'a command shell one-liner'],
  [/\b(mshta|rundll32|regsvr32|certutil|bitsadmin|msbuild|installutil)(\.exe)?\b/i, 'a Windows tool attackers use to run code'],
  [/\\\\[^\\]+\\(admin|[a-z]|ipc)\$/i, 'a file on an admin share'],
  [/%te?mp%|%public%|\\windows\\temp\\|%(windir|systemroot)%\\temp\\|\\users\\public\\|\\appdata\\local\\temp\\/i, 'a program in a temporary folder'],
];
export function suspiciousTaskCommand(command) {
  const s = String(command ?? '').slice(0, 1024);
  for (const [re, reason] of TASK_COMMANDS) if (re.test(s)) return reason;
  return null;
}

export function detectInjection(...fields) {
  for (const f of fields) {
    const s = String(f ?? '');
    if (!s) continue;
    for (const [re, label] of INJECTION) if (re.test(s)) return label;
  }
  return null;
}

export function createDetector(options = {}) {
  const cfg = mergeConfig(DEFAULTS, options);
  const failsByIp = new Map();   // ip -> [{ ts, user }]
  const failsByUser = new Map(); // user -> [{ ts, ip }]
  const portsByIp = new Map();   // ip -> [{ ts, port }]
  const missesByIp = new Map();  // ip -> [{ ts, path }]  (404s)
  const loginPostsByIp = new Map(); // ip -> [{ ts, path, status }]  (POSTs to login pages)
  const weakTicketsByIp = new Map(); // ip -> [{ ts, service, user }]  (RC4 or DES service tickets)
  const putScripts = new Map();  // lower-case script path -> { ts, ip }  (scripts a PUT wrote, so a later request to one is a web shell)
  const explicitByUser = new Map(); // host|actor -> [{ ts, account }]  (Windows 4648)
  const created = new Map();     // account -> { ts, host, actor }  (Windows 4720, so a group change can say the member is brand new)
  const tasks = new Map();       // host|task -> { ts, actor, task, command, reason }  (Windows 4698, so a 4699 can say how long the task lived)
  const blocked = new Map();     // ip -> { until, reason }
  const locked = new Map();      // user -> { until, reason }
  const open = new Map();        // dedupe key -> alert
  const alerts = [];             // every alert, oldest first
  const stats = { events: 0, auth: 0, failures: 0, successes: 0, conns: 0, alerts: 0, blockedAttempts: 0 };
  const ipStats = new Map();     // ip -> { attempts, failures, successes, users:Set, ports:Set, firstSeen, lastSeen }
  let seq = 0;
  let lastTs = 0;

  const longest = Math.max(cfg.bruteForce.windowMs, cfg.spray.windowMs, cfg.distributed.windowMs, cfg.slow.windowMs, cfg.compromise.windowMs, cfg.scan.windowMs, cfg.web.windowMs, cfg.webLogin.windowMs, cfg.kerberoast.windowMs, cfg.explicitSpray.windowMs);

  function push(map, key, item, now) {
    let arr = map.get(key);
    if (!arr) { arr = []; map.set(key, arr); }
    arr.push(item);
    while (arr.length && arr[0].ts < now - longest) arr.shift();
    return arr;
  }
  const within = (arr, now, windowMs) => (arr || []).filter((x) => x.ts >= now - windowMs);

  function touchIp(ip, now) {
    let s = ipStats.get(ip);
    if (!s) { s = { ip, attempts: 0, failures: 0, successes: 0, users: new Set(), ports: new Set(), firstSeen: now, lastSeen: now, alerts: 0 }; ipStats.set(ip, s); }
    s.lastSeen = now;
    return s;
  }

  // How long an alert stays open and absorbs repeat hits. Slow rules need their whole window,
  // otherwise a guess every few minutes would raise a fresh alert each time (alert fatigue).
  const openFor = (rule) => ({
    'slow-brute-force': cfg.slow.windowMs,
    'distributed-brute-force': cfg.distributed.windowMs,
    'password-spray': cfg.spray.windowMs,
    'kerberoasting': cfg.kerberoast.windowMs,
    'asrep-roasting': cfg.asrep.windowMs,
    'privileged-group-add': cfg.persistence.windowMs,
    'account-created': cfg.persistence.windowMs,
    'service-installed': cfg.persistence.windowMs,
    'service-command-exec': cfg.persistence.windowMs,
    'task-created': cfg.persistence.windowMs,
    'task-command-exec': cfg.persistence.windowMs,
    'task-short-lived': cfg.persistence.windowMs,
    'task-changed-command': cfg.persistence.windowMs,
    'task-changed': cfg.persistence.windowMs,
    'alt-credentials': cfg.persistence.windowMs,
    'alt-credentials-after-breakin': cfg.persistence.windowMs,
    'explicit-creds-after-breakin': cfg.persistence.windowMs,
    'explicit-creds-spray': cfg.explicitSpray.windowMs,
    'audit-log-cleared': cfg.persistence.windowMs,
    'web-shell-upload': cfg.persistence.windowMs,
    'web-shell-upload-attempt': cfg.persistence.windowMs,
    'web-shell-access': cfg.persistence.windowMs,
  }[rule] ?? cfg.cooldownMs);

  function raise(rule, key, now, fields) {
    const meta = RULES[rule];
    const dedupe = `${rule}|${key}`;
    const prev = open.get(dedupe);
    if (prev && now - prev.lastSeen <= openFor(rule)) {
      prev.lastSeen = now;
      prev.hits++;
      Object.assign(prev, fields, { updated: true });
      return { alert: prev, isNew: false };
    }
    const alert = {
      id: `A${String(++seq).padStart(4, '0')}`,
      rule, key, ...meta, firstSeen: now, lastSeen: now, hits: 1, updated: false, ...fields,
    };
    open.set(dedupe, alert);
    alerts.push(alert);
    stats.alerts++;
    if (fields.ip && ipStats.has(fields.ip)) ipStats.get(fields.ip).alerts++;
    return { alert, isNew: true };
  }

  function block(ip, now, reason, actions) {
    if (!cfg.autoBlock || !ip) return;
    const cur = blocked.get(ip);
    if (cur && cur.until > now) return;
    const until = now + cfg.blockMs;
    blocked.set(ip, { until, reason });
    actions.push({ type: 'block', ip, until, reason });
  }

  function lock(user, now, reason, actions) {
    if (!cfg.autoBlock || !user) return;
    const cur = locked.get(user);
    if (cur && cur.until > now) return;
    const until = now + cfg.lockMs;
    locked.set(user, { until, reason });
    actions.push({ type: 'lock', user, until, reason });
  }

  function ingest(event) {
    const now = Number(event.ts) || lastTs || 0;
    lastTs = Math.max(lastTs, now);
    stats.events++;
    const out = { alerts: [], actions: [] };
    const emit = (r) => { if (r) out.alerts.push(r.alert); };

    if (event.type === 'auth') ingestAuth(event, now, out, emit);
    else if (event.type === 'conn') ingestConn(event, now, out, emit);
    else if (event.type === 'http') ingestHttp(event, now, out, emit);
    else if (event.type === 'lockout') ingestLockout(event, now, out, emit);
    else if (event.type === 'ticket') ingestTicket(event, now, out, emit);
    else if (event.type === 'admin') ingestAdmin(event, now, out, emit);
    return out;
  }

  // What an intruder does once inside: wipe the evidence, or make sure they can come back.
  // These events have no address and nothing to block. Their value is the link to a login Tripline already
  // flagged: when the account that made the change (or was added) was just guessed, the alert says so and
  // carries that address, so it lands in the report's indicators next to the break-in.
  function ingestAdmin(e, now, out, emit) {
    const host = String(e.host || '').slice(0, 64);
    const actor = String(e.actor || '').slice(0, 128);
    const by = actor ? `"${actor}"` : 'an unknown account';
    const where = host ? ` on ${host}` : '';
    // Ties an alert to a break-in once. A later event (7045 after 4697, 104 after 1102) never removes the link.
    const linkTo = (a, link) => {
      if (link && !a.link) a.link = { user: link.user, ip: link.ip, ts: link.lastSeen };
      if (a.link && !a.ip) a.ip = a.link.ip;
      return a.link ? `, ${fmtSpan(now - a.link.ts)} after a suspected break-in on "${a.link.user}" from ${a.link.ip}` : '';
    };

    if (e.kind === 'log-cleared') {
      stats.logClears = (stats.logClears || 0) + 1;
      const log = String(e.log || 'Security').slice(0, 64);
      const eventId = Number(e.eventId) || (log === 'Security' ? 1102 : 104);
      const link = recentCompromise([actor], now);
      const r = raise('audit-log-cleared', host || actor || 'unknown', now, { ...(link ? { ip: link.ip } : {}), user: actor || undefined, host, count: 1, detail: '', evidence: '' });
      const a = r.alert;
      a.logs = [...(a.logs || []).filter((l) => l.log !== log), { log, eventId }].slice(-8);
      a.count = a.logs.length;
      const names = a.logs.map((l) => l.log);
      a.detail = `${by} cleared the ${names.join(' and ')} log${names.length > 1 ? 's' : ''}${where}${linkTo(a, link)}`;
      a.evidence = a.logs.length === 1
        ? `event ${eventId}: every ${log} event before this one is gone from this computer`
        : `events ${a.logs.map((l) => `${l.eventId} (${l.log})`).join(', ')}: the history in those logs is gone from this computer`;
      emit(r);
      return;
    }

    if (e.kind === 'account-created') {
      const user = String(e.user || '').slice(0, 128);
      if (!user) return;
      stats.accountsCreated = (stats.accountsCreated || 0) + 1;
      created.set(user, { ts: now, host, actor, user });
      if (/^S-1-[\d-]+$/i.test(String(e.sid || ''))) created.set(String(e.sid).toUpperCase().slice(0, 128), { ts: now, host, actor, user });
      const link = recentCompromise([actor], now);
      // One alert per creator per computer, so an admin's joiner and an intruder's backdoor never share an alert.
      const r = raise('account-created', `${host}|${actor}`, now, { ...(link ? { ip: link.ip } : {}), user, host, count: 1, detail: '', evidence: '' });
      const a = r.alert;
      a.accounts = [...new Set([...(a.accounts || []), user])].slice(-20);
      a.count = a.accounts.length;
      a.detail = `${by} created ${a.accounts.length === 1 ? 'the account' : `${a.accounts.length} accounts:`} ${a.accounts.slice(0, 8).join(', ')}${a.accounts.length > 8 ? ', ...' : ''}${where}${linkTo(a, link)}`;
      a.evidence = `event 4720, latest ${user}`;
      emit(r);
      return;
    }

    if (e.kind === 'service-installed') {
      const service = String(e.service || '').slice(0, 128);
      const imagePath = String(e.imagePath || '').slice(0, 1024);
      if (!service || !imagePath) return;
      const reason = suspiciousServiceCommand(imagePath);
      const rule = reason ? 'service-command-exec' : 'service-installed';
      // 4697 and 7045 describe the same install. Count it once, and let whichever names the account fill it in.
      const key = `${host}|${service.toLowerCase()}`;
      const prev = open.get(`${rule}|${key}`);
      const repeat = prev && now - prev.lastSeen <= openFor(rule) && prev.imagePath === imagePath;
      if (!repeat) stats.servicesInstalled = (stats.servicesInstalled || 0) + 1;
      const link = recentCompromise([actor], now);
      const r = raise(rule, key, now, { ...(link ? { ip: link.ip } : {}), host, count: 1, detail: '', evidence: '' });
      const a = r.alert;
      a.service = service;
      a.imagePath = imagePath;
      if (actor) a.user = actor;
      const shownBy = a.user ? `"${a.user}"` : 'an unknown account';
      const shown = imagePath.length > 160 ? imagePath.slice(0, 160) + '...' : imagePath;
      a.detail = `${shownBy} installed the service "${service}"${where}${reason ? `, which runs ${reason}` : ''}${linkTo(a, link)}`;
      a.evidence = `event ${Number(e.eventId) || 'unknown'}${e.account ? `, runs as ${String(e.account).slice(0, 64)}` : ''}, command: ${shown}`;
      emit(r);
      return;
    }
    if (e.kind === 'task-created') {
      const task = String(e.task || '').slice(0, 128);
      if (!task) return;
      const command = String(e.command || '').slice(0, 1024);
      const reason = suspiciousTaskCommand(command);
      const rule = reason ? 'task-command-exec' : 'task-created';
      const key = `${host}|${task.toLowerCase()}`;
      const prev = open.get(`${rule}|${key}`);
      if (!(prev && now - prev.lastSeen <= openFor(rule) && prev.command === command)) stats.tasksCreated = (stats.tasksCreated || 0) + 1;
      const link = recentCompromise([actor], now);
      const r = raise(rule, key, now, { ...(link ? { ip: link.ip } : {}), user: actor || undefined, host, count: 1, detail: '', evidence: '' });
      const a = r.alert;
      a.task = task;
      a.command = command;
      const runs = reason ? `, which runs ${reason}` : !command && e.com ? ', which runs a COM handler' : '';
      // Task names can be long (\Microsoft\Windows\...\...). Shorten the name, not the link to the break-in, so the line fits a case file.
      const tail = `"${where}${runs}${linkTo(a, link)}`;
      const head = `${by} created the scheduled task "`;
      const room = Math.max(24, 400 - head.length - tail.length);
      a.detail = `${head}${task.length > room ? task.slice(0, room - 3) + '...' : task}${tail}`.slice(0, 400);
      const runAs = String(e.runAs || '').slice(0, 64);
      const shown = command.length > 160 ? command.slice(0, 160) + '...' : command;
      a.evidence = `event 4698${runAs ? `, runs as ${runAs}` : ''}${e.hidden ? ', hidden' : ''}, command: ${shown || (e.com ? '(COM handler)' : '(none)')}`;
      // Remember the task so a 4699 can tell a run-once-and-vanish task from an old one being cleaned up.
      tasks.delete(key);
      tasks.set(key, { ts: now, actor, task, command, reason, com: !!e.com });
      while (tasks.size > 5000) tasks.delete(tasks.keys().next().value);
      emit(r);
      return;
    }
    if (e.kind === 'task-deleted') {
      const task = String(e.task || '').slice(0, 128);
      if (!task) return;
      stats.tasksDeleted = (stats.tasksDeleted || 0) + 1;
      // Only a task Tripline saw being made on the same computer, a short while ago, counts. Deleting an old task is housekeeping.
      const key = `${host}|${task.toLowerCase()}`;
      const made = tasks.get(key);
      // ts is null for a task only seen being changed (4702): it was made before the log starts, so its age is unknown.
      if (!made || made.ts == null || made.ts > now || now - made.ts > cfg.taskLifetime.maxMs) return;
      tasks.delete(key);
      const link = recentCompromise([actor, made.actor], now);
      const r = raise('task-short-lived', key, now, { ...(link ? { ip: link.ip } : {}), user: actor || made.actor || undefined, host, count: 1, detail: '', evidence: '' });
      const a = r.alert;
      a.task = task;
      a.command = made.command;
      const maker = made.actor && made.actor !== actor ? `"${made.actor}" created it` : 'it was created';
      const ran = made.reason ? `, and it ran ${made.reason}` : '';
      const tail = `"${where} ${fmtSpan(now - made.ts)} after ${maker}${linkTo(a, link)}${ran}`;
      const head = `${by} deleted the scheduled task "`;
      const room = Math.max(24, 400 - head.length - tail.length);
      a.detail = `${head}${task.length > room ? task.slice(0, room - 3) + '...' : task}${tail}`.slice(0, 400);
      const shown = made.command.length > 160 ? made.command.slice(0, 160) + '...' : made.command;
      a.evidence = `events 4698 and 4699, lived ${fmtSpan(now - made.ts)}, command: ${shown || (made.com ? '(COM handler)' : '(none)')}`;
      emit(r);
      return;
    }
    if (e.kind === 'task-changed') {
      const task = String(e.task || '').slice(0, 128);
      if (!task) return;
      const command = String(e.command || '').slice(0, 1024);
      const reason = suspiciousTaskCommand(command);
      stats.tasksChanged = (stats.tasksChanged || 0) + 1;
      const key = `${host}|${task.toLowerCase()}`;
      const before = tasks.get(key);
      // Remember the new program, and keep the creation time, so a later 4699 still measures the task's life from 4698.
      tasks.delete(key);
      tasks.set(key, { ts: before ? before.ts : null, actor: before ? before.actor : actor, task, command, reason, com: !!e.com });
      while (tasks.size > 5000) tasks.delete(tasks.keys().next().value);
      // Windows writes 4702 whenever a trigger or a setting changes. Same program as before: nothing new runs.
      if (before && before.command === command) return;
      const link = recentCompromise([actor], now);
      // A task Tripline never saw before that runs a normal program is an updater refreshing itself, unless a guessed account did it.
      const rule = reason ? 'task-changed-command' : before || link ? 'task-changed' : null;
      if (!rule || (!command && !e.com)) return;
      const r = raise(rule, key, now, { ...(link ? { ip: link.ip } : {}), user: actor || undefined, host, count: 1, detail: '', evidence: '' });
      const a = r.alert;
      a.task = task;
      a.command = command;
      const runs = reason ? `, which now runs ${reason}` : before ? ', which now runs a different command' : !command && e.com ? ', which now runs a COM handler' : '';
      const tail = `"${where}${runs}${linkTo(a, link)}`;
      const head = `${by} changed the scheduled task "`;
      const room = Math.max(24, 400 - head.length - tail.length);
      a.detail = `${head}${task.length > room ? task.slice(0, room - 3) + '...' : task}${tail}`.slice(0, 400);
      const runAs = String(e.runAs || '').slice(0, 64);
      const cut = (s, n) => (s.length > n ? s.slice(0, n) + '...' : s);
      const was = before ? `, was: ${cut(before.command, 100) || (before.com ? '(COM handler)' : '(none)')}` : '';
      a.evidence = `event 4702${runAs ? `, runs as ${runAs}` : ''}${e.hidden ? ', hidden' : ''}, command: ${cut(command, 160) || (e.com ? '(COM handler)' : '(none)')}${was}`.slice(0, 400);
      emit(r);
      return;
    }
    if (e.kind === 'alt-credentials') {
      // Type 9 names the account that asked, not the account whose credentials were used, so this is a hint. Medium on its
      // own (an admin's runas /netonly looks the same). High when that account was just guessed: a stolen hash is the next step.
      if (!actor) return;
      stats.altLogons = (stats.altLogons || 0) + 1;
      const link = recentCompromise([actor], now);
      const r = raise(link ? 'alt-credentials-after-breakin' : 'alt-credentials', `${host}|${actor}`, now, { ...(link ? { ip: link.ip } : {}), user: actor, host, count: 1, detail: '', evidence: '' });
      const a = r.alert;
      const account = String(e.account || '').slice(0, 128);
      if (account) a.accounts = [...new Set([...(a.accounts || []), account])].slice(-20);
      const whose = a.accounts?.length ? `the credentials of ${quoted(a.accounts)}` : 'alternate credentials';
      const tail = `${where}${linkTo(a, link)}`;
      a.detail = `${by} started something with ${whose}${tail}`.slice(0, 400);
      a.evidence = `event 4624, logon type 9, logon process seclogo, package Negotiate${a.accounts?.length ? `, network account ${a.accounts.join(', ')}` : ''}`.slice(0, 400);
      emit(r);
      return;
    }
    if (e.kind === 'explicit-credentials') {
      // Routine on its own (runas, net use, scheduled jobs), so a single one is only counted. It matters after a
      // break-in, or when one account goes through many others in a few minutes.
      const account = String(e.account || '').slice(0, 128);
      if (!actor || !account) return;
      stats.explicitLogons = (stats.explicitLogons || 0) + 1;
      const server = String(e.server || '').slice(0, 64);
      const key = `${host}|${actor}`;
      const recent = within(push(explicitByUser, key, { ts: now, account }, now), now, cfg.explicitSpray.windowMs);
      const tried = [...new Set(recent.map((x) => x.account))];
      const link = recentCompromise([actor, account], now);
      const note = (rule, say) => {
        const r = raise(rule, key, now, { ...(link ? { ip: link.ip } : {}), user: actor, host, count: 1, detail: '', evidence: '' });
        const a = r.alert;
        a.accounts = [...new Set([...(a.accounts || []), ...(rule === 'explicit-creds-spray' ? tried : [account])])].slice(-20);
        if (server) a.servers = [...new Set([...(a.servers || []), server])].slice(-8);
        a.count = a.accounts.length;
        a.detail = `${say(a)}${where}${linkTo(a, link)}`.slice(0, 400);
        a.evidence = `event 4648, accounts: ${a.accounts.join(', ')}${a.servers ? `, against: ${a.servers.join(', ')}` : ''}`.slice(0, 400);
        emit(r);
      };
      if (link) note('explicit-creds-after-breakin', (a) => `${by} used the credentials of ${quoted(a.accounts)}`);
      if (tried.length >= cfg.explicitSpray.accounts) note('explicit-creds-spray', (a) => `${by} used the credentials of ${a.count} different accounts`);
      return;
    }
    if (e.kind !== 'group-add') return;
    const group = String(e.group || '').slice(0, 64);
    let member = String(e.member || '').slice(0, 128);
    if (!group || !member) return;
    // A member Tripline saw being created (4720) within the hour. Local groups log only the SID, so this also puts the name back.
    const fresh = created.get(member.toUpperCase().startsWith('S-1-') ? member.toUpperCase() : member);
    const isFresh = fresh && fresh.ts <= now && now - fresh.ts <= cfg.persistence.windowMs && (!fresh.host || !host || fresh.host === host);
    if (isFresh) member = fresh.user;
    stats.groupAdds = (stats.groupAdds || 0) + 1;
    const link = recentCompromise([member, actor], now);
    const r = raise('privileged-group-add', `${host}|${group.toLowerCase()}`, now, { user: member, host, count: 1, detail: '', evidence: '' });
    const a = r.alert;
    a.members = [...new Set([...(a.members || []), member])].slice(-20);
    a.count = a.members.length;
    if (link) a.link = { user: link.user, ip: link.ip, ts: link.lastSeen };
    if (a.link && !a.ip) a.ip = a.link.ip;
    a.detail = `${by} added ${a.members.slice(0, 8).join(', ')}${a.members.length > 8 ? ', ...' : ''} to ${group}${where}${a.link ? `, ${fmtSpan(now - a.link.ts)} after a suspected break-in on "${a.link.user}" from ${a.link.ip}` : ''}`;
    // A member who did not exist an hour ago, now an admin, is the classic backdoor account.
    a.evidence = `event ${Number(e.eventId) || 'unknown'}, latest member ${member}${isFresh ? `, an account created ${fmtSpan(now - fresh.ts)} earlier` : ''}${actor && actor.endsWith('$') ? ' (made by the computer account itself, which is also what Group Policy looks like)' : ''}`;
    emit(r);
  }

  // The newest "Successful login after many failures" for one of these accounts, if it is recent enough.
  function recentCompromise(users, now) {
    const want = new Set(users.filter(Boolean));
    if (!want.size) return null;
    for (let i = alerts.length - 1; i >= 0; i--) {
      const a = alerts[i];
      if (a.rule === 'compromise-suspected' && want.has(a.user) && a.firstSeen <= now && now - a.lastSeen <= cfg.persistence.windowMs) return a;
    }
    return null;
  }

  // Kerberos tickets that can be cracked offline. No password is guessed against the server, so the
  // login rules never see these attacks: the only trace is which tickets were asked for, and how.
  function ingestTicket(e, now, out, emit) {
    const ip = e.ip || 'unknown';
    const user = String(e.user ?? '').slice(0, 128);
    const enc = String(e.encryption || 'unknown').slice(0, 16);
    const s = touchIp(ip, now);
    stats.tickets = (stats.tickets || 0) + 1;
    if (user) s.users.add(user);

    if (e.kind === 'as') {
      if (!user) return;
      const r = raise('asrep-roasting', ip, now, { ip, user, count: 1, detail: '', evidence: '' });
      const accounts = [...new Set([...(r.alert.accounts || []), user])].slice(-20);
      r.alert.accounts = accounts;
      r.alert.count = accounts.length;
      r.alert.detail = `${ip} got a ticket without pre-authentication for ${accounts.length} account${accounts.length === 1 ? '' : 's'}: ${accounts.slice(0, 8).join(', ')}${accounts.length > 8 ? ', ...' : ''}`;
      r.alert.evidence = `event 4768, PreAuthType 0, latest ${user} (${enc})`;
      emit(r);
      block(ip, now, 'asrep-roasting', out.actions);
      return;
    }

    // Only RC4 and DES are cheap to crack. A client that asks for AES is a modern client, not a roaster.
    if (e.kind !== 'tgs' || (enc !== 'RC4' && enc !== 'DES')) return;
    const service = String(e.service ?? '').toLowerCase().slice(0, 128);
    if (!service) return;
    const arr = push(weakTicketsByIp, ip, { ts: now, service, user }, now);
    const burst = within(arr, now, cfg.kerberoast.windowMs);
    const services = [...new Set(burst.map((b) => b.service))];
    // One legacy app renewing an RC4 ticket for the one service it talks to is normal. Several services in minutes is a roast.
    if (services.length >= cfg.kerberoast.services) {
      const requesters = [...new Set(burst.map((b) => b.user).filter(Boolean))];
      emit(raise('kerberoasting', ip, now, {
        ip, user: requesters.at(-1), count: services.length, services: services.slice(0, 20),
        detail: `${ip}${requesters.length ? ` (as ${requesters.slice(0, 3).join(', ')})` : ''} asked for ${enc} tickets to ${services.length} service accounts in ${fmtSpan(now - burst[0].ts)}`,
        evidence: `services: ${services.slice(0, 8).join(', ')}${services.length > 8 ? ', ...' : ''}`,
      }));
      block(ip, now, 'kerberoasting', out.actions);
    }
  }

  function ingestHttp(e, now, out, emit) {
    const ip = e.ip || 'unknown';
    const s = touchIp(ip, now);
    stats.http = (stats.http || 0) + 1;
    s.requests = (s.requests || 0) + 1;
    const path = String(e.path || '/').slice(0, 2048);
    const decoded = decodeSafe(path);
    const status = Number(e.status) || 0;
    const shown = `${e.method || 'GET'} ${path.length > 120 ? path.slice(0, 120) + '...' : path} -> ${status}`;

    if (e.ua && SCANNER_UA.test(e.ua)) {
      const tool = SCANNER_UA.exec(e.ua)[1];
      emit(raise('web-scanner', ip, now, { ip, count: s.requests, tool, detail: `${ip} is using ${tool} (User-Agent: ${String(e.ua).slice(0, 80)})`, evidence: shown }));
      block(ip, now, 'web-scanner', out.actions);
    }

    // Known Java RCE exploits get their own critical alert. Log4Shell is usually sent in a header,
    // because any logged text triggers it, so the User-Agent and Referer are checked as well as the URL.
    const rce = detectJavaExploit([['URL', path], ['User-Agent', e.ua], ['Referer', e.referer]]);
    if (rce) {
      const callback = rce.host ? `${rce.proto}://${rce.host}` : '';
      const header = rce.where === 'User-Agent' ? e.ua : e.referer;
      const r = raise('web-rce-exploit', ip, now, {
        ip, count: s.requests, status, exploit: rce.exploit, cve: rce.cve, callback,
        detail: `${rce.exploit} (${rce.cve}) attempt in the ${rce.where} from ${ip} (answered ${status})${callback ? `. Callback ${callback}` : ''}`,
        evidence: rce.where === 'URL' ? shown : `${shown}; ${rce.where}: ${String(header).slice(0, 160)}`,
      });
      if (callback) r.alert.callbacks = [...new Set([...(r.alert.callbacks || []), callback])].slice(-8);
      emit(r);
      block(ip, now, 'web-rce-exploit', out.actions);
    }

    // The generic rule would see the same ${jndi:...} again. One alert per request is enough.
    const injection = rce && rce.where === 'URL' ? null : detectInjection(decoded);
    if (injection) {
      emit(raise('web-injection', ip, now, { ip, count: s.requests, pattern: injection, status, detail: `${injection} in a request from ${ip} (answered ${status})`, evidence: shown }));
      block(ip, now, 'web-injection', out.actions);
    }

    const bare = decoded.split(/[?#]/)[0];
    if (SENSITIVE_PATH.test(bare)) {
      // A probe is reconnaissance. A probe that got a 2xx answer is a leak, and gets its own critical alert
      // per file, so a later 404 from the same address can never overwrite it.
      if (status >= 200 && status < 300) {
        emit(raise('web-secret-exposed', `${ip}|${bare}`, now, { ip, status, path: bare, count: 1, detail: `${bare} was served to ${ip} (status ${status}). Treat its contents as leaked.`, evidence: shown }));
        // Blocking will not take the file back, but it stops this address coming back for more.
        if (!ADMIN_PAGE.test(bare)) block(ip, now, 'web-secret-exposed', out.actions);
      }
      const probe = raise('web-sensitive-probe', ip, now, { ip, count: s.requests, detail: `${ip} probed for secret or admin files, latest ${bare} (status ${status})`, evidence: shown });
      probe.alert.paths = [...new Set([...(probe.alert.paths || []), bare])].slice(-12);
      probe.alert.detail = `${ip} probed ${probe.alert.paths.length} secret or admin file(s): ${probe.alert.paths.join(', ')}`;
      emit(probe);
    }

    // Web shells (T1505.003). A PUT that writes a script is an upload attack whatever the answer. A request that
    // runs a script only counts when it answered 2xx and the script has no business existing: it sits in an
    // upload or image folder, has a well-known web shell name, or was written by a PUT this log already showed.
    const script = serverScript(bare);
    if (script) {
      const method = String(e.method || 'GET').toUpperCase();
      const ok = status >= 200 && status < 300;
      const key = script.script.toLowerCase();
      if (method === 'PUT') {
        if (ok) {
          if (putScripts.size >= 500) putScripts.delete(putScripts.keys().next().value);
          putScripts.set(key, { ts: now, ip });
          emit(raise('web-shell-upload', `${ip}|${key}`, now, { ip, status, path: script.script, count: 1, detail: `${ip} wrote the script ${script.script} to the web server with PUT (answered ${status})`, evidence: shown }));
          block(ip, now, 'web-shell-upload', out.actions);
        } else {
          const r = raise('web-shell-upload-attempt', ip, now, { ip, status, count: s.requests, evidence: shown });
          r.alert.paths = [...new Set([...(r.alert.paths || []), script.script])].slice(-8);
          r.alert.detail = `${ip} tried to write ${r.alert.paths.length} script(s) with PUT: ${r.alert.paths.join(', ')} (latest answered ${status})`;
          emit(r);
          block(ip, now, 'web-shell-upload-attempt', out.actions);
        }
      } else if (ok) {
        const uploaded = putScripts.get(key);
        const why = uploaded ? `it was written with PUT by ${uploaded.ip} ${fmtSpan(now - uploaded.ts)} earlier`
          : UPLOAD_DIR.test(script.folder) ? `a script inside an upload or image folder (${script.folder}) ran`
          : SHELL_NAME.test(script.name) ? `${script.name} is a well-known web shell name`
          : null;
        if (why) {
          const r = raise('web-shell-access', `${ip}|${key}`, now, { ip, status, path: script.script, evidence: shown });
          r.alert.count = r.alert.hits;
          r.alert.why ??= why; // the first request says how the shell got there, measured from the upload
          const cmd = SHELL_PARAM.exec(decoded);
          if (cmd) r.alert.commands = [...new Set([...(r.alert.commands || []), `${cmd[1]}=${cmd[2]}`])].slice(-8);
          const cmds = r.alert.commands || [];
          r.alert.detail = `${script.script} answered ${status} to ${ip} (${r.alert.hits} request${r.alert.hits === 1 ? '' : 's'}): ${r.alert.why}${cmds.length ? `. Commands in the query: ${cmds.join(', ')}` : ''}`;
          emit(r);
          block(ip, now, 'web-shell-access', out.actions);
        }
      }
    }

    // Web login brute force. Counted on every status: WordPress answers a wrong password with 200,
    // other apps with 401, 403, 429 or a redirect back to the form. Ten submissions a minute is not a typo.
    if (String(e.method || '').toUpperCase() === 'POST' && LOGIN_PATH.test(bare)) {
      const arr = push(loginPostsByIp, ip, { ts: now, path: bare, status }, now);
      const burst = within(arr, now, cfg.webLogin.windowMs);
      if (burst.length >= cfg.webLogin.posts) {
        const byStatus = new Map();
        burst.forEach((b) => byStatus.set(b.status, (byStatus.get(b.status) || 0) + 1));
        const statuses = [...byStatus.entries()].sort((a, b) => b[1] - a[1]).map(([st, n]) => `${st} x${n}`).join(', ');
        // Some apps redirect every failure back to the form. A redirect only stands out when the other answers were not redirects.
        const redirects = burst.filter((b) => b.status === 302 || b.status === 303).length;
        const oddRedirects = redirects > 0 && redirects < burst.length ? redirects : 0;
        const paths = [...new Set(burst.map((b) => b.path))];
        emit(raise('web-login-bruteforce', ip, now, {
          ip, count: burst.length, paths: paths.slice(0, 8),
          detail: `${burst.length} login submissions to ${paths.slice(0, 3).join(', ')}${paths.length > 3 ? ', ...' : ''} from ${ip} in ${fmtSpan(now - burst[0].ts)}${oddRedirects ? `. ${oddRedirects} answered with a redirect, which may be a login that worked` : ''}`,
          evidence: `answers: ${statuses}`,
        }));
        block(ip, now, 'web-login-bruteforce', out.actions);
      }
    }

    if (status === 404) {
      const arr = push(missesByIp, ip, { ts: now, path: bare }, now);
      const burst = within(arr, now, cfg.web.windowMs);
      if (burst.length >= cfg.web.notFound) {
        emit(raise('web-dir-bruteforce', ip, now, {
          ip, count: burst.length, detail: `${burst.length} requests for missing pages from ${ip} in ${fmtSpan(now - burst[0].ts)}`,
          evidence: `e.g. ${[...new Set(burst.slice(-5).map((b) => b.path))].join(', ')}`,
        }));
        block(ip, now, 'web-dir-bruteforce', out.actions);
      }
    }
  }

  function ingestAuth(e, now, out, emit) {
    const ip = e.ip || 'unknown';
    const user = String(e.user ?? '').slice(0, 128);
    const s = touchIp(ip, now);
    stats.auth++;
    s.attempts++;
    if (user) s.users.add(user);

    if (e.injection) {
      emit(raise('login-injection', ip, now, { ip, user, count: s.attempts, detail: `${e.injection} pattern in the login form from ${ip}`, evidence: `user="${user}" pattern=${e.injection}` }));
      block(ip, now, 'login-injection', out.actions);
    }

    if (e.ok) {
      stats.successes++;
      s.successes++;
      const ipFails = within(failsByIp.get(ip), now, cfg.compromise.windowMs);
      const userFails = within(failsByUser.get(user), now, cfg.compromise.windowMs);
      if (ipFails.length >= cfg.compromise.failures || userFails.length >= cfg.compromise.failures * 2) {
        const fromIps = new Set(userFails.map((f) => f.ip)).size;
        emit(raise('compromise-suspected', `${ip}|${user}`, now, {
          ip, user, count: Math.max(ipFails.length, userFails.length),
          detail: `"${user}" logged in from ${ip} after ${ipFails.length} failures from that address${fromIps > 1 ? ` and ${userFails.length} failures from ${fromIps} addresses` : ''}`,
          evidence: `success for ${user} from ${ip}`,
        }));
        block(ip, now, 'compromise-suspected', out.actions);
        lock(user, now, 'compromise-suspected', out.actions);
      }
      return;
    }

    stats.failures++;
    s.failures++;
    const ipArr = push(failsByIp, ip, { ts: now, user }, now);
    const userArr = push(failsByUser, user, { ts: now, ip }, now);

    // Brute force: same IP, same account, fast.
    const burst = within(ipArr, now, cfg.bruteForce.windowMs).filter((f) => f.user === user);
    let fastFired = false;
    if (burst.length >= cfg.bruteForce.failures) {
      fastFired = true;
      emit(raise('brute-force', `${ip}|${user}`, now, {
        ip, user, count: burst.length,
        detail: `${burst.length} failed logins for "${user}" from ${ip} in ${Math.round(cfg.bruteForce.windowMs / 1000)}s`,
        evidence: `${burst.length} failures in ${fmtSpan(now - burst[0].ts)}`,
      }));
      block(ip, now, 'brute-force', out.actions);
    }

    // Password spraying: same IP, many accounts, few tries each.
    const sprayWin = within(ipArr, now, cfg.spray.windowMs);
    const perUser = new Map();
    sprayWin.forEach((f) => perUser.set(f.user, (perUser.get(f.user) || 0) + 1));
    const maxPerUser = Math.max(0, ...perUser.values());
    if (perUser.size >= cfg.spray.users && maxPerUser <= cfg.spray.maxPerUser) {
      fastFired = true;
      const users = [...perUser.keys()];
      emit(raise('password-spray', ip, now, {
        ip, user: users.slice(-1)[0], count: sprayWin.length, users: users.length,
        detail: `${ip} tried ${users.length} different accounts (${maxPerUser} or fewer attempts each)`,
        evidence: `accounts: ${users.slice(0, 8).join(', ')}${users.length > 8 ? ', ...' : ''}`,
      }));
      block(ip, now, 'password-spray', out.actions);
    }

    // Distributed brute force: same account, many IPs.
    const distWin = within(userArr, now, cfg.distributed.windowMs);
    const ips = new Set(distWin.map((f) => f.ip));
    if (user && distWin.length >= cfg.distributed.failures && ips.size >= cfg.distributed.ips) {
      emit(raise('distributed-brute-force', user, now, {
        ip: [...ips].slice(-1)[0], user, count: distWin.length, ips: ips.size,
        detail: `${distWin.length} failed logins for "${user}" from ${ips.size} addresses`,
        evidence: `addresses: ${[...ips].slice(0, 8).join(', ')}${ips.size > 8 ? ', ...' : ''}`,
      }));
      lock(user, now, 'distributed-brute-force', out.actions);
    }

    // Low and slow: lots of failures over an hour, without ever tripping the fast rules.
    const slowWin = within(ipArr, now, cfg.slow.windowMs);
    const everFast = open.has(`brute-force|${ip}|${user}`) || open.has(`password-spray|${ip}`);
    if (!fastFired && !everFast && slowWin.length >= cfg.slow.failures) {
      emit(raise('slow-brute-force', ip, now, {
        ip, user, count: slowWin.length,
        detail: `${slowWin.length} failed logins from ${ip} over ${fmtSpan(now - slowWin[0].ts)}, never fast enough to trip the burst rule`,
        evidence: `average gap ${fmtSpan((now - slowWin[0].ts) / Math.max(1, slowWin.length - 1))}`,
      }));
      block(ip, now, 'slow-brute-force', out.actions);
    }
  }

  // The OS already locked the account, so there is nothing to block here. The value is the context:
  // the failures Tripline saw for that account just before, and from how many addresses.
  function ingestLockout(e, now, out, emit) {
    const user = String(e.user ?? '').slice(0, 128);
    if (!user) return;
    stats.lockouts = (stats.lockouts || 0) + 1;
    const fails = within(failsByUser.get(user), now, cfg.compromise.windowMs);
    const ips = [...new Set(fails.map((f) => f.ip))];
    const host = String(e.host || '').slice(0, 64);
    emit(raise('account-lockout', user, now, {
      ip: ips.length === 1 ? ips[0] : undefined, user, host, count: fails.length,
      detail: `Windows locked "${user}"${host ? ` (caller computer ${host})` : ''}${fails.length ? ` after ${fails.length} failed logons from ${ips.length} address${ips.length === 1 ? '' : 'es'}` : ''}`,
      evidence: ips.length ? `addresses: ${ips.slice(0, 8).join(', ')}${ips.length > 8 ? ', ...' : ''}` : 'event 4740, no failed logons for this account in the log',
    }));
  }

  function ingestConn(e, now, out, emit) {
    const ip = e.ip || 'unknown';
    const s = touchIp(ip, now);
    stats.conns++;
    s.ports.add(e.port);
    const arr = push(portsByIp, ip, { ts: now, port: e.port }, now);
    const ports = new Set(within(arr, now, cfg.scan.windowMs).map((p) => p.port));
    if (ports.size >= cfg.scan.ports) {
      emit(raise('port-scan', ip, now, {
        ip, count: ports.size, detail: `${ip} connected to ${ports.size} decoy ports: ${[...ports].sort((a, b) => a - b).join(', ')}`,
        evidence: `ports ${[...ports].join(', ')}`,
      }));
      block(ip, now, 'port-scan', out.actions);
    } else {
      // Long cooldown so a single curious connection does not flood the feed.
      const key = `honeypot-touch|${ip}`;
      const prev = open.get(key);
      if (!prev || now - prev.lastSeen > cfg.cooldownMs * 10) {
        emit(raise('honeypot-touch', ip, now, { ip, count: 1, detail: `${ip} connected to decoy ${e.service || 'service'} on port ${e.port}`, evidence: `port ${e.port}` }));
      }
    }
  }

  function isBlocked(ip, now) {
    const b = blocked.get(ip);
    if (!b) return null;
    if (b.until <= now) { blocked.delete(ip); return null; }
    return b;
  }
  function isLocked(user, now) {
    const l = locked.get(user);
    if (!l) return null;
    if (l.until <= now) { locked.delete(user); return null; }
    return l;
  }
  function noteBlockedAttempt(ip, now) {
    stats.blockedAttempts++;
    touchIp(ip, now).attempts++;
  }
  function unblock(ip) { return blocked.delete(ip); }

  // Carry on from a saved case file, so the live lab can restart without forgetting (serve --save).
  // The case must come from parseCaseFile, which has already checked every field.
  // Earlier alerts come back closed: a new attack after the restart opens a new alert with the next id.
  // Only blocks and locks still running at `now` come back, and none for longer than one normal block or lock,
  // so an edited file cannot block an address or lock an account for ever.
  function restore(c, now = lastTs) {
    const done = { alerts: 0, blocks: 0, locks: 0, sources: 0 };
    if (!c) return done;
    for (const a of c.alerts || []) {
      alerts.push({ ...a, updated: false, restored: true });
      seq = Math.max(seq, Number(/^A(\d{1,9})$/.exec(a.id)?.[1]) || 0);
      done.alerts++;
    }
    for (const [k, v] of Object.entries(c.meta?.stats || {})) {
      if (Number.isSafeInteger(v) && v >= 0) stats[k] = (stats[k] || 0) + v;
    }
    if (stats.alerts < alerts.length) stats.alerts = alerts.length;
    for (const b of c.blocks || []) {
      if (!(b.until > now) || blocked.get(b.ip)?.until > now) continue;
      blocked.set(b.ip, { until: Math.min(b.until, now + cfg.blockMs), reason: b.reason });
      done.blocks++;
    }
    for (const l of c.locks || []) {
      if (!(l.until > now) || locked.get(l.user)?.until > now) continue;
      locked.set(l.user, { until: Math.min(l.until, now + cfg.lockMs), reason: l.reason });
      done.locks++;
    }
    for (const s of c.attackers || []) {
      if (ipStats.has(s.ip)) continue;
      ipStats.set(s.ip, {
        ip: s.ip, attempts: s.attempts, failures: s.failures, successes: s.successes, requests: s.requests, alerts: s.alerts,
        users: new Set(), ports: new Set(), usersBefore: s.users, portsBefore: s.ports,
        firstSeen: s.firstSeen ?? now, lastSeen: s.lastSeen ?? now,
      });
      done.sources++;
    }
    return done;
  }

  function snapshot(now = lastTs) {
    const attackers = [...ipStats.values()]
      .map((s) => ({
        ip: s.ip, attempts: s.attempts, failures: s.failures, successes: s.successes, users: s.users.size + (s.usersBefore || 0), ports: s.ports.size + (s.portsBefore || 0), requests: s.requests || 0,
        alerts: s.alerts, firstSeen: s.firstSeen, lastSeen: s.lastSeen, blockedUntil: isBlocked(s.ip, now)?.until || null,
      }))
      .sort((a, b) => b.alerts - a.alerts || b.attempts - a.attempts)
      .slice(0, 50);
    return {
      stats: { ...stats },
      attackers,
      blocked: [...blocked.entries()].filter(([, b]) => b.until > now).map(([ip, b]) => ({ ip, ...b })),
      locked: [...locked.entries()].filter(([, l]) => l.until > now).map(([user, l]) => ({ user, ...l })),
      alerts: alerts.slice(-200),
      config: cfg,
    };
  }

  return { ingest, isBlocked, isLocked, noteBlockedAttempt, unblock, snapshot, restore, config: cfg, alerts };
}

function mergeConfig(base, over) {
  const out = {};
  for (const [k, v] of Object.entries(base)) {
    out[k] = v && typeof v === 'object' ? { ...v, ...(over[k] || {}) } : (k in over ? over[k] : v);
  }
  return out;
}

// '"a"', '"a" and "b"' or '"a", "b" and 3 more', so a long list never crowds out the rest of an alert line.
function quoted(names) {
  const q = names.slice(0, 2).map((n) => `"${n.slice(0, 40)}"`);
  if (names.length > 2) return `${q.join(', ')} and ${names.length - 2} more`;
  return q.join(' and ');
}

export function fmtSpan(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, '0')}s`;
  return `${Math.floor(s / 3600)}h ${String(Math.floor((s % 3600) / 60)).padStart(2, '0')}m`;
}
