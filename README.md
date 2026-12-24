# Tripline

**Try to break in. It is watching.**

Tripline is a live attack detection lab. It runs a login page you are allowed to attack, then catches you in real time: brute force, password spraying, distributed attacks, login injection and port scans. Every alert is mapped to MITRE ATT&CK, explained in plain language, and answered automatically by blocking the attacker or locking the account.

You can attack it with its own simulator or with real tools (Hydra, curl, nmap), and you can point the same engine at a real server's SSH log, nginx / Apache access log, or Windows Security log. Every investigation can be exported as a Markdown incident report, ready for a ticket.

**[Try the demo in your browser](https://abdulrasheed03.github.io/tripline/)**: guess the admin password and watch yourself get blocked. No install.

![Tripline dashboard during an attack](docs/screenshot.png)

## What it catches

| Attack | Rule | MITRE ATT&CK | Response |
|:--|:--|:--|:--|
| Brute force | 8 failed logins on one account from one address within 60 s | T1110.001 | Block the address |
| Password spraying | One address tries 5 or more accounts, 3 tries or fewer each, within 5 min | T1110.003 | Block the address |
| Distributed brute force | 12 or more failures on one account from 4 or more addresses within 5 min | T1110 | Lock the account (blocking one address would not help) |
| Low and slow brute force | 20 failures from one address within an hour, never fast enough to trip the burst rule | T1110.001 | Block the address |
| Possible compromise | A successful login from an address that just failed 5 or more times | T1078 | **Critical.** Block the address and lock the account |
| Login injection | SQL, script, template or NoSQL syntax in the username or password | T1190 | Block the address |
| Port scan | One address connects to 4 or more decoy ports within 60 s | T1046 | Block the address |
| Decoy touch | Any connection to a decoy service | T1046 | Note only (low) |

From web server access logs (nginx, Apache):

| Attack | Rule | MITRE ATT&CK | Response |
|:--|:--|:--|:--|
| Vulnerability scanner | User-Agent of sqlmap, Nikto, Nuclei, gobuster, ffuf, wpscan and 20 more | T1595.002 | Block the address |
| Directory brute forcing | 20 requests for missing pages from one address within 60 s | T1595.003 | Block the address |
| Web login brute force | 10 POSTs to a login page (`wp-login.php`, `xmlrpc.php`, `/login`, `/signin`, `/users/sign_in`, `Login.aspx` and similar) from one address within 60 s, whatever the status. A lone redirect among the failures is called out as a possible successful login | T1110 | Block the address |
| Injection or traversal in a URL | SQL, script, command or path traversal syntax, after URL decoding (twice, to catch double encoding) | T1190 | Block the address |
| Java RCE exploit (Log4Shell, Spring4Shell) | A `${jndi:...}` lookup in the URL, User-Agent or Referer, found even when disguised as `${${lower:j}ndi:...}`, `${${::-j}${::-n}di:...}` or `${env:X:-j}`. Or a `class.module.classLoader` parameter. The alert names the CVE and the callback host to hunt for | T1190 | **Critical.** Block the address, whatever the status code |
| Probe for secrets | Requests for `.env`, `.git/config`, database dumps, `phpinfo.php`, `server-status` and similar | T1083 | Alert |
| Secret file served | Any of those answered with 2xx | T1552.001 | **Critical.** Block the address. Its own alert per file, so later probes can never bury it. Admin pages (`phpmyadmin`, `server-status`, `phpinfo.php`) still alert but do not block, so an admin is not locked out of their own server |
| Web shell uploaded | A `PUT` that writes a server-side script (`.php`, `.jsp`, `.aspx` and similar) and is answered 2xx. Upload filter tricks are seen through: `shell.jsp/` and `shell.jsp%20` (Tomcat CVE-2017-12617), `shell.asp;.jpg` (IIS), a null byte and `::$DATA` | T1505.003 | **Critical.** Block the address |
| Web shell upload attempt | The same `PUT`, refused by the server. One alert lists every script the address tried | T1190 | Block the address |
| Web shell used | A script answered 2xx and has no business existing: it sits in an upload or image folder (`wp-content/uploads`, `uploads`, `images`, `tmp` and similar), has a well-known shell name (`c99`, `r57`, `wso`, `b374k`, `cmd.jsp`, `tomcatwar.jsp`), or was written by a `PUT` earlier in the log. The alert says how the shell got there and lists the commands sent in the query (`cmd=whoami`) | T1505.003 | **Critical.** Block the address |

From the Windows Security log (event IDs 4625, 4624 and 4740), every login rule above works on RDP, SMB and console logons. On a domain controller, Kerberos (4768, 4771) and NTLM (4776) password checks feed the same rules, so a Kerberos password spray or an NTLM brute force is caught too. Plus:

| Attack | Rule | MITRE ATT&CK | Response |
|:--|:--|:--|:--|
| Windows locked an account | Event 4740, with the failed logons Tripline saw for that account just before it | T1110 | Alert (Windows already locked it) |
| Kerberoasting | One address gets RC4 or DES service tickets (4769) for 3 or more service accounts within 10 min. AES tickets, computer accounts and `krbtgt` renewals are ignored | T1558.003 | Block the address |
| AS-REP roasting | Any ticket issued without pre-authentication (4768 with PreAuthType 0). One alert lists every account the address collected | T1558.004 | Block the address |
| Event log cleared | Event 1102 (Security log) or 104 (System log and others). One alert per computer names every log that was wiped | T1070.001 | **Critical.** Alert, linked to the break-in when the same account was just guessed |
| Service runs a command (PsExec style) | A new service (7045 or 4697) whose program is the PsExec helper, a random 8 letter program in the Windows folder (Impacket psexec), `%COMSPEC% /c` or `cmd /c` (Impacket smbexec), PowerShell or encoded PowerShell, `rundll32`, `mshta` and similar, a file on an admin share, or a program in a temp or user folder | T1569.002 | **Critical.** Alert, linked to the break-in when the account that installed it was just guessed |
| New service installed | Any other new service (7045 or 4697). Both events for one install are one alert | T1543.003 | Alert (check it against a change ticket), linked to the break-in the same way |
| Scheduled task runs a command (atexec style) | A new scheduled task (4698) whose action is a shell one-liner with a redirect or a chain (`cmd.exe /C whoami > %windir%\Temp\x.tmp 2>&1`, Impacket atexec), encoded PowerShell, PowerShell that downloads code or hides its window, `mshta`, `regsvr32`, `certutil`, `rundll32` and similar, a file on an admin share, or a program in a temp folder. Every action in the task is checked | T1053.005 | **Critical.** Alert, linked to the break-in when the account that made the task was just guessed |
| Scheduled task deleted right after it was created | A 4699 for a task Tripline saw being created (4698) on the same computer less than 10 minutes earlier. Impacket atexec deletes its task about a second after it runs. The alert says how long the task lived and repeats what it ran. Deleting an old task, or one this log never saw being made, is ignored | T1070.009 | Alert, linked to the break-in when the account that made or deleted the task was just guessed |
| Scheduled task changed to run a command | An existing task (4702) whose new action is a command line, checked with the same list as a new task. Rewriting a built-in task such as `\Microsoft\Windows\Defrag\ScheduledDefrag` is quieter than making a new one, because nothing new appears in Task Scheduler. When Tripline saw the task before, the evidence shows what it ran before | T1053.005 | **Critical.** Alert, linked to the break-in when the account that changed it was just guessed |
| Scheduled task changed to run a different command | A task Tripline saw being made or changed now runs something else, or any task changed by an account that was just guessed. A 4702 that only moves a trigger or a setting, and an updater refreshing a task this log never saw, stay quiet and are only counted | T1053.005 | Alert (compare the old and new command), linked to the break-in the same way |
| New scheduled task created | Any other new task (4698). The evidence says who it runs as (SYSTEM or an account) and whether it is hidden. A script in `C:\Scripts`, `cmd /c backup.bat` and updaters in AppData (OneDrive, Teams) land here, not in the critical rule | T1053.005 | Alert (check it against a change ticket), linked to the break-in the same way |
| New user account created | Event 4720. One alert per creator per computer, so an admin's joiner and an intruder's account never share one. When the new account then joins a privileged group, that alert says how many minutes old it is, and puts its name back where the local group event only had a SID | T1136 | Alert (check it against a joiner ticket), linked to the break-in when the creator was just guessed |
| Logon with alternate credentials (pass-the-hash hint) | Event 4624 with logon type 9 through the `seclogo` service and the Negotiate package. This is what mimikatz `sekurlsa::pth` leaves when it starts a process with a stolen password hash. It is also what an admin's `runas /netonly` writes, so on its own it is only a medium alert. Machine accounts, services and other logon processes are ignored | T1550.002 | Alert. **High** (Alternate credentials used after a break-in) when the account was just guessed, and then it carries the attacker's address |
| Another account's credentials used after a break-in | Event 4648 (a logon with explicit credentials) where the account that did it, or the account whose credentials it used, was just guessed. The alert names both accounts and the server. A 4648 on its own is routine and is only counted | T1078 | **High.** Alert, carries the attacker's address |
| One user tried many accounts' credentials | 4648: one signed-in account on one computer uses 5 or more other accounts within 5 minutes, as a password spray run from inside does. Windows' own 4648 events (computer accounts, services) are ignored | T1110.003 | Alert |
| Account added to a privileged group | Events 4728, 4732, 4756 for Administrators, Domain Admins, Enterprise Admins, Schema Admins, Backup, Account, Server and Print Operators, Group Policy Creator Owners, Key Admins and DnsAdmins. Matched by SID, so it works on Windows in any language. One alert per group per computer lists every new member | T1098.007 | Alert (check it against a change ticket), linked to the break-in when the account that made the change or was added was just guessed |

Every alert in the dashboard has a "why this matters and what to do" section written for the analyst on shift.

The **Attacker timeline** below the alerts tells each attacker's story in order. Pick an address, or click it in the Sources table, and it lists every alert that address raised with the time since its first one: for example eight wrong passwords at +0s, the login at +9s, PsExec at +39s, a backdoor admin at +1m 49s and the wiped logs at +3m 39s. Windows changes made after a break-in are linked to the address that broke in, so they land in the same story. A line on top names the stages in ATT&CK order (Credential Access, then Initial Access, then Execution...) and the computers touched.

## Demo it in one minute

You need [Node.js](https://nodejs.org) 20 or newer. There are no packages to install.

```bash
git clone https://github.com/AbdulRasheed03/tripline
cd tripline
node cli/tripline.mjs serve
```

Open http://localhost:3000. In a second terminal, attack it:

```bash
node cli/tripline.mjs attack tour     # scan, injection, brute force, spray, distributed
```

Then untick **Auto-block attackers** on the dashboard and run `attack brute` again. This time the attacker cracks `admin`, and Tripline raises a critical *Successful login after many failures* alert. Detection still works when prevention is switched off, which is how most real breaches are found.

| Scenario | What it does |
|:--|:--|
| `scan` | Connects to a range of ports, including the decoys |
| `brute` | Top 20 leaked passwords against `admin` |
| `spray` | 3 seasonal passwords against 10 accounts |
| `distributed` | 6 addresses take turns guessing `aina` |
| `injection` | Classic login-bypass payloads |
| `slow` | One guess every 9 seconds, about 3 minutes |
| `tour` | All of the above except `slow` |

Each simulated attacker uses its own loopback address (127.0.0.66, 127.0.0.77 ...), so the dashboard shows separate sources without faking any headers.

### Attack it with real tools

Tripline does not care what is attacking it:

```bash
# Hydra against the portal form
hydra -l admin -P wordlist.txt -s 3000 127.0.0.1 http-post-form "/login:username=^USER^&password=^PASS^:F=Invalid"

# curl by hand
curl -d "username=admin&password=guess" http://127.0.0.1:3000/login

# nmap connect scan across the decoys (FTP 2121, SSH 2222, Telnet 2323, VNC 5901, Elasticsearch 9201)
nmap -sT -p 2000-10000 127.0.0.1
```

A SYN scan (`nmap -sS`) never completes the handshake, so the decoys do not see it. That is a real limitation of connection-level honeypots, and it is why the README says `-sT`.

The portal page is at http://localhost:3000/portal. The demo accounts and their passwords are in [src/labdata.js](src/labdata.js) on purpose.

## Watch a real server

The same engine reads OpenSSH logs from `/var/log/auth.log` (Debian, Ubuntu) or `/var/log/secure` (RHEL), in classic syslog or ISO timestamp format.

```bash
# Alerts in the terminal as they happen
sudo node cli/tripline.mjs watch /var/log/auth.log

# Live dashboard fed by the real log
sudo node cli/tripline.mjs serve --watch /var/log/auth.log

# Investigate a saved log after the fact
node cli/tripline.mjs replay samples/auth.log
```

The same commands read nginx and Apache access logs, and Tripline tells the formats apart on its own:

```bash
node cli/tripline.mjs replay /var/log/nginx/access.log
node cli/tripline.mjs replay samples/access.log --md > incident.md   # Markdown incident report
```

The included [samples/access.log](samples/access.log) has an sqlmap run, a gobuster burst, someone fetching `/.git/config` (and getting it), a path traversal attempt, a disguised Log4Shell payload in a User-Agent and a Spring4Shell probe from IPv6, mixed with normal visitors whose URLs only *look* dangerous (`/blog/union-select-guide`, `?q=O'Brien`, a blog post about Log4j). Tripline flags every attacker and none of the visitors.

The incident report has a summary, the alerts ordered by severity with MITRE links, the analyst guidance for each, a timeline for every address with more than one alert, the sources and a block list. Text that came from the attacker is always neutralised (no backticks, pipes or newlines, and inside a code span), so a hostile username or URL cannot inject links or fake sections into your ticket. The dashboard has the same report on its **Incident report** button.

`replay` exits with code 2 when it finds anything high or critical, so it can run from cron or CI. The included [samples/auth.log](samples/auth.log) has a root brute force, an invalid-user spray, a low and slow attacker, a weak `deploy` account that gets cracked, and a real admin who mistypes once. Tripline raises exactly one alert per attacker and nothing for the admin.

```
samples/auth.log: 82 login events over 1h 07m, 4 alert(s)

 HIGH  Brute force against one account  T1110.001
       34 failed logins for "root" from 203.0.113.45 in 60s
 HIGH  Password spraying across many accounts  T1110.003
       198.51.100.23 tried 10 different accounts (1 or fewer attempts each)
 CRITICAL  Successful login after many failures  T1078
       "deploy" logged in from 198.51.100.61 after 7 failures from that address
 MEDIUM  Low and slow brute force  T1110.001
       25 failed logins from 203.0.113.200 over 1h 00m, never fast enough to trip the burst rule
```

### Turn the blocks into firewall rules

Tripline only refuses logins inside its own lab. To block the same attackers on a real server, ask `replay` for firewall commands. It prints them and never runs them, so you can read the script first:

```bash
node cli/tripline.mjs replay samples/auth.log --firewall nftables > block.sh   # or ufw, fail2ban, iptables
```

```
nft add table inet tripline
nft add chain inet tripline input '{ type filter hook input priority -10; policy accept; }'
nft add set inet tripline blocked4 '{ type ipv4_addr; }'
nft add rule inet tripline input ip saddr @blocked4 drop
nft add element inet tripline blocked4 '{ 203.0.113.45 }'   # brute-force
...
```

The dashboard has the same export: pick a format next to **Firewall commands** and it downloads the current blocks as a `.txt` file (plain text on purpose, so nobody runs it by double-clicking). In the browser demo you get real commands for the simulated attackers. In the live lab every attacker is on `127.0.0.x`, so the file lists them as skipped, because blocking loopback would cut the machine off from itself.

* The list is every address the engine decided to block, one line each, with the rule as a comment. The real admin in the sample is not on it.
* `nftables` puts everything in its own `tripline` table, so `nft delete table inet tripline` undoes it all. `ufw` uses `prepend` so the deny sits above any allow rule. `fail2ban` bans through an existing jail (`--jail sshd` by default). `iptables` writes `ip6tables` lines for IPv6.
* Log text is written by attackers, so an address must pass a strict IPv4 or IPv6 check before it can appear in a command. A line such as `203.0.113.7; rm -rf /` is skipped and shown as a comment. Loopback and `0.0.0.0` / `::` are skipped too, so the commands can never lock the machine out of itself. IPv4-mapped IPv6 folds into the plain address.
* Alerts that do not block (secret probes, decoy touches, Windows lockouts, distributed brute force, which locks the account instead) are not in the list. `--no-block` gives an empty list.

### Save a case and open it again

A replay of a big log can take a while, and the results vanish when the command ends. Add `--save` and Tripline writes what it found to a case file: the alerts, the blocks, the account locks and the busiest sources. Open it again later with the same `replay` command. Nothing is detected twice, and the incident report and firewall commands come out exactly as they did the first time.

```bash
node cli/tripline.mjs replay /var/log/nginx/access.log --save case-0412.jsonl
node cli/tripline.mjs replay case-0412.jsonl                       # the alerts again, exit code 2 still means high or critical
node cli/tripline.mjs replay case-0412.jsonl --md > incident.md    # the same incident report
node cli/tripline.mjs replay case-0412.jsonl --firewall ufw        # the same block commands
```

* The file is JSON Lines: a header line, then one record per alert, block, lock and source. You can `grep` it, read it with `jq`, or ship it to a SIEM.
* It keeps findings, not passwords. Alerts never held passwords in the first place, and the rule's advice text is not saved at all.
* A case file can be edited by anyone who can reach it, so opening one is treated like reading a log. Every field is checked and cut to size. Broken lines and unknown rules are skipped and counted. The title, severity, MITRE technique and advice always come from Tripline's own rule table, so an edited file cannot turn a critical alert into an info one. Addresses still pass the strict check before they reach a firewall command, and the report still escapes every value.
* `--save` refuses to overwrite the log you are replaying.

**In the dashboard.** The **Case files** box has two buttons, and both work in the live lab and in the browser demo on GitHub Pages.

* **Save case file (.jsonl)** saves what the lab has found so far, in the same format as `replay --save`. It keeps the blocks and locks that are still active.
* **Open case file** shows a saved case in place of the lab: its alerts with date and time, its totals and the sources that raised alerts. The incident report and firewall buttons then use the case, so they give the same output as `replay case.jsonl --md` and `--firewall`. **Back to the lab** returns to the live view. The lab keeps running underneath.
* The file is read in your browser and never uploaded. It goes through the same checks as on the command line, and everything in it is shown as plain text, never as HTML. A log or any other file that is not a case gets a short message saying so, and a file over 20 MB is refused.

**Let the live lab save as it goes.** Start the lab with `--save` and it keeps a case file up to date while it runs. Stop it, or let it crash, and start it again with the same file: the earlier alerts are back on the dashboard, and the blocks and account locks that were still running carry on.

```bash
node cli/tripline.mjs serve --save lab-case.jsonl
```

* The file is written a quarter of a second after each new alert, block or lock, to a temporary file first and then renamed, so a crash never leaves half a case behind.
* Earlier alerts come back closed. If the same attacker returns after the restart, that is a new alert with the next number.
* A block or lock that ran out while the lab was down stays gone. One that is still running comes back for no longer than a normal block, so an edited file cannot block an address for ever.
* **Reset** on the dashboard clears the file too, so a reset lab does not come back with the old alerts.
* `--save` refuses to start on a file that is not a case file, so it never overwrites a log, and it refuses the file you pass to `--watch`.
* The saved file opens like any other case: `replay lab-case.jsonl --md` gives the incident report.

### Windows servers and workstations

Export the Security log from an elevated PowerShell, then replay it. Two formats work:

```powershell
# XML, one event per line (also works with tripline watch)
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102,4624,4625,4648,4728,4732,4740,4756,4768,4769,4771,4776} -MaxEvents 20000 | ForEach-Object { $_.ToXml() } | Out-File -Encoding utf8 security.xml

# JSON (Select-Object matters: without it every field becomes a type name, and Tripline tells you so)
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102,4624,4625,4648,4728,4732,4740,4756,4768,4769,4771,4776} -MaxEvents 20000 | Select-Object TimeCreated, Id, MachineName, Properties | ConvertTo-Json -Depth 4 | Out-File security.json

node cli/tripline.mjs replay security.xml
```

New accounts, new services, new scheduled tasks and wiped logs are spread over two logs. To catch them too, add 4697, 4698, 4699, 4702 and 4720 to the Security list (4698, 4699 and 4702 need "Audit Other Object Access Events" turned on), and export the System log as well. Put both in one file so the break-in and what came after it land in the same report:

```powershell
$ev  = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102,4624,4625,4648,4697,4698,4699,4702,4720,4728,4732,4740,4756} -MaxEvents 20000)
$ev += @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=104,7045} -MaxEvents 2000 -ErrorAction SilentlyContinue)
$ev | Sort-Object TimeCreated | ForEach-Object { $_.ToXml() } | Out-File -Encoding utf8 server.xml
```

Event Viewer's **Save All Events As... > XML** and `wevtutil qe Security /f:xml` work too, and so do UTF-16 files from Windows PowerShell 5.1.

How the events are read:

* **4625** (failed logon) becomes a failed login from `IpAddress`. SubStatus `0xC0000064` marks an account that does not exist, like "invalid user" in SSH.
* **4624** (successful logon) becomes a success, so a brute force that ends in a logon raises the critical **Successful login after many failures** alert. Logons Windows makes for itself are dropped first: service, batch and system logon types, `SYSTEM` and the service accounts, machine accounts ending in `$`, `ANONYMOUS LOGON`, and the `DWM-` and `UMFD-` virtual accounts. Without this, a quiet server logs thousands of "successes" an hour.
* **1102** (the audit log was cleared) raises the critical **A Windows event log was cleared**. Its fields live in a `<UserData>` block instead of `<EventData>`, and Tripline reads both. The alert names the account that did it and the computer. **104** in the System log does the same for the System log (or whichever log its `<Channel>` names). Drivers and other programs also write their own event 104, so a 104 that does not name a cleared log is ignored. An intruder who wipes both gets one alert that lists both.
* **4720** (user account created) raises **New user account created**. Computer accounts ending in `$` are skipped. Tripline remembers the new account's SID, because a local group change (4732) names the member by SID only. So when the new account lands in Administrators, that alert shows its name and says "an account created 10s earlier".
* **7045** (System log) and **4697** (Security log) both mean a service was installed. A service runs as SYSTEM and starts with the computer, so it is a favourite way to stay in, and PsExec, Impacket and similar tools create one just to run a single command. When the program path is really a command line (`%COMSPEC% /Q /c ...`, `cmd /c`, `powershell -enc`, `rundll32`, `mshta`), the PsExec helper (`PSEXESVC`), a random 8 letter program in the Windows folder, a file on an admin share or a program in a temp or user folder, Tripline raises the critical **Service created to run a command (PsExec style)**. Any other new service is a medium **New service installed**. When both events describe one install, they make one alert. Only 4697 names the account, so only 4697 can link the install to a break-in.
* **4698** (a scheduled task was created) carries the whole task definition as XML. Tripline reads only what each `<Exec>` action runs (`<Command>` plus `<Arguments>`), who it runs as (`<UserId>`, with `S-1-5-18` shown as SYSTEM) and whether it is `<Hidden>`. The definition is attacker text, so it is searched, never parsed as markup, and cut to size. Impacket atexec creates a task that runs `cmd.exe /C <command> > %windir%\Temp\<random>.tmp 2>&1` as SYSTEM and deletes it a second later, so the 4698 is often the only trace. The command check is tuned for tasks: admins schedule PowerShell scripts and `cmd /c` batch files all the time, so those only count when they redirect output, chain commands, are encoded, download code or hide their window. A task with a COM handler instead of a program is a medium alert that says so.
* **4699** (a scheduled task was deleted) is matched by name to the 4698 that made the task on the same computer. When the task lived less than 10 minutes (`taskLifetime.maxMs`), Tripline raises **Scheduled task deleted right after it was created**, with how long it lived and what it ran. That is the other half of atexec: make a task, run one command as SYSTEM, delete the task. Real software keeps its tasks, and an admin deleting an old task is housekeeping, so a 4699 with no recent 4698 is only counted.
* **4702** (a scheduled task was updated) carries the new definition (`TaskContentNew`), read the same way as a 4698. Windows writes it every time a trigger or a setting changes, so Tripline compares the new command with the one it last saw for that task on that computer. Same command: nothing new runs, and it is only counted. A command line (the same list as a new task) raises the critical **Scheduled task changed to run a command**. A different command on a task Tripline saw before, or any change by an account that was just guessed, raises the medium **Scheduled task changed to run a different command**, with the old and new command side by side. A task first seen in a 4702 was made before the log starts, so deleting it later never counts as short lived.
* **4728**, **4732** and **4756** (member added to a global, local or universal security group) raise **Account added to a privileged group**, but only for groups that control the computer or the domain. Groups are matched by SID first (`S-1-5-32-544` is Administrators in every language, and Domain Admins always ends in `-512`), then by English name. A new starter added to `Finance Share` is not an alert. When the change is made by the computer account itself (`FS02$`), the evidence says so, because that is also what Group Policy looks like.
* **4624** with logon type `9` (NewCredentials), logon process `seclogo` and package `Negotiate` means an account started something with other credentials. Pass-the-hash tools such as mimikatz `sekurlsa::pth` leave exactly this, because they start a process with a stolen NTLM hash and the logon is made through the Secondary Logon service. It is not a login to this computer, so it never counts as a success. The account named is the one that asked, not the one whose hash was used: Windows 10 and Server 2016 and later also write that one in the same event (**Network Account Name**), and the alert shows it. Tripline raises the medium **Logon with alternate credentials (possible pass-the-hash)**, because an admin's `runas /netonly` writes the same event. When the account was guessed within the hour, it raises the high **Alternate credentials used after a break-in (pass-the-hash hint)** and carries the attacker's address. Machine accounts, services, other logon processes and other logon types are left alone.
* **4648** (a logon was attempted using explicit credentials) says who used whose name and password, and against which server. Windows writes it all the time, so Tripline first drops the ones from computer accounts, services and the `DWM-` accounts, and people typing their own password again. What is left is only counted, unless the account that did it or the account it used was guessed within the hour (high, **Another account's credentials used after a break-in**), or one account goes through 5 others in 5 minutes (high, **One user tried many accounts' credentials**). Change `explicitSpray` in [src/engine.js](src/engine.js) to tune that.
* If any of these comes within an hour of a **Successful login after many failures** for the same account, the alert says how long after the break-in it happened and carries the attacker's address. That is the whole story in one report: guessed, logged in, made itself an admin, wiped the log.
* **4740** (account locked out) raises **Windows locked an account**. On a domain this event is written on the domain controller, and it names the caller computer instead of an address.
* **4771** (Kerberos pre-authentication failed) with status `0x18` is a wrong password. **4768** (Kerberos ticket requested) with status `0x6` is a name that does not exist, which is how tools enumerate accounts, and status `0x0` is a success. Status `0x12` (account disabled or locked) counts as a failure in both, because an attacker who keeps going after a lockout is still guessing.
* **4776** (NTLM credential validation) with `0xC000006A` (wrong password), `0xC0000064` (no such account), `0xC0000234` (locked) or `0xC0000072` (disabled) is a failure, and `0x0` is a success. This event has no address, only the computer name the client sent, so the source shows as `host:KALI`. Firewall export skips it, because a name is not an address.
* **4769** (Kerberos service ticket requested) only matters when the ticket uses RC4 (`0x17`, `0x18`) or DES (`0x1`, `0x3`), because only those can be cracked offline quickly. Kerberoasting tools ask for RC4 on purpose. Modern Windows asks for AES, so AES tickets are dropped, as are computer accounts ending in `$`, `krbtgt` renewals and failed requests. The requester (`lina@CORP.EXAMPLE`) is shown without its realm.
* **4768** with `PreAuthType` `0` and status `0x0` means the account has "Do not require Kerberos preauthentication" set, and the domain controller handed out a crackable answer to whoever asked. That raises **AS-REP roasting** and is never counted as a successful login, because the asker never proved they knew the password.
* Other Kerberos and NTLM codes are a broken client, not a guess, and are skipped: clock skew (`0x25`), an expired password (`0x17`, `0xC0000071`) and the like. So are computer accounts ending in `$`, whose pre-authentication fails whenever their machine password drifts out of sync.
* Account names are compared without case, because `Administrator` and `ADMINISTRATOR` are the same account to Windows. `::ffff:203.0.113.5` and `203.0.113.5` count as one source. A console logon has no address and shows as `local`.

The included [samples/security.xml](samples/security.xml) has an RDP brute force on Administrator that ends in a lockout, an SMB password spray, a `backup` account that is guessed and then logs in, a user with one RDP typo, and the usual background noise from Windows itself. Tripline flags the three attackers and nothing else.

[samples/dc-security.xml](samples/dc-security.xml) is a domain controller: a Kerberos password spray from 203.0.113.45 that guesses `farid` correctly, Kerberos account enumeration from 198.51.100.23, and an NTLM brute force on `svc-backup` from a computer called KALI. The noise is a user with one typo, a laptop with a wrong clock and a workstation whose machine password drifted. Again, only the three attackers are flagged.

[samples/dc-roasting.xml](samples/dc-roasting.xml) has a Kerberoast by the domain user `lina` from 203.0.113.61 (RC4 tickets for four service accounts in five seconds) and AS-REP roasting of `legacy-scan` and `m.tan` from 198.51.100.40. The noise is a user with AES tickets, a print app that only speaks RC4 and renews its one ticket every three minutes, another old app, and a workstation's machine account. Only the two attackers are flagged.

[samples/persistence.xml](samples/persistence.xml) is what comes after a break-in. 203.0.113.70 guesses the `helpdesk` password over RDP and logs in, adds `helpdesk` to Administrators, then clears the Security log. The noise is an admin adding a new starter to a file share group and a user with one typo. Tripline raises four alerts, all pointing at 203.0.113.70.

[samples/backdoor.xml](samples/backdoor.xml) goes further, on a server called APP01. 198.51.100.23 guesses the `backup` password over SMB, runs PsExec (one install logged as both 4697 and 7045), creates `support01` and puts it in Administrators, runs an Impacket smbexec style command service, then clears the Security and System logs. The noise is an admin installing a backup agent and creating a new starter's account, a driver writing its own event 104, and a user with one typo. The admin's work raises two medium alerts to check against a ticket. Everything else points at 198.51.100.23, except the smbexec service: only the System log saw it, and 7045 does not say who installed it.

[samples/schtasks.xml](samples/schtasks.xml) is a web server, WEB02. 203.0.113.88 guesses the `deploy` password over RDP and logs in, creates an Impacket atexec style task that runs `whoami` into a temp file, deletes it two seconds later, then makes a hidden task with a `Microsoft` style name that downloads a PowerShell script. The noise is an admin's nightly backup script and log rotation task, the same admin deleting an old task, a user's OneDrive updater task and a user with one typo. The three ordinary tasks are medium alerts to check against a ticket. Both attacker tasks are critical, the deleted one also raises a high alert, and all three point at 203.0.113.88.

[samples/taskchange.xml](samples/taskchange.xml) is an application server, APP01. 203.0.113.140 guesses the `svc-sql` password over SMB, logs in, and rewrites the built-in `\Microsoft\Windows\Defrag\ScheduledDefrag` task to run hidden, encoded PowerShell as SYSTEM. No new task appears. The noise is an admin who makes an inventory task, moves its start time (quiet) and later points it at a new script (medium), the Google updater refreshing its own task (quiet) and a user with one typo. Only the rewritten task is critical, and it points at 203.0.113.140.

[samples/passthehash.xml](samples/passthehash.xml) is a file server, FS01. 203.0.113.160 guesses the `jsmith` password over RDP and logs in. Two minutes later `jsmith` starts a process through `seclogo` with another account's credentials. The noise is a DBA who runs `runas /netonly` (a medium alert with no address: the same event, but no break-in before it), a backup tool that logs on with logon type 9 through another process, the computer's own `seclogo` logon and a user with one typo. Windows also logged whose credentials were used (`administrator`, against DC01), so the attacker gets a second high alert that names it. Both point at 203.0.113.160. The DBA's own 4648 and the one Windows writes for itself stay quiet.

## How it works

```
  attacker ──HTTP──▶ portal /login ──┐
  attacker ──TCP───▶ decoy ports ────┤
  sshd ──────────▶ auth.log (tail) ──┤
                                     ▼
                          detection engine  (src/engine.js, pure function of events)
                                     │
                    alerts + actions │  block address / lock account
                                     ▼
              Server-Sent Events ──▶ dashboard (web/)
```

* **The engine is pure.** Events go in, alerts and actions come out. It never reads the clock or touches the network; time comes from each event. That is what lets the same file run in the live server, the log watcher, the browser demo and the tests, and it makes every rule replayable.
* **Passwords never reach the engine.** The login handler checks the password, looks for injection patterns, and throws it away. The engine only sees the username, the address, success or failure, and the *name* of an injection pattern. A test sends a password nine times and then searches the server's state for it.
* **One alert per attack, not per attempt.** Repeat hits update the open alert. Each rule keeps its alert open for its own window, so a slow attacker guessing every 2.5 minutes for an hour produces one alert. The first version raised a fresh alert every few guesses (seven for the sample log); the test that caught it is still there.
* **Block or lock, depending on the attack.** Blocking one address stops a brute force but not a distributed one, so that rule locks the account instead.
* **The dashboard treats attacker input as hostile.** Usernames like `<script>alert(1)</script>` are inserted as text, never HTML, and a strict Content Security Policy blocks inline scripts.

## Safety

* The lab listens on `127.0.0.1` only, unless you pass `--host`, which prints a warning.
* The attack simulator refuses any target that is not this machine. There is a test for that.
* The control endpoints (reset, auto-block switch, run scenario) only answer requests from this machine.
* Only attack systems you own or have written permission to test.

## Limitations

These are deliberate trade-offs, and they are worth knowing before trusting any detector:

* **Shared addresses.** Many users behind one office NAT or mobile carrier look like one source. A busy office can trip the brute force rule. Real deployments allow-list known egress addresses.
* **Thresholds are guesses.** 8 failures per minute suits a small portal. Tune them in [src/engine.js](src/engine.js) (`DEFAULTS`) for your traffic.
* **State is in memory unless you ask.** Restarting the live server forgets blocks and history, unless it was started with `serve --save`. Even then only findings are kept: the short memory the rules use (the last few minutes of failed logins per address) starts empty, so an attacker who was half way to the threshold starts again from zero. Nothing is shared across servers.
* **No geolocation or reputation.** Impossible-travel and known-bad-IP checks need online services, which this lab avoids.
* **NTLM names a computer, not an address.** The workstation name in event 4776 is whatever the client chose to send, so an attacker can change it or leave it empty. Use it as a lead, and find the real address in DHCP, DNS or the 4624 on the target server.
* **Kerberoasting one account stays under the threshold.** A careful attacker who asks for a single RC4 ticket looks like the legacy app that renews one ticket all day. Three services in ten minutes is the default; lower `kerberoast.services` to 1 if your domain has no RC4 at all, which is the real fix anyway.
* **Access logs only show some of a request.** Tripline sees the URL, User-Agent and Referer. Log4Shell sent in another header (such as `X-Api-Version`) or Spring4Shell sent in a POST body never reaches the log, so it cannot be seen here. A web application firewall or the application's own log covers those.
* **A wiped log only shows the wipe.** Event 1102 is the last thing written before the history disappears, so Tripline sees it only if the log was exported or forwarded before it was cleared, or after. Ship the Security log to another machine (Windows Event Forwarding or a SIEM) so the clear is not the end of the story. The same goes for the System log and event 104.
* **New services and accounts are often legitimate, and a few attacks look normal.** Every new service and account is a medium alert for a person to check. Only a command line in the service, or the link to a recent break-in, makes one stand out. An attacker who uploads a normally named program to `C:\Program Files` and installs it as a service gets only the medium alert. And 7045 does not name who installed the service, so turn on "Audit Security System Extension" to get 4697, which does.
* **Scheduled tasks are everywhere.** Updaters and admins create them every day, so every new task is at least a medium alert. An attacker who drops a normally named program in `C:\ProgramData` and schedules it gets only the medium alert, and an attacker who points an existing task at a normally named program is only a medium alert, and only when Tripline saw the task before or the account was just guessed. A task deleted more than 10 minutes after it was made, or made before the exported log starts, does not raise the deletion alert. Turn on "Audit Other Object Access Events", or 4698 is never written.
* **Pass-the-hash is only a hint here.** Logon type 9 through `seclogo` is what mimikatz `sekurlsa::pth` leaves, and it is also what an admin's `runas /netonly` and some management tools write. That is why it is only medium until the account was just guessed. The account whose hash was stolen is only named when Windows logged a Network Account Name or a 4648, and neither says whether the other computer let it in. Tools that pass a hash straight over the network (Impacket `psexec.py -hashes`, `smbexec.py`) never start a local process, so they leave no type 9 at all. Catching those needs a baseline of which computers normally log on to which servers over NTLM, which is on the Roadmap.
* **Explicit credentials are routine.** Admins use `runas` and `net use /user:` all day, so one 4648 never alerts without a break-in first. An attacker who uses one other account from a computer where nobody was seen guessing is only counted, and so is typing the guessed account's own password at another server. A script that signs in as many service accounts on purpose will raise the many-accounts alert.
* **Group changes are often legitimate.** Admins add people to Administrators every week. Tripline flags every change to a privileged group and leaves the decision to a person with the change calendar. Only the link to a recent break-in makes one stand out on its own.
* **Web shells are found by where they are and how they got there.** Access logs do not show file contents or the request body, so a shell uploaded through a normal upload form and saved outside an upload folder with an ordinary name (`/wp-content/plugins/forms/helper.php`) is invisible here. So is a shell that answers 404 on purpose. A file integrity monitor on the web root covers those. Only `PUT` is treated as an upload, because WebDAV `MOVE` and `COPY` put the new name in a header that access logs do not keep. A developer who uploads `.php` files to their own server with WebDAV will raise the upload alert, which is the right call on a public server.
* **Blocking is application level.** Tripline refuses logins; it does not change the firewall. `replay --firewall` prints `nftables`, `ufw`, `fail2ban` or `iptables` commands, but a person has to run them, on purpose.

## Tests

```bash
npm test
```

135 tests cover each rule at and just below its threshold, Log4Shell hidden behind nine real obfuscation tricks and Spring4Shell (with articles about Log4j and harmless `${...}` text that must stay quiet), web shells uploaded with PUT and used from upload folders, behind the Tomcat, IIS, null byte and NTFS stream tricks (with pictures in upload folders, `receipt.php.jpg`, REST and WebDAV PUTs, template contact forms, Magento's `/media/get.php` and failed probes that must stay quiet), firewall export (every format, the dashboard button's modules being published with the demo, IPv6, loopback never blocked, hostile "addresses" that try to smuggle in a shell command), false positives (a real admin's typo, a web user who mistypes once, page views and blog posts with "login" in the URL, passwords like `Kopi2026#` and `O'Brien` that contain SQL characters, harmless URLs that look like attacks, an admin opening phpmyadmin), the SSH, web and Windows log formats (Kerberos and NTLM on a domain controller, Kerberoasting and AS-REP roasting with a legacy RC4 app and slow ticket requests that must stay quiet, a wiped Security log and privileged group changes found by SID on Windows in any language, with ordinary groups, look-alike group names and break-ins on other accounts that must stay quiet, PsExec, Impacket and encoded PowerShell hidden in new services, with real installer paths (svchost, Program Files, a folder called "PowerShell Universal", a driver) that must stay medium, a driver's own event 104 that is not a wiped log, Impacket atexec and hidden download cradles in scheduled tasks, a built-in Microsoft task rewritten to run encoded PowerShell (with trigger changes, updaters refreshing their own tasks, tasks on another computer and an admin's change after a break-in on another account that must stay quiet), alternate credentials started through `seclogo` after a break-in (with an admin's `runas /netonly`, a type 9 logon through another process, the computer's own logon, a break-in on another account and a logon before the break-in that must stay medium or quiet), explicit credential use after a break-in and one account going through many (with Windows' own 4648 events, an admin using a few other accounts, and five uses spread over an hour that must stay quiet), an atexec task deleted two seconds after it was made (with old tasks, tasks on another computer and tasks never seen being made that must stay quiet), with an admin's PowerShell backup script, `cmd /c` on a batch file and a OneDrive updater in AppData that must stay medium, and an admin's new starter who must never be tied to an attacker, with computer accounts, clock skew and expired passwords that must not count as guesses, XML, JSON from PowerShell 5.1 and 7, UTF-16 files, Windows noise that must not count as logons), Markdown injection into the incident report, case files that save and reopen every sample with the same report and firewall commands (and tampered ones that try to downgrade a severity, add a rule, smuggle a shell command or pollute an object prototype), case files saved from the dashboard and opened in it (with logs, JSON events, empty and oversized files that must be refused, and a hostile source name that tries to sneak a command into the firewall output), the live lab saving a case file as it goes and picking it up after a hard restart (with passwords that must never reach the file, blocks that ran out while the lab was down, an edited file that tries to block an address for ever, and a log passed to --save that must never be overwritten), attacker timelines that tell a Windows break-in in order and keep the admin's own changes out of it (with a hostile account and computer name that try to fake a report section), the live feed text for every event type, and end-to-end runs against a live server: blocked mid-attack, cracked with blocking off, scans caught on the decoys, injection never logging in, passwords never leaking, path traversal refused, and the simulator refusing outside targets.

## Project layout

```
src/engine.js      Detection rules, alerting, block and lock decisions (pure, no I/O)
src/parsers.js     OpenSSH auth.log, nginx / Apache access log and JSON line parsing
src/windows.js     Windows Security events 1102, 4624 (and its logon type 9 through seclogo), 4625, 4648, 4697, 4698, 4699, 4702, 4720, 4728, 4732, 4740, 4756, 4768, 4769, 4771 and 4776, and System events 104 and 7045 (XML or Get-WinEvent JSON)
src/report.js      Incident report and attacker timelines (pure, shared by CLI and dashboard)
src/firewall.js    Block list to nftables / ufw / fail2ban / iptables commands (pure, prints only)
src/casefile.js    Save alerts, blocks and locks as a JSON Lines case file, and read one back safely (pure)
src/labdata.js     Demo accounts and attack wordlists
server/lab.mjs     Live server: portal, decoys, event stream, control API
server/attacks.mjs Attack simulator (loopback only)
cli/tripline.mjs   serve, attack, replay, watch
web/               Dashboard, browser demo lab, portal page
tests/             node --test suites
samples/auth.log   Example SSH log with four attackers
samples/access.log Example nginx log with ten web attackers (including a web shell planted with PUT and one used from an upload folder) and normal visitors
samples/security.xml Example Windows Security log with three attackers and Windows noise
samples/dc-security.xml Example domain controller log with Kerberos and NTLM attackers
samples/dc-roasting.xml Example domain controller log with Kerberoasting and AS-REP roasting
samples/persistence.xml Example server log: a break-in, a new local admin and a wiped Security log
samples/backdoor.xml Example server log: a break-in, PsExec, a backdoor admin account and two wiped logs
samples/schtasks.xml Example server log: a break-in, an atexec style task deleted 2s later and a hidden download task
samples/taskchange.xml Example server log: a break-in, then a built-in Microsoft task rewritten to run encoded PowerShell
samples/passthehash.xml Example server log: a break-in, then a process started with another account's credentials, which are named (pass-the-hash hint)
```

## Roadmap

* Golden and silver ticket hints (4769 for a service with no matching 4768 logon, odd ticket lifetimes)
* Pass-the-hash over the network (NTLM network logons from a workstation that never logs on to that server that way). The local half, logon type 9 through `seclogo`, is done.

## Licence

MIT. See [LICENSE](LICENSE).
