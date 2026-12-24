# Changelog

## 1.20.0 (2026-12-24)

### Added
* **Alerts now say whose credentials were used.** A logon with alternate credentials (4624 type 9) carries a "Network Account Name" on Windows 10, Server 2016 and later. Tripline reads it, so the pass-the-hash alerts name the account, for example "jsmith started something with the credentials of administrator".
* **Event 4648** (a logon was attempted using explicit credentials) is now read, from XML and JSON.
* New rule **Another account's credentials used after a break-in** (T1078, high). It fires when the account that did it, or the account whose credentials were used, was guessed within the last hour. It names the accounts and servers and carries the attacker's address.
* New rule **One user tried many accounts' credentials** (T1110.003, high). One signed-in account on one computer uses 5 or more other accounts within 5 minutes (`explicitSpray`).
* A 4648 is routine, so on its own it is only counted. Computer accounts, services, the virtual accounts and people typing their own password again are dropped.
* The incident report, case files and live feed include explicit credential use.
* `samples/passthehash.xml` now names the network account and has 4648 events, including a DBA's and the one Windows writes for itself. The README export commands include 4648.
* 6 tests (135 in total), including false-positive guards for an admin using a few other accounts, five uses spread over an hour or over several computers, unrelated people after a break-in, a break-in more than an hour earlier and Windows' own 4648 events.

### Limitations
* Using the guessed account's own password against another server is not flagged, because Windows writes 4648 for that in normal logons too.
* A 4648 says the credentials were tried. Whether the other computer accepted them is in that computer's log.

## 1.19.0 (2026-12-23)

### Added
* New rule **Logon with alternate credentials (possible pass-the-hash)** (T1550.002, medium). It reads Windows event 4624 with logon type 9 (NewCredentials), logon process `seclogo` and package `Negotiate`. That is what mimikatz `sekurlsa::pth` leaves when it starts a process with a stolen password hash. It is also what an admin's `runas /netonly` writes, so on its own it is only a medium alert with no address. This was half of a Roadmap item.
* New rule **Alternate credentials used after a break-in (pass-the-hash hint)** (T1550.002, high). When the account that did it was guessed within the last hour (**Successful login after many failures**), the alert says how long after the break-in it happened and carries the attacker's address, so it lands in the attacker timeline and the report's indicators next to the break-in.
* The event names the account that asked, not the account whose hash was used. The advice in both alerts says to look for event 4648 on the same computer to see that.
* Repeats for the same account on the same computer are one alert, counted every time. Another computer is its own alert. The incident report and case files count the logons.
* A type 9 logon through `seclogo` is not a login to the computer, so it no longer counts as a successful login. Type 9 logons through any other process, and every other logon type, are read exactly as before.
* Machine accounts, `SYSTEM`, service accounts, `ANONYMOUS LOGON` and the virtual accounts never raise it. Look-alike process names (`seclogo extra`) and other packages (`Kerberos`) do not count.
* `samples/passthehash.xml`: a file server where 203.0.113.160 guesses the `jsmith` password over RDP, logs in, and two minutes later starts a process through `seclogo`. The noise is a DBA's `runas /netonly` (medium, no address), a backup tool's type 9 logon through another process, the computer's own `seclogo` logon and a user with one typo. CI replays it.
* 6 tests (129 in total), including false-positive guards for a break-in on another account, a break-in more than an hour earlier, a logon before the break-in (never tied to it afterwards), repeats, a hostile account and computer name in the report and case file, and a tampered case file that tries to lower the severity.

### Limitations
* This is a hint. Pass-the-hash tools that work over the network (Impacket `psexec.py -hashes`) start no local process, so they leave no type 9. Catching those needs a baseline of which computers normally log on to which servers with NTLM, and stays on the Roadmap.

## 1.18.0 (2026-12-21)

### Added
* **Attacker timeline on the dashboard.** A new section below the alerts tells one attacker's story in order. Pick an address from the list, or click it in the Sources table, and it shows every alert that address raised, oldest first, with the time since its first alert ("+0s", "+9s", "+1m 39s"). This was on the Roadmap.
* Windows alerts raised after a break-in already carry the attacker's address, so the failed logins and the changes made on the computer afterwards (a PsExec service, a backdoor account, a new admin, a wiped log) land in the same timeline.
* A line on top sums it up: how many alerts over how long, the worst severity, the stages in ATT&CK order (for example "Credential Access, then Initial Access, then Execution"), whether it logged in after guessing, and the computers it touched.
* The incident report has a new **Attacker timelines** section with the same steps, for every address with more than one alert. Opening a saved case gives the same timelines as the original replay.
* New pure helpers `attackerTimelines` and `timelineSummary` in `src/report.js`, shared by the report and the dashboard. The Pages demo already publishes that file, so the workflow did not change.
* The timeline works with the keyboard: the picker is a labelled list, and the addresses in the Sources table are buttons.
* 6 tests (123 in total), including a false-positive guard that alerts with no address (an admin's agent install, a new starter, a service made by an unknown account) are never pinned on an attacker, normal visitors never get a timeline, and a hostile account and computer name cannot fake a section or add a column to the report.

## 1.17.0 (2026-12-18)

### Added
* **The live lab can save as it goes.** `tripline serve --save lab-case.jsonl` keeps a case file up to date while the lab runs, in the same format as `replay --save`. Start the lab again with the same file and it picks up where it left off: the earlier alerts are back on the dashboard, the counters carry on, and blocks and account locks that were still running stay in force. This was on the Roadmap.
* The file is written a quarter of a second after each new alert, block or lock, to a temporary file first and then renamed, so a crash never leaves half a case. A hard kill loses at most that quarter second.
* New `restore()` on the detector in `src/engine.js`. Restored alerts are closed, so a returning attacker gets a new alert with the next number and ids never clash.
* **Reset** on the dashboard clears the saved file too.

### Security
* A block or lock read back from the file lasts no longer than a normal block or lock from the moment of the restart, so an edited file cannot block an address or lock an account for ever. One that ran out while the lab was down does not come back.
* `--save` refuses to start on an existing file that is not a case file, so it can never overwrite a log, and refuses the same file as `--watch`. It also writes the file before the lab starts listening, so a path that cannot be written fails at once instead of mid-attack.
* The file holds findings only. A test sends passwords to the portal and checks that none of them reach the saved file.
* 5 tests (117 in total), including false-positive guards for a block that ran out during the restart and for addresses other than the attacker.

## 1.16.0 (2026-12-17)

### Added
* New rule **Script uploaded to the web server (possible web shell)** (T1505.003, critical). It fires when an HTTP `PUT` that writes a server-side script (`.php`, `.phtml`, `.phar`, `.jsp`, `.jspx`, `.asp`, `.aspx`, `.ashx`, `.cfm`, `.cgi`, `.pl`, `.war` and similar) is answered 2xx. This is how the Tomcat PUT bug (CVE-2017-12617) and open WebDAV folders become a web shell. The address is blocked.
* New rule **Attempt to upload a script with PUT** (T1190, high) for the same `PUT` when the server refuses it. One alert per address lists every script it tried, and the address is blocked.
* New rule **Web shell used** (T1505.003, critical). A script answered 2xx where no code should be: inside an upload or image folder (`wp-content/uploads`, `uploads`, `images`, `img`, `tmp`, Drupal's `sites/default/files` and similar), with a well-known web shell name (`c99`, `r57`, `wso`, `b374k`, `cmd.jsp`, Spring4Shell's `tomcatwar.jsp`), or written by a `PUT` earlier in the log, from any address. The alert says how the shell got there ("written with PUT by 198.51.100.90 30s earlier") and lists up to eight commands sent in the query (`cmd=id`), so you can see what was run. The address is blocked.
* The tricks used to slip a script past an upload filter are seen through: `shell.jsp/` and `shell.jsp%20` (Tomcat), `shell.asp;.jpg` (IIS), `shell.php%00.jpg`, `shell.php::$DATA`, backslashes, double slashes, upper case and an encoded dot. New pure helper `serverScript` in `src/engine.js`.
* `samples/access.log` has three more attackers: a Tomcat style `PUT /shell.jsp/` that is then used to run `id`, a refused `PUT` to a WebDAV folder, and a shell used from `wp-content/uploads`. The noise is a picture in uploads, `receipt.php.jpg`, a REST `PUT` and a template contact form at `/assets/php/contact.php`.
* 6 tests (112 in total), including false-positive guards for pictures in upload folders, a picture with `.php` in its name, REST and WebDAV `PUT`s of non-scripts, template contact forms, Magento's `/media/get.php`, normal scripts outside upload folders, a `cmd=` parameter on its own, failed probes for shells, blog posts about shells, and a refused `PUT` that must never mark a real page as a shell. A hostile shell name and command with backticks, pipes and HTML cannot break the incident report.
## 1.15.0 (2026-12-15)

### Added
* **Open a saved case file in the dashboard.** A new **Case files** box has an **Open case file** button. The case shows in place of the lab: its alerts (with the date, since a case can span days), its totals and the sources that raised alerts, under a banner that says where the case came from. The incident report and firewall buttons then use the case, so they match `replay case.jsonl --md` and `--firewall`. **Back to the lab** returns to the live view.
* **Save case file (.jsonl)** saves what the live lab or the browser demo has found so far, in the same format as `replay --save`, so it opens again on the dashboard or with `replay`. It keeps the blocks and locks that are still active.
* This works on the GitHub Pages demo too: the file is read in the browser and never uploaded.
* New pure helpers in `src/casefile.js`: `openCase` (never throws, and gives a plain message for a file that is not a case or is over 20 MB), `snapshotToCaseFile` and `caseHeading`. The CLI now uses `caseHeading` too, so both say the same thing about a case.
* The Pages workflow copies `src/casefile.js`.
* 5 tests (106 in total): a case saved by the CLI opens with the same report, firewall commands and heading; a lab snapshot saved from the dashboard opens again with its alerts, blocks, locks and totals; false-positive guards so that logs, JSON event lines, a file that only mentions the format, empty, binary and oversized files are refused with a plain message; a tampered case with a hostile source name, a fake severity and an HTML title that cannot reach a firewall command, the report or the page; and a check that the page never builds HTML from file text.

### Security
* A case file picked in the browser is untrusted input, like one opened on the command line. It goes through the same checks, every value is shown with `textContent`, and rule text always comes from Tripline's own rule table.

## 1.14.0 (2026-12-14)

### Added
* New rule **Scheduled task changed to run a command** (event 4702, T1053.005, critical). An intruder can rewrite a task that is already there, often a built-in Microsoft one, instead of making a new one. Nothing new shows up in Task Scheduler, and there is no 4698 to catch. Tripline reads the new definition (`TaskContentNew`) the same way as a 4698 and checks it with the same command list: shell one-liners, encoded or downloading PowerShell, `mshta`, `certutil` and similar, admin shares and temp folders.
* New rule **Scheduled task changed to run a different command** (T1053.005, medium). It fires when a task Tripline saw before now runs something else, or when any task is changed by an account that was just guessed. The evidence shows the old and new command side by side.
* Windows writes 4702 every time a trigger or a setting changes, so a 4702 with the same command as before is only counted. An updater refreshing a task this log never saw, with a normal program, is also only counted.
* Both rules link to the break-in the same way the other Windows rules do.
* A change keeps the task's creation time, so a task made, changed and deleted within minutes still raises **Scheduled task deleted right after it was created**, and that alert repeats the newest command. A task first seen in a 4702 was made before the log starts, so deleting it is never called short lived.
* The incident report and case files count scheduled tasks changed, and the live feed shows them.
* `samples/taskchange.xml`: an SMB brute force on `svc-sql` that ends in a logon, then the built-in `ScheduledDefrag` task rewritten to run hidden, encoded PowerShell as SYSTEM. The noise is an admin who moves a task's start time and later points it at a new script, the Google updater refreshing its own task, and a user with one typo. CI replays it, and the case file test saves and reopens it.
* The README export commands include 4702.
* 6 tests (101 in total), including false-positive guards for trigger changes, an atexec task whose trigger changes (no second critical), updaters in Program Files and AppData, an admin's PowerShell script with `-ExecutionPolicy Bypass`, a task with the same name on another computer, a break-in on another account or more than an hour earlier, and a hostile task name and command that try to break the report or the case file.

## 1.13.0 (2026-12-10)

### Added
* New rule **Scheduled task deleted right after it was created** (event 4699, T1070.009, high). Impacket atexec makes a task, runs one command as SYSTEM and deletes the task about a second later. Tripline matches the 4699 to the 4698 that made the task on the same computer, and alerts when the task lived less than 10 minutes (`taskLifetime.maxMs`).
* The alert says how long the task lived, who made it and who deleted it, and repeats the command it ran, so the evidence survives even though the task is gone. It links to the break-in the same way the other Windows rules do, through the account that made the task or the one that deleted it.
* Tasks deleted long after they were made, tasks on another computer with the same name, and tasks this log never saw being made are housekeeping and stay quiet. They are still counted.
* The incident report and case files count scheduled tasks deleted, and the live feed shows them.
* `samples/schtasks.xml` now has the atexec task deleted two seconds after it was made, and the admin deleting an old task that must stay quiet.
* The README export commands include 4699.
* 2 tests (95 in total), including false-positive guards for a deletion more than ten minutes later, a task with the same name on another computer, a task never seen being made, a deletion logged before the creation and a deletion forwarded twice, plus a hostile task name that tries to break the report or the case file.

## 1.12.0 (2026-12-08)

### Added
* New rule **Scheduled task created to run a command (atexec style)** (event 4698, T1053.005, critical). It catches Impacket atexec's `cmd.exe /C ... > %windir%\Temp\x.tmp 2>&1`, other shell one-liners that redirect or chain commands, encoded PowerShell, PowerShell that downloads code or hides its window (`IEX`, `DownloadString`, `iwr`, `-W Hidden`), `mshta`, `regsvr32`, `certutil`, `bitsadmin`, `rundll32`, `msbuild`, files on admin shares and programs in temp folders.
* New rule **New scheduled task created** (T1053.005, medium) for every other new task.
* Tripline reads the task definition XML inside 4698: every `<Exec>` action (up to four), who the task runs as (SYSTEM shown by name) and whether it is hidden. A task with a COM handler instead of a program is a medium alert that says so. Works from XML exports, where the definition is escaped twice, and from `Get-WinEvent` JSON.
* Both rules link to the break-in the same way the service and account rules do: when the account that made the task raised **Successful login after many failures** within the hour, the alert says how long after and carries the attacker's address.
* The incident report and case files count scheduled tasks created, and the live feed shows them.
* `samples/schtasks.xml`: an RDP brute force on `deploy` that ends in a logon, an atexec style task and a hidden download cradle task named like a Microsoft one, plus an admin's backup and log rotation tasks, a OneDrive updater and a user with one typo. CI replays it, and the case file test saves and reopens it.
* 5 tests (93 in total), including false-positive guards for an admin's PowerShell script with `-ExecutionPolicy Bypass`, `cmd /c` on a batch file, updaters in AppData and Program Files, a folder called "PowerShell Universal", a break-in on another account or more than an hour earlier, and hostile task names and commands that try to break the report or the case file.

### Changed
* The command check for tasks is its own list, not the service one. Admins schedule PowerShell and batch files every day, while a service that runs PowerShell is rare, so a plain script or `cmd /c backup.bat` stays medium for a task.

## 1.11.0 (2026-12-07)

### Added
* New rule **Service created to run a command (PsExec style)** (events 7045 and 4697, T1569.002, critical). It catches the PsExec helper service, Impacket psexec's random 8 letter program in the Windows folder, Impacket smbexec's `%COMSPEC% /Q /c` one-liners, `cmd /c`, PowerShell and encoded PowerShell, `rundll32`, `mshta` and other tools attackers use to run code, files on admin shares, and programs in temp or user folders.
* New rule **New service installed** (T1543.003, medium) for every other new service. When 4697 and 7045 describe the same install, they make one alert and count once.
* New rule **New user account created** (event 4720, T1136, medium). One alert per creator per computer, so an admin's joiner never shares an alert with an intruder's account. Computer accounts are skipped.
* All three link to the break-in the same way the group and log rules do: when the account that made the change raised **Successful login after many failures** within the hour, the alert says how long after and carries the attacker's address.
* **Account added to a privileged group** now says when the member is an account created within the hour ("an account created 10s earlier"). Local group events name the member by SID only, so Tripline uses the SID from the 4720 to show the name.
* The System log being cleared (event 104) now raises the log-cleared alert. The rule is now called **A Windows event log was cleared**, and one alert per computer lists every log that was wiped. A 104 written by a driver or another program is ignored.
* The incident report counts user accounts created and services installed.
* `samples/backdoor.xml`: an SMB brute force on `backup` that ends in a logon, PsExec, a backdoor account in Administrators, an smbexec style service and two wiped logs, plus an admin's agent install and new starter, a driver's own event 104 and a user with one typo. CI replays it, and the case file test saves and reopens it.
* The README shows how to export the Security and System logs into one file.
* 5 tests (88 in total), including false-positive guards for ordinary service paths (svchost, Program Files, a folder called "PowerShell Universal", a driver), a break-in on another account or more than an hour earlier, a group change long after an account was made, and hostile service names and commands that try to break the report or the case file.

### Changed
* The report's "Security log cleared" line is now "Event log cleared", because it counts both logs.

## 1.10.0 (2026-12-04)

### Added
* New rule **Windows Security log was cleared** (event 1102, T1070.001, critical). Intruders wipe the log to hide what they did, and admins almost never need to. The alert names the account and the computer.
* New rule **Account added to a privileged group** (events 4728, 4732 and 4756, T1098.007, high). It covers Administrators, Domain Admins, Enterprise Admins, Schema Admins, the Backup, Account, Server and Print Operators, Group Policy Creator Owners, Key Admins and DnsAdmins. Groups are matched by SID, so a German "Administratoren" group is still caught, with the English name as a fallback. One alert per group per computer lists every new member.
* Both rules link to the break-in. When the account that made the change, or the account added, raised **Successful login after many failures** within the last hour, the alert says how long after the break-in it happened and carries the attacker's address, so it shows up in the report's indicators.
* The Windows reader now understands the `<UserData>` block that 1102 uses, the computer name from `<Computer>`, and `MachineName` in JSON exports.
* `samples/persistence.xml`: an RDP brute force on `helpdesk` that ends in a login, a new local admin and a wiped Security log, plus a harmless group change and a user with one typo. CI replays it, and the case file test saves and reopens it.
* 5 tests (83 in total), including false-positive guards for ordinary groups, a look-alike group name, a domain group whose RID only ends in 512, a break-in on a different account, a break-in more than an hour earlier, and hostile member and computer names that try to break the report.

## 1.9.0 (2026-12-03)

### Added
* **Case files.** `tripline replay <log> --save case.jsonl` writes what the replay found: alerts, blocks, account locks and the sources that raised alerts. `tripline replay case.jsonl` opens it again without running the rules, and `--md`, `--json` and `--firewall` give the same report and commands as the original replay. Exit code 2 still means high or critical.
* The format is JSON Lines (a header, then one record per line), so a case can be grepped, read with `jq` or sent to a SIEM.
* New pure module `src/casefile.js`.
* 5 tests (78 in total): every sample saves and reopens with an identical incident report and firewall commands, and a tampered case file cannot downgrade a severity, rewrite the advice, add a rule, get a shell command or loopback into the firewall output, inject a heading into the report or pollute an object prototype. False-positive guards make sure logs, JSON event lines and attacker text that merely mentions the format are never read as a case file.

### Security
* A case file is untrusted input. Every field is checked and cut to size, broken lines and unknown rules are skipped and counted, and the title, severity, MITRE technique and advice always come from the built-in rule table, never from the file. Rule advice is not saved at all, and passwords never were in an alert.
* `--save` refuses to overwrite the log being replayed, and to re-save a case file.
## 1.8.0 (2026-12-02)

### Added
* New rule **Java remote code execution exploit** (T1190, critical). It catches Log4Shell (CVE-2021-44228) and Spring4Shell (CVE-2022-22965) in nginx and Apache access logs, and blocks the address whatever the status code, because Log4Shell works while the request is being logged.
* Log4Shell is found in the URL, the User-Agent and the Referer, which is where real scanners put it. Disguised payloads are unwrapped the way Log4j itself does it, innermost lookup first: `${lower:j}`, `${upper:j}`, `${::-j}`, `${env:X:-j}`, `${sys:X:-j}`, `${date:'j'}` and unknown lookups such as `${hostName}`. Unwrapping is bounded, so deep nesting cannot slow the engine down.
* The alert names the CVE and the callback host (for example `ldap://callback.attacker.example:1389`), so you know which outbound connection to look for. The host is attacker text, so only host characters are kept.
* The access log parser now keeps the Referer when there is one.
* `samples/access.log` has two more attackers (a disguised Log4Shell User-Agent and an IPv6 Spring4Shell probe) and a reader of a Log4j blog post who must stay quiet.
* 5 tests (73 in total), including false-positive guards for articles about Log4Shell, `${jndi}` without a protocol, dollar signs in a User-Agent, Spring docs, and a hostile callback host that tries to break the report.

### Changed
* A `${jndi:...}` in a URL used to raise the generic **Injection or traversal attempt in a URL**. It now raises the more specific critical alert instead, once.

## 1.7.0 (2026-12-01)

### Added
* New rule **Kerberoasting** (T1558.003). One address that gets RC4 or DES service tickets (event 4769) for 3 or more service accounts within 10 minutes raises a high alert and is blocked. The alert names the requesting account and lists the services, so you know which passwords to change.
* New rule **AS-REP roasting** (T1558.004). A ticket issued without pre-authentication (event 4768, PreAuthType 0) raises a high alert and blocks the address. One alert collects every account that address roasted.
* False positive guards: AES tickets, computer accounts ending in `$`, `krbtgt` renewals, failed requests, a legacy app renewing one RC4 ticket all day, and three services spread over more than ten minutes never alert.
* `samples/dc-roasting.xml` with one Kerberoaster, one AS-REP roaster and realistic noise. CI replays it.
* The live feed, the incident report and `replay` show crackable Kerberos tickets.
* 5 tests (68 in total), including IPv6 sources, firewall export and a hostile service name that tries to break the report.

### Fixed
* A 4768 without pre-authentication used to count as a successful login. After a few wrong guesses it could raise **Successful login after many failures** for someone who never knew the password. It is now an AS-REP roasting alert instead.

## 1.6.0 (2026-11-30)

### Added
* **Firewall commands** on the dashboard, next to **Incident report**. Pick nftables, ufw, fail2ban or iptables and it downloads the current blocks as a `.txt` file to review. It uses the same `src/firewall.js` as `replay --firewall`, works in the browser demo, and still never runs anything.
* A test that fails if the Pages workflow forgets to copy a module the dashboard imports.

### Fixed
* An address that was served a secret file (`.env`, `.git/config`, a database dump) is now blocked. Before, the critical **Secret or admin file was served** alert blocked nobody. Admin pages (`phpmyadmin`, `server-status`, `phpinfo.php`) still raise the alert but do not block, so an admin opening their own panel is not locked out.
* 3 tests (63 in total).

## 1.5.0 (2026-11-30)

### Added
* Domain controller support. Kerberos events 4768 (ticket requested) and 4771 (pre-authentication failed), and NTLM event 4776 (credential validation), now feed every login rule. A Kerberos password spray, Kerberos account enumeration and an NTLM brute force are caught the same way as SSH and RDP, and a spray that ends in a ticket raises **Successful login after many failures**.
* Status codes decide what counts: `0x18` (wrong password), `0x6` (no such account) and `0x12` (disabled or locked) for Kerberos, `0xC000006A`, `0xC0000064`, `0xC0000234` and `0xC0000072` for NTLM. Clock skew, expired passwords, computer accounts ending in `$` and `krbtgt` are skipped, because they are broken clients and not guesses.
* 4776 has no address, so its source is the computer name the client sent, shown as `host:NAME`. Firewall export skips it with a comment that says it is a computer name, and the live feed labels these logins `windows kerberos` or `windows ntlm`.
* `samples/dc-security.xml` with three domain attackers and realistic noise. CI replays it.
* 4 tests (60 in total), including a hostile computer name that tries to reach a firewall command or break the report, and false-positive guards for a drifting machine password, a bad clock and a user with one typo.

## 1.4.0 (2026-11-27)

### Added
* Firewall export: `tripline replay <log> --firewall nftables|ufw|fail2ban|iptables` prints commands that block every address the engine decided to block, one per line with the rule as a comment. Tripline only prints them. A person reviews and runs them.
* `nftables` output lives in its own `tripline` table with IPv4 and IPv6 sets, so one command undoes it. `ufw` uses `prepend`, `fail2ban` uses an existing jail (`--jail`, default `sshd`), and `iptables` writes `ip6tables` lines for IPv6.
* Addresses must pass a strict IPv4 or IPv6 check before they reach a command, because log text is written by attackers. Values like `203.0.113.7; rm -rf /`, `unknown` or zone ids are skipped and shown as comments. Loopback, `0.0.0.0` and `::` are never blocked. IPv4-mapped IPv6 folds into the plain address, and duplicates are removed.
* New pure module `src/firewall.js`.
* 7 tests (56 in total), including command injection through a fake address, a strange jail name, loopback in every spelling, and a guard that the sample's real admin is never blocked.

## 1.3.1 (2026-11-26)

### Fixed
* The dashboard live feed showed "undefined ... failed" for a Windows account lockout, and for web requests, when `serve --watch` followed a Windows or web log. Lockouts now read "Windows locked account administrator (caller FS01)", web requests read "203.0.113.9 POST /wp-login.php -> 200", and Windows logons are labelled `windows` like SSH ones are labelled `ssh`.
* The feed text now comes from `describeEvent` in `src/report.js`, a pure function with its own test (49 in total).

## 1.3.0 (2026-11-26)

### Added
* New rule **Brute force against a web login page** (T1110). One address sending 10 or more POSTs to a login page within 60 seconds raises a high alert and is blocked. It works from nginx and Apache access logs.
* Login pages covered: `wp-login.php`, `xmlrpc.php`, `/login`, `/signin`, `/sign_in`, `/auth`, `/session(s)`, `j_security_check` and `login.php`, `Login.aspx`, `login.jsp` and similar. The path is URL-decoded first and must end in the login segment, so `/blog/how-to-login-safely` does not count. `/oauth/token` is left out because service clients use it all day.
* Every status counts, because WordPress answers a wrong password with 200 while other apps use 401, 403, 422 or a redirect. The evidence lists the answers (for example `200 x11, 302 x1`). When a redirect shows up among answers that were not redirects, the alert says it may be a login that worked.
* `samples/access.log` has a fifth attacker (203.0.113.80) and a normal user who mistypes once and then logs in.
* 3 tests (48 in total), including IPv6, encoded paths and false-positive guards for page views, other forms, look-alike paths and a slow typist.

## 1.2.0 (2026-11-24)

### Added
* Windows Security log support. Events 4625 (failed logon) and 4624 (successful logon) feed every existing login rule, so RDP, SMB and console attacks are caught the same way as SSH: brute force, spraying, distributed, low and slow, and success after failures.
* New rule **Windows locked an account** (event 4740, T1110). It adds the failed logons Tripline saw for that account just before the lockout, and from how many addresses.
* Reads `Get-WinEvent ... | ForEach-Object { $_.ToXml() }`, Event Viewer and `wevtutil` XML exports, and `Get-WinEvent | Select-Object TimeCreated, Id, Properties | ConvertTo-Json` from Windows PowerShell 5.1 and PowerShell 7. UTF-16 files are decoded instead of silently producing zero events.
* Noise filter for 4624: service, batch and system logons, SYSTEM and service SIDs, machine accounts, ANONYMOUS LOGON and the DWM / UMFD virtual accounts are dropped. Account names are compared without case, and IPv4-mapped IPv6 addresses fold into the plain address.
* `replay` explains how to export again when it gets `ConvertTo-Json` output that lost its fields.
* `samples/security.xml` with three Windows attackers, a user with one typo and background noise. CI replays it.
* 8 tests (45 in total).

## 1.1.0 (2026-11-24)

### Added
* Web attack detection from nginx and Apache access logs (combined and common formats): vulnerability scanners by User-Agent (T1595.002), directory brute forcing (T1595.003), injection and path traversal in URLs with double URL decoding (T1190), probes for secret files (T1083), and a separate critical alert when a secret file is actually served (T1552.001).
* Command injection patterns (`; cat /etc/passwd`, `$(id)`) and `/etc/passwd` / `win.ini` traversal targets.
* Markdown incident report: `tripline replay <log> --md`, and an **Incident report** button on the dashboard. Attacker-controlled text is neutralised so it cannot inject Markdown into a ticket.
* `samples/access.log` with four web attackers and normal visitors whose URLs only look dangerous.
* 10 tests (37 in total). CI now replays the web log and builds a report.

### Fixed
* `UNION SELECT` detection no longer fires on slugs such as `/blog/union-select-guide`.
* `replay` lists only the sources that raised alerts.

## 1.0.0 (2026-11-24)

First release: live lab with an attackable portal and decoy ports, detection of brute force, password spraying, distributed and low-and-slow brute force, success after failures, login injection and port scans, auto-block and account lockout, attack simulator, SSH log watch and replay, and a browser demo.
