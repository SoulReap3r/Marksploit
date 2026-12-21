# peasread

Read linPEAS / winPEAS output like a human. Triage first, then clean text, JSON and an
offline HTML report. Single file, Python stdlib only - works on exam Kali with no pip.

```bash
peasread wp.txt                      # what to do next on screen + wp.html / wp.clean.txt / wp.json
peasread wp.txt && xdg-open wp.html  # same, then the report with click-to-copy commands
peasread wp.txt --top 30             # also preview 30 raw [RED] lines (mostly noise)
peasread wp.txt --lhost 10.10.14.7 --lport 9001   # Kali address for the commands (default: tun0, 443)
peasread wp.txt -o ~/loot            # write the reports somewhere else
```

## What you get on screen

Built to be read under exam pressure: the answer first, the noise last.

1. **Who and when** - host, domain, user, OS build, and how old the capture is. A capture
   older than 12 hours is flagged, so you do not work a box from yesterday's file.
2. **Verdict** - one line: `1 QUICK WIN | 3 TO CHECK | 3 CVE MATCHES (LAST RESORT)`.
3. **START HERE** - quick wins (about 5 minutes each), then **THEN CHECK THESE** (10-20 minutes,
   they need one check before they are a way up). Every lead has:
   - `seen`  the line PEAS printed (long file lists collapse to their folders)
   - `kali$` / `box>` the commands to paste, with your tun0 address and port already in them.
     Windows commands paste into cmd and PowerShell alike (`sc.exe`, no `&` chains)
   - `works` how you know it worked, `else` what to try when it did not
4. **KEEP IN MIND** - context that is not a way up by itself: AutoLogon user whose password is
   in the LSA secrets, domain-joined, other users to spray, no AV, and the checks PEAS could
   not run with the command to run by hand.
5. **LAST RESORT** - kernel / CVE version matches, one line.
6. **Time box** - a lead that has not moved in 20 minutes is dead: take the next one.
7. **IF YOU ARE STUCK** - the short manual checklist PEAS does not do for you. On screen when
   there is no quick win, always in the reports.

Leads come from rules that read the text, so they work on captures with no colours.
Linux: sudo rules, your groups (docker, lxd, disk, adm, shadow, sudo), SUID binaries on
GTFOBins or outside system paths, file capabilities, writable files outside your home,
non-default cron jobs, readable SSH keys, passwords in history and configs, NFS
no_root_squash, localhost-only services, files left in /opt or /home. Windows: token
privileges, AlwaysInstallElevated, AutoLogon, service binaries you can overwrite, unquoted
and modifiable services, writable programs, DLL hijack folders, PowerShell history, stored
credentials.

The HTML report has the same brief as cards: a copy button on every command, a tick box per
lead (remembered per capture) to mark it done or dead, `/` to filter the raw output.

Tags in the reports: `[95%]` = PEAS red-on-yellow, `[RED]` = "take a look".

Limits: the Linux rules were checked against one real linPEAS capture and synthetic ones.
The Windows parser was also checked against a real UTF-16 winPEAS capture. A lead is a
place to look, not proof.

## Why not the official parsers

PEASS-ng ships `parsers/peas2json.py` + `json2html.py`. Tested against real captures
(2026-11-30, upstream commit 6264639):

| Capture | official peas2json | peasread |
|---|---|---|
| real linPEAS output (stray bytes from dumped files) | crashes, UnicodeDecodeError | parses (bad bytes replaced) |
| PowerShell `>` (UTF-16 + BOM) | crashes | parses |
| `cmd.exe >` (CP437 box chars) | crashes | parses |
| winPEAS.ps1 (`====\|\|` headers) | returns `{}` - every finding dropped | parses |
| repeated section titles | later one overwrites earlier | both kept |
| HTML report | needs jQuery/Bootstrap CDNs | single offline file |

The same output in all three encodings parses to an identical tree.
peasread's JSON keeps the upstream schema, so the official `json2html` still renders it.

## Capturing winPEAS right

```powershell
.\winPEASx64.exe > wp.txt          # fine - peasread handles UTF-16 / CP437
.\winPEAS.ps1 *> wp.txt            # .ps1 uses Write-Host: '>' captures nothing, use '*>'
```
- Don't pass `notcolor` to winPEAS.exe - the colours ARE the severity.
- winPEAS.ps1 never writes colours to a file, so there is no severity triage for it -
  read the clean text and search it.

## Install

```bash
ln -s ~/peasread/peasread.py ~/.local/bin/peasread
```

## Tests

`python3 -m pytest -q tests` - synthetic fixtures only. Never commit real PEAS output
from a box: it contains that machine's users, paths and processes.
