# peasread

Read linPEAS / winPEAS output like a human. Triage first, then clean text, JSON and an
offline HTML report. Single file, Python stdlib only - works on exam Kali with no pip.

```bash
peasread wp.txt              # triage on screen + wp.clean.txt / wp.json / wp.html
peasread wp.txt -o ~/loot    # write the reports somewhere else
peasread wp.txt --top 60     # also print 60 [RED] lines on screen
```

## What you get on screen

1. **CHECK THESE FIRST** - the usual ways up, read out of the right sections, each with
   the next command. Linux: sudo rules, your groups (docker, lxd, disk, adm, shadow, sudo),
   SUID binaries on GTFOBins or outside system paths, file capabilities, writable files
   outside your home, non-default cron jobs, readable SSH keys, passwords in history and
   configs, NFS no_root_squash, localhost-only services, files someone put in /opt or /home,
   and other users who sit in a root-equivalent group. Windows: token privileges,
   AlwaysInstallElevated, AutoLogon, unquoted and modifiable services, writable service
   files, DLL hijack folders, PowerShell history, stored credentials.
   These rules read the text, so they work on captures with no colours.
2. **Kernel / CVE checks** - one line, listed last. Version matches are the last resort.
3. **Other lines PEAS marked 95%** that no rule used.
4. **[RED] lines counted per section.** PEAS colours any line with a red word in it, so
   the raw list is hundreds of lines. Read them with `grep -F '[RED]' wp.clean.txt`.

Tags in the reports: `[95%]` = PEAS red-on-yellow, `[RED]` = "take a look".

Limits: the Linux rules were checked against one real linPEAS capture and synthetic ones.
The Windows rules use marker strings taken from the winPEAS binary and are tested on
synthetic output only. A lead is a place to look, not proof.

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
