# peasread

Read linPEAS / winPEAS output like a human. Triage first, then clean text, JSON and an
offline HTML report. Single file, Python stdlib only - works on exam Kali with no pip.

```bash
peasread wp.txt              # triage on screen + wp.clean.txt / wp.json / wp.html
peasread wp.txt -o ~/loot    # write the reports somewhere else
peasread wp.txt --top 60     # show more [RED] findings on screen
```

Tags: `[95%]` = PEAS red-on-yellow ("95% a privesc vector"), `[RED]` = "take a look".
`grep -F '[95%]' wp.clean.txt` gives you the top vectors in one line.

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
