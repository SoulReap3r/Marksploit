# nxc4

**nmap recon → nxc intel → suggested next commands.** One tool, three stages.

A wrapper around [NetExec (nxc)](https://github.com/Pennyw0rth/NetExec) that first builds a real service map with nmap, then runs nxc against the services it actually found **on the ports they actually listen on**, then prints the follow-up commands the findings justify.

**Enumeration only — nxc4 never exploits.** Every suggestion is a command you run yourself.

---

## Requirements

```bash
sudo apt install nmap
pip install netexec
```

---

## Quick start

```bash
# Whole lab, one credential, write a runnable followup script
./nxc4.py -t targets.txt -u j.smith -p 'Summer2025!' --script go.sh

# Single host
./nxc4.py -t 10.10.10.95 -u admin -p 'Passw0rd!'

# No credentials at all — pure recon + anonymous/null checks
./nxc4.py -t 10.10.10.0/24

# Reuse a scan you already ran (skips straight to stages 2 and 3)
./nxc4.py -t targets.txt --xml existing.xml -u admin -p pw
```

---

## The four stages

### 1. Probe — nmap
`nmap --top-ports 1000 -sV -T4 --open` plus safe NSE (`smb2-security-mode`, `smb-os-discovery`, `rdp-ntlm-info`, `ldap-rootdse`, `ftp-anon`). Output **streams live** — this is the slow stage and it's never silent.

### 2. Intel — nxc
Each discovered service maps to an nxc protocol, scanned on its real port (domain *and* local-auth scopes, plus an anonymous/null SMB check).

**Port selection prefers the standard port.** A Windows host exposes both 139 and 445; taking the first match sends SMB to 139 and breaks auth. nxc4 uses 445 when open and only falls back when it's closed (same for LDAP 389/3268, WinRM 5985/5986).

### 3. Modules — run the good nxc modules the access unlocks
Based on what authenticated, nxc4 **runs** (not just suggests) the exam-valuable enumeration:

| Access | Runs |
|---|---|
| any SMB creds | `--shares`, `--pass-pol`, `gpp_password`, `gpp_autologin`, `enum_av` |
| **local admin** (Pwn3d!) | `--sam`, `--lsa`, `lsassy` → **hashes captured to loot** |
| anon/null SMB | `--shares`, `--rid-brute`, `--pass-pol` |
| DC via LDAP | `--users`, `get-desc-users`, `--asreproast`, `--kerberoasting`, `--trusted-for-delegation`, `--password-not-required`, `maq`, `adcs`, `laps` |
| MSSQL | `mssql_priv` |

Dump modules run **sequentially per host** on purpose — `--sam`/`--lsa`/`lsassy` collide if run at once and silently lose hashes. Captured NTLM hashes land in `./nxc4-loot/<ip>.sam`; roastable hashes in `<ip>.asrep` / `<ip>.kerb` ready for hashcat. `--quick` skips this stage; `--deep` adds the slower `spider_plus` share crawl.

**Enumeration only** — nothing here coerces, exploits or modifies the target. Actual exploitation (coercion, NTDS-via-backup-operator, DCSync) is *suggested*, never auto-run.

### 4. Next — suggestions that react to the loot
- **`LOOT → NEXT MOVE`** — captured a local admin hash? You get the exact subnet-wide PtH sweep. Roasted a hash? The `hashcat -m` line. GPP/LAPS creds? Spray them.
- **Per protocol** — admin → `psexec`/`secretsdump`; DC → BloodHound/DCSync.
- **`FROM NMAP`** (no login needed) — relay candidates, `feroxbuster` for web, DB client commands.

The `SUMMARY` surfaces the single most useful next move — e.g. the ready-to-paste `nxc smb <subnet> -u Administrator -H <hash> --local-auth`.

---

## Options

```
TARGET
  -t, --target        IP, hostname, CIDR, 1.2.3.4-20 range, or file
      --max-hosts N   CIDR expansion limit (default 1024)

CREDENTIALS           (all optional — omit for pure recon)
  -u, --user          username
  -p, --password      password
  -H, --hash          NTLM hash (pass-the-hash)
  -k, --kerberos      use $KRB5CCNAME ccache

STAGE 1 — nmap
      --full          all 65535 ports (-p-) instead of top 1000
      --no-scripts    skip NSE (faster, loses signing + OS detection)
      --timing N      nmap -T template, default 4
      --nmap-args=''  raw nmap args; use the = form so -p- parses
      --xml FILE      ingest an existing nmap -oX file, skip scanning
      --nmap-xml-out  where to write the XML

STAGE 2 — nxc
      --protocols     subset: smb,ldap,winrm,wmi,rdp,mssql,ssh,ftp,vnc,nfs
  -w, --workers N     parallel nxc calls per host (default 8)

OUTPUT
      --next          print full next-command blocks per host (off by default;
                      one-line HINTs always show)
      --script FILE   runnable bash script of all suggestions
      --creds-file    append valid creds as TSV
  -o, --output FILE   nxc log path
  -v, --verbose       show the full port inventory + failures
      --no-color      disable ANSI
```

Output is **nxc-dense by default** — one line per result, same columns nxc uses —
so you read it exactly like nxc. nxc4 adds only: `HINT` lines for things nxc
can't see (relay candidates, web/db services), a cross-host `SUMMARY`, and —
behind `--next` — the pre-filled follow-up commands.

---

## Output shape

Reads like nxc — one line per result — plus `HINT` lines and a summary:

```
SMB    10.10.10.95  445   WS01     [*] Windows Server 2019 Build 19041 (domain:corp.local)
SMB    10.10.10.95  445   WS01     [+] corp.local\j.smith:... (Pwn3d!)
WINRM  10.10.10.95  5985  WS01     [+] corp.local\j.smith:... (Pwn3d!)
HINT   10.10.10.95        WS01     SMB signing not required → relay candidate
HINT   10.10.10.95        WS01     web https://10.10.10.95:8443
...
  SUMMARY
  admin access      4
      [+] 10.10.10.95   SMB    j.smith  Pwn3d!
  domain controllers
      [*] 10.10.10.97   DC01  corp.local
  relay candidates  10.10.10.95, 10.10.10.96
```

`-v` adds the full port inventory; `--next` adds the pre-filled follow-up
commands. Services nxc can't speak (MySQL, odd web ports) show up as `HINT`s —
they're exactly the ones worth pivoting through.

---

## OSCP note

nxc4 enumerates and *suggests*; it does not exploit or auto-chain. You run every follow-up command yourself, which keeps it on the right side of the "no automated exploitation" rule. The `--script` output is a review-then-run file, not an autopilot.

---

For authorised testing only.
