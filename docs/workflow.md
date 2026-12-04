# nxc4 — the proper AD workflow

This is the methodology nxc4 implements. It is a **loop**, not a line: every
credential you gain feeds enumeration, which dumps more credentials, which you
reuse — until you've covered every host.

```
        ┌─────────────────────────────────────────────────┐
        │                                                   │
   DISCOVER ─► VALIDATE ─► ENUMERATE ─► DUMP ─► REUSE ──────┘
   (nmap)      (creds      (per access  (creds  (new creds
               work where?) level)      off box) back across all)
                                                   │
                                                   ▼
                                              HARVEST  → clean artifacts
                                              REPORT   → matrix + next moves
```

## Phase → relevant modules → data extracted

### 0. DISCOVER  (`nmap -sV` + NSE)
Find hosts, services, DCs (88+389), SMB signing (relay), OS.
**Data:** service map, DC list, relay candidates.

### 1. VALIDATE & TRIAGE  (where does the cred work, and is it admin?)
Test every credential across `smb winrm mssql rdp ssh ldap` on every host.
**Data:** the *credential matrix* — user × host → none / valid / **Pwn3d!**.
This is the single most important artifact: it tells you what you own.

### 2. ENUMERATE  (ordered by the access you have)

| Access | Modules that matter | Data you must extract |
|---|---|---|
| **unauth / null / guest** | `smb --shares --users --rid-brute --pass-pol`, `ldap --users` (anon) | seed **users.txt**, domain, **lockout policy**, signing |
| **valid domain user** | `smb: --shares, spider_plus, gpp_password, gpp_autologin, --users, --groups`; `ldap: --users, --groups, get-desc-users, --asreproast, --kerberoasting, --trusted-for-delegation, --password-not-required, adcs, laps, maq, --bloodhound` | full **users.txt**, **groups**, **descriptions→creds**, **AS-REP/Kerberoast hashes**, delegation & ADCS paths, **bloodhound.zip** |
| **local admin (Pwn3d!)** | `smb: --sam, --lsa, lsassy (→nanodump/procdump), --dpapi, keepass_discover` | **NTLM hashes**, **LSA plaintext + machine acct + DCC2**, **LSASS creds (domain users!)** |
| **DC admin** | `smb --ntds` | **entire domain hashes** (`-m 1000`) |

### 3. DUMP → feeds REUSE
Every secret pulled in phase 2 (local-admin / DC) becomes a new credential.

### 4. REUSE  (the pivot engine)
Every new cred — plaintext, NTLM hash, cracked roast — is re-tested across **all
hosts and all login protocols**. New admin → dump that box → loop again.
This is how box 2 and 3 usually fall: a cred from box 1.

### 5. HARVEST — proper data, normalized (not raw dumps)
nxc4 consolidates everything into clean, directly-usable files:

| File | Contents | Feeds |
|---|---|---|
| `users.txt` | deduped clean usernames (no column noise) | spraying, roasting |
| `credentials.txt` | every `user:pass` / `user:hash`, with source + where-valid | the master list |
| `ntlm_hashes.txt` | all `user:rid:lm:nt:::` | `hashcat -m 1000` |
| `ntds.txt` | domain dump if DC-owned | `hashcat -m 1000` |
| `dcc2.hash` | cached domain creds | `hashcat -m 2100` |
| `<ip>.asrep` / `.kerb` | roastable hashes | `hashcat -m 18200 / 13100` |
| `plaintext_creds.txt` | recovered cleartext (LSA/GPP/LAPS) | reuse |
| `descriptions.txt` | `user: description`, password-looking flagged | reuse |
| `bloodhound.zip` | graph data | BloodHound GUI |
| `<ip>_<module>.txt` | full raw output of each module | reference |

### 6. REPORT
- **Credential matrix** — own-at-a-glance
- **Attack paths** — roastable, AS-REP, delegation, ADCS ESC, DCSync-able
- **Prioritized next commands** to shells/flags

## Boundary (exam-safe)
Auto-run is **enumeration + credential reads only** (including `--ntds`/DCSync
*once you are already DC admin* — that's reading, not exploiting). Anything that
coerces, relays, or exploits (ntlmrelayx, PetitPotam, backup-operator NTDS,
noPac, ADCS ESC abuse) is **suggested, never executed**. That keeps nxc4 on the
right side of the PEN-200 "no automated exploitation" rule.
