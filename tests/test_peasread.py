"""peasread tests - synthetic fixtures only (never commit real PEAS output from a box)."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import peasread as P  # noqa: E402

E = '\x1b'
BOX = (
    f"{E}[1;31;103mRED/YELLOW{E}[0m: 95% a PE vector\n"           # legend (preamble)
    "════════════════════════════╣ System Information ╠════════════════════════════\n"
    "╔══════════╣ Sudo version\n"
    "╚ https://book.hacktricks.wiki/sudo\n"
    f"Sudo version {E}[1;31;103m1.8.31{E}[0m\n"
    "╔══════════╣ PATH\n"
    f"/usr/bin:{E}[1;31m/tmp/writable{E}[0m\n"
    "══╣ Nested level three\n"
    "plain line\n"
    "╔══════════╣ PATH\n"                                           # duplicate title
    "second path section\n"
)
PS1 = (
    "====================================||SYSTEM INFORMATION ||====================================\n"
    "OS Name: Windows Server 2019\n"
    "=========|| WINDOWS HOTFIXES\n"
    "KB5005112\n"
)


def _write(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return str(p)


@pytest.mark.parametrize('enc,label', [
    ('utf-8', 'UTF-8'),
    ('utf-16', 'UTF-16 with BOM'),
    ('cp437', 'CP437'),
])
def test_every_capture_encoding_parses_the_same(tmp_path, enc, label):
    data = BOX.encode(enc, 'replace')
    text, how = P.read_text(_write(tmp_path, 'c.out', data))
    assert how.startswith(label)
    tree, stats = P.parse(text)
    assert 'System Information' in tree.root
    assert stats['box'] >= 4


def test_utf8_with_stray_bytes_is_not_misread_as_cp437(tmp_path):
    data = BOX.encode('utf-8') + b'\xb1\xd6\xc7 junk from a dumped file\n'
    text, how = P.read_text(_write(tmp_path, 'c.out', data))
    assert how.startswith('UTF-8') and 'replaced' in how
    assert 'System Information' in P.parse(text)[0].root


def test_ps1_headers_are_parsed_not_dropped(tmp_path):
    tree, stats = P.parse(PS1)
    assert stats['ps1'] == 2
    sysinfo = tree.root['SYSTEM INFORMATION']
    assert 'WINDOWS HOTFIXES' in sysinfo['sections']
    assert sysinfo['lines'][0]['clean_text'] == 'OS Name: Windows Server 2019'


def test_triage_and_legend_excluded():
    tree, stats = P.parse(BOX)
    crit, red = P.triage(tree, stats)
    assert [e['clean_text'] for _, e in crit] == ['Sudo version 1.8.31']   # legend not counted
    assert crit[0][0] == ('System Information', 'Sudo version')
    assert any('/tmp/writable' in e['clean_text'] for _, e in red)


def test_duplicate_titles_kept():
    tree, _ = P.parse(BOX)
    subs = tree.root['System Information']['sections']
    assert 'PATH' in subs and 'PATH (2)' in subs


def test_no_headers_keeps_everything():
    tree, stats = P.parse('line one\nline two\n')
    assert P.NO_HEADERS in tree.root
    assert len(tree.root[P.NO_HEADERS]['lines']) == 2


def test_lost_escape_bytes_are_restored():
    text = ('[1;31mred[0m\n' * 25)
    fixed, restored = P.restore_lost_escapes(text)
    assert restored and '\x1b[1;31m' in fixed


def test_html_escapes_and_blocks_js_links(tmp_path):
    hostile = BOX + '╚ javascript:alert(1)\n<script>alert(1)</script>\n'
    tree, stats = P.parse(hostile)
    crit, red = P.triage(tree, stats)
    meta = {'input': 'x', 'name_in': 'x', 'name': 'x.clean.txt', 'tool': 'linPEAS',
            'format': 'f', 'encoding': 'e', 'sections': 1, 'lines': 1, 'colored': 1, 'warnings': []}
    out = tmp_path / 'r.html'
    P.write_html(str(out), meta, tree, crit, red)
    page = out.read_text()
    assert '<script>alert(1)</script>' not in page
    assert 'href="javascript:' not in page
    assert 'googleapis' not in page and 'bootstrapcdn' not in page   # offline


def test_attack_ids_stripped_from_titles_but_cve_kept():
    assert P.clean_title('╔═╣ System Information (T1082,T1068,T1003.001)') == 'System Information'
    assert P.clean_title('╔═╣ Print Spooler LPE (CVE-2022-38028 / GooseEgg) (T1068)') == \
        'Print Spooler LPE (CVE-2022-38028 / GooseEgg)'


def test_cli_writes_three_reports(tmp_path):
    cap = _write(tmp_path, 'wp.txt', BOX.encode('utf-16'))
    assert P.main([cap, '-q']) == 0
    for ext in ('.clean.txt', '.json', '.html'):
        assert (tmp_path / ('wp' + ext)).exists()
    data = json.loads((tmp_path / 'wp.json').read_text())
    assert 'System Information' in data


# ---------------------------------------------------------------- leads (v2)
LIN = (
    "════════════════════════════╣ Basic information ╠════════════════════════════\n"
    "User & Groups: uid=1001(bob) gid=1001(bob) groups=1001(bob),998(docker)\n"
    "════════════════════════════╣ Users Information ╠════════════════════════════\n"
    "╔══════════╣ Checking 'sudo -l', sudoers files, and privileged Python paths\n"
    "    (root) NOPASSWD: /usr/bin/vim\n"
    "╔══════════╣ All users & groups\n"
    "uid=0(root) gid=0(root) groups=0(root)\n"
    "uid=1002(amy) gid=1002(amy) groups=1002(amy),27(sudo)\n"
    "════════════════════════════╣ Files with Interesting Permissions ╠════════════════════════════\n"
    "╔══════════╣ SUID - Check easy privesc, exploits and write perms\n"
    "-rwsr-xr-x 1 root root 63K Jan 10  2019 /usr/bin/su\n"
    "-rwsr-xr-x 1 root root 63K Jan 10  2019 /usr/bin/find\n"
    "-rwsr-xr-x 1 root root 16K Jan 10  2019 /opt/backup/runme\n"
    "╔══════════╣ SGID\n"
    "-rwxr-sr-x 1 root ssh 315K Feb  1  2020 /usr/bin/ssh-agent\n"
    "╔══════════╣ Capabilities\n"
    "/usr/bin/python3.8 = cap_setuid+ep\n"
    "/usr/bin/ping = cap_net_raw+ep\n"
    "══╣ Processes with capability sets (non-zero CapEff/CapAmb, limit 40)\n"
    "CapEff: 0x3f=cap_chown,cap_setuid\n"
    "╔══════════╣ Interesting writable files owned by me or writable by everyone (not in Home) (max 200)\n"
    "/tmp\n/home/bob/x\n/etc/passwd\n"
    "╔══════════╣ Passwd checks\n"
    "═╣ Writable passwd file? ................ /etc/passwd is writable\n"
    "═╣ Can I read shadow files? ............. No\n"
    "════════════════════════════╣ Processes, Crons, Timers, Services and Sockets ╠════════════════════════════\n"
    "╔══════════╣ Check for vulnerable cron jobs\n"
    "17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n"
    "*/2 * * * * root /opt/scripts/clean.sh\n"
    "════════════════════════════╣ Network Information ╠════════════════════════════\n"
    "╔══════════╣ Active Ports\n"
    "tcp   0   0 127.0.0.1:8080   0.0.0.0:*   LISTEN   -\n"
    "tcp   0   0 0.0.0.0:22   0.0.0.0:*   LISTEN   -\n"
    "════════════════════════════╣ System Information ╠════════════════════════════\n"
    "╔══════════╣ Kernel Exploit Registry\n"
    f"{E}[1;31;103mCVE: CVE-2021-3493 | Name: Ubuntu OverlayFS | Rank: 1{E}[0m\n"
)
WIN = (
    "════════════════════════════╣ Users Information ╠════════════════════════════\n"
    "╔══════════╣ Current Token privileges\n"
    "    SeImpersonatePrivilege: SE_PRIVILEGE_ENABLED_BY_DEFAULT, SE_PRIVILEGE_ENABLED\n"
    "    SeShutdownPrivilege: DISABLED\n"
    "╔══════════╣ Checking AlwaysInstallElevated\n"
    "    AlwaysInstallElevated set to 1 in HKLM!\n"
    "╔══════════╣ Looking for AutoLogon credentials\n"
    "    DefaultUserName               :  svc\n"
    "    DefaultPassword               :  Winter1!\n"
    "╔══════════╣ Interesting Services -non Microsoft-\n"
    "    Foo(Foo)[C:\\Program Files\\Foo Bar\\foo.exe] - Auto - Running - No quotes and Space detected\n"
    "    File Permissions: Users [AllAccess]\n"
    "╔══════════╣ PowerShell Settings\n"
    "    PS history file: C:\\Users\\svc\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt\n"
)


def _leads(text):
    tree, _ = P.parse(text)
    leads, cve, notes = P.find_leads(tree)
    return {l['what']: l for l in leads}, cve, leads


def test_linux_leads_come_from_the_text_not_the_colours():
    by, cve, ordered = _leads(LIN)
    assert ordered[0]['what'] == 'sudo rule'
    assert 'You are in the docker group' in by
    suid = ' '.join(by['SUID/SGID binary worth a look']['evidence'])
    assert '/usr/bin/find' in suid and '/opt/backup/runme' in suid
    assert '/usr/bin/su ' not in suid and 'ssh-agent' not in suid       # stock binaries stay out
    caps = by['File capability']['evidence']
    assert len(caps) == 1 and 'python3.8' in caps[0]                     # not ping, not the process list
    assert by['Writable file outside your home']['evidence'] == ['/etc/passwd']
    assert 'PEAS check: Writable passwd file' in by
    assert not any('shadow' in w for w in by)                            # answered "No"
    cron = by['Cron job']['evidence']
    assert len(cron) == 1 and 'clean.sh' in cron[0]                      # run-parts default is not a lead
    assert '8080' in by['Service listening on localhost only']['next']
    assert 'amy (sudo)' in by['Other users who can reach root']['evidence'][0]
    assert cve == [{'id': 'CVE-2021-3493', 'name': 'Ubuntu OverlayFS', 'tested': False}]
    assert 'SUID' not in ' '.join(w for w in by if 'CVE' in w)           # kernel hits are never a lead


def test_windows_leads():
    by, _, ordered = _leads(WIN)
    assert ordered[0]['what'] == 'Token privilege SeImpersonatePrivilege'
    assert not any('SeShutdown' in w for w in by)
    for what in ('AlwaysInstallElevated is on', 'AutoLogon credentials', 'Unquoted service path',
                 'Writable service / autorun / task file', 'PowerShell history file'):
        assert what in by, what


def test_peas_reporting_on_itself_is_not_a_lead():
    text = ("╔══════════╣ Searching passwords in history files\n"
            "/home/bob/.bash_history:./linpeas.sh | tee out.txt\n"
            "/home/bob/.bash_history:grep -rn password /etc\n"
            "/home/bob/.bash_history:mysql -u root -p S3cret!\n")
    by, _, _ = _leads(text)
    assert by['Password-like line in a history file']['evidence'] == ['/home/bob/.bash_history:mysql -u root -p S3cret!']
