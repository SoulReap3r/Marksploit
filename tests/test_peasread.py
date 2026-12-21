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


def test_utf16_winpeas_cp437_box_glyphs_are_repaired(tmp_path):
    capture = ('Í' * 36 + '¹ System Information (T1082) Ì' + 'Í' * 12 + '\n'
               'É' + 'Í' * 10 + '¹ Basic System Information (T1082)\n'
               'È Check this setting\n'
               'OS Name: Windows 10\n')
    text, _ = P.read_text(_write(tmp_path, 'win.txt', capture.encode('utf-16')))
    tree, stats = P.parse(text)
    assert stats['box'] == 2
    section = tree.root['System Information']['sections']['Basic System Information']
    assert section['infos'] == ['Check this setting']
    assert section['lines'][0]['clean_text'] == 'OS Name: Windows 10'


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
    assert '<details class="top">' in page
    assert '<details id="s1"><summary>' in page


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


def test_cli_red_preview_groups_paths_and_caps_long_lines(tmp_path, capsys):
    red = f'{E}[1;31m' + ('long red line ' * 20) + f'{E}[0m'
    capture = _write(tmp_path, 'r.txt', (
        '════════════════════════════╣ System Information ╠════════════════════════════\n'
        + red + '\n' + red + '\n').encode())
    assert P.main([capture, '--top', '2']) == 0
    output = capsys.readouterr().out
    preview = output.split(' RED PREVIEW', 1)[1].split('  Full detail:', 1)[0]
    assert 'first 1 of 1' in preview  # duplicate flags are deduplicated
    assert preview.count('System Information') == 1
    assert '...' in preview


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
    "    File Permissions \"C:\\Program Files\\Foo Bar\\foo.exe\": Users [AllAccess]\n"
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
                 'Writable executable or script candidate', 'PowerShell history file'):
        assert what in by, what


def test_windows_token_context_only_reports_enabled_privilege():
    text = ('É' + 'Í' * 10 + '¹ Token privileges\n'
            'È Token-manipulation context: SeDebugPrivilege=not present, '
            'SeImpersonatePrivilege=SE_PRIVILEGE_ENABLED_BY_DEFAULT, SE_PRIVILEGE_ENABLED, '
            'SeAssignPrimaryTokenPrivilege=not present\n'
            'SeImpersonatePrivilege: SE_PRIVILEGE_ENABLED_BY_DEFAULT, SE_PRIVILEGE_ENABLED\n')
    by, _, _ = _leads(text)
    assert 'Token privilege SeImpersonatePrivilege' in by
    assert 'Token privilege SeDebugPrivilege' not in by
    assert 'Token privilege SeAssignPrimaryTokenPrivilege' not in by


def test_autologon_username_alone_is_not_a_credential():
    by, _, _ = _leads('DefaultDomainName : example.local\nDefaultUserName : alice\n')
    assert 'AutoLogon credentials' not in by


def test_unquoted_service_without_space_in_executable_path_is_not_a_lead():
    by, _, _ = _leads('Foo[ C:\\wamp64\\bin\\foo.exe [arguments redacted]] - No quotes and Space detected\n')
    assert 'Unquoted service path' not in by


def test_generic_writable_file_permission_is_not_service_evidence():
    by, _, _ = _leads('File Permissions: Authenticated Users [Allow: WriteData/CreateFiles]\n')
    assert 'Writable executable or script candidate' not in by


def test_peas_reporting_on_itself_is_not_a_lead():
    text = ("╔══════════╣ Searching passwords in history files\n"
            "/home/bob/.bash_history:./linpeas.sh | tee out.txt\n"
            "/home/bob/.bash_history:grep -rn password /etc\n"
            "/home/bob/.bash_history:mysql -u root -p S3cret!\n")
    by, _, _ = _leads(text)
    assert by['Password-like line in a history file']['evidence'] == ['/home/bob/.bash_history:mysql -u root -p S3cret!']


# ---------------------------------------------------------------- guidance (v2.2)
SVC = (
    "════════════════════════════╣ System Information ╠════════════════════════════\n"
    "╔══════════╣ Basic System Information\n"
    "    Hostname: MS01\n    Domain Name: lab.local\n    OS Name: Windows 10 Pro\n    PartOfDomain: True\n"
    "════════════════════════════╣ Users Information ╠════════════════════════════\n"
    "╔══════════╣ Users\n    Current user: bob\n"
    "╔══════════╣ Current Token privileges\n"
    "    SeImpersonatePrivilege: SE_PRIVILEGE_ENABLED_BY_DEFAULT, SE_PRIVILEGE_ENABLED\n"
    "╔══════════╣ Home folders found\n    C:\\Users\\Public\n    C:\\Users\\bob : bob [Allow: AllAccess]\n    C:\\Users\\amy\n"
    "╔══════════╣ Looking for AutoLogon credentials\n    DefaultUserName               :  amy\n"
    "════════════════════════════╣ Services Information ╠════════════════════════════\n"
    "╔══════════╣ Interesting Services -non Microsoft-\n"
    '    web(Acme - web)["c:\\app\\bin\\httpd.exe" [arguments redacted]] - Autoload\n'
    "    File Permissions: Authenticated Users [Allow: WriteData/CreateFiles]\n"
    "   =================================================================\n"
    "    other(other)[C:\\Windows\\other.exe] - Autoload\n"
    "╔══════════╣ Checking Credential manager\n    [!] Unable to enumerate credentials automatically\n"
)


def _brief(text, lhost='10.0.0.5'):
    tree, _ = P.parse(text)
    leads, cve, notes = P.find_leads(tree)
    ctx = P.find_context(tree)
    ctx['lhost'], ctx['lport'] = lhost, 443
    return P.build_brief({'leads': leads, 'cve': cve, 'notes': notes, 'ctx': ctx, 'tool': 'winPEAS'}), ctx


def test_writable_service_binary_is_a_lead_with_its_own_commands():
    brief, _ = _brief(SVC)
    card = next(g for g in brief['items'] if g['lead']['what'] == 'Service binary you can overwrite')
    assert len(card['lead']['evidence']) == 1 and 'other' not in card['lead']['evidence'][0]
    commands = [text for where, text in card['run'] if where == 'box']
    assert 'sc.exe stop web' in commands                       # plain "sc" is Set-Content in PowerShell
    assert any('c:\\app\\bin\\httpd.exe.bak' in c for c in commands)
    assert not any(' & ' in c for c in commands)               # must paste into cmd and PowerShell alike


def test_quick_wins_come_first_and_commands_carry_the_kali_address():
    brief, _ = _brief(SVC)
    first = brief['items'][0]
    assert first['tier'] == P.QUICK and first['n'] == 1 and 'SeImpersonate' in first['title']
    assert any('10.0.0.5 443' in text for _, text in first['run'])
    assert [g['tier'] for g in brief['items']] == sorted((g['tier'] for g in brief['items']), key=lambda t: t != P.QUICK)
    assert P.verdict(brief).startswith('1 quick win | 1 to check')
    no_ip, _ = _brief(SVC, lhost='')
    assert any('<KALI_IP>' in text for _, text in no_ip['items'][0]['run'])


def test_context_gives_pointers_not_leads():
    brief, ctx = _brief(SVC)
    assert (ctx['host'], ctx['domain'], ctx['user'], ctx['homes']) == ('MS01', 'lab.local', 'bob', ['amy'])
    text = ' '.join(t + ' ' + c for t, c in brief['pointers'])
    assert 'AutoLogon is set for amy' in text and 'lsadump::secrets' in text
    assert 'cmdkey /list' in text                               # PEAS failed that check: do it by hand
    assert brief['who'][1] == 'MS01.lab.local'


def test_long_file_lists_collapse_to_folders():
    lead = {'what': 'Writable executable or script candidate',
            'evidence': ['File Permissions "C:\\a\\%d.exe": Users [Allow: WriteData]' % i for i in range(9)]
            + ['File Permissions "C:\\b\\x.exe": Users [Allow: WriteData]']}
    rows, more, unit = P.group_evidence(lead, 3)
    assert rows[0].startswith('C:\\a\\  (9: 0.exe') and rows[1].startswith('C:\\b\\  (1: x.exe') and (more, unit) == (0, 'folders')


def test_cli_screen_and_reports_lead_with_what_to_do(tmp_path, capsys):
    capture = _write(tmp_path, 'wp.txt', SVC.encode())
    assert P.main([capture, '--lhost', '10.0.0.5', '--lport', '9001']) == 0
    screen = capsys.readouterr().out
    assert screen.index('START HERE') < screen.index('THEN CHECK THESE') < screen.index('KEEP IN MIND')
    assert 'rlwrap nc -lvnp 9001' in screen and '[QUICK WIN ~5 min]' in screen
    assert 'Workbook hint' not in screen
    page = (tmp_path / 'wp.html').read_text(encoding='utf-8')
    assert 'class="cp"' in page and 'If you are stuck' in page and 'GodPotato' in page
    report = (tmp_path / 'wp.clean.txt').read_text(encoding='utf-8')
    assert 'WHAT TO DO NEXT' in report and 'IF YOU ARE STUCK' in report


def test_linux_brief_uses_linux_checklist():
    tree, _ = P.parse(LIN)
    leads, cve, notes = P.find_leads(tree)
    ctx = P.find_context(tree)
    brief = P.build_brief({'leads': leads, 'cve': cve, 'notes': notes, 'ctx': ctx, 'tool': 'linPEAS'})
    assert brief['family'] == 'linux' and ctx['user'] == 'bob'
    assert brief['items'][0]['lead']['what'] == 'sudo rule'
    assert any('pspy64' in cmd for cmd, _ in brief['stuck'])
    assert brief['rest'] == ['CVE-2021-3493 (Ubuntu OverlayFS)']
