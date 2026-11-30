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
