"""Fixture-driven tests for --matrix (the post-pivot next-hop decision mode).

No live nxc: _run_nxc_probe is monkeypatched with canned nxc output so the
cell classification, scope planning and reason mapping are proven in isolation.
All hosts/creds/domains below are invented fixtures, never real engagement data.
Run from the repo root:

    pytest -q tests/test_matrix.py
"""

import importlib.util
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("nxc_plus", ROOT / "nxc_plus.py")
nxc_plus = importlib.util.module_from_spec(SPEC)
sys.modules["nxc_plus"] = nxc_plus
SPEC.loader.exec_module(nxc_plus)


def _make(**over):
    """Minimal NxcPlus for matrix unit tests (invented values only)."""
    kw = dict(
        targets=["10.0.0.12"], users=["svc_sql"], passwords=["Summer2024!"],
        hashes=[], kerberos=False, protocols=list(nxc_plus.ALL_PROTOCOLS),
        log_file="/dev/null", creds_file=None, json_out=None, save_file=None,
        script_file=None, workers=1, target_workers=1, quiet=True, verbose=False,
        debug=False, no_port_probe=True, extra_hash=None, spray=False,
        spray_delay=0, auto_enum=False, timeout_skip=False, domain="corp.local",
        matrix=True,
    )
    kw.update(over)
    return nxc_plus.NxcPlus(**kw)


def _probe(stdout):
    """A fake _run_nxc_probe returning canned stdout, no stderr, no timeout."""
    return lambda cmd, tunneled: (stdout, "", False)


# ── reason mapping ──────────────────────────────────────────────────────
class TestReason:
    @pytest.mark.parametrize("line,verdict", [
        ("x STATUS_ACCOUNT_DISABLED",       "disabled"),
        ("x STATUS_ACCOUNT_LOCKED_OUT",     "locked"),
        ("x STATUS_PASSWORD_EXPIRED",       "expired"),
        ("x STATUS_LOGON_TYPE_NOT_GRANTED", "no-logon"),
        ("x STATUS_ACCOUNT_RESTRICTION",    "no-logon"),
        ("x STATUS_LOGON_FAILURE",          "fail"),
        ("something unrecognised",          "fail"),
    ])
    def test_map(self, line, verdict):
        assert nxc_plus._matrix_reason(line) == verdict


class TestCell:
    def test_is_valid(self):
        for st in ("admin", "shell", "valid", "no-logon"):
            assert nxc_plus.MatrixCell(st).is_valid
        for st in ("guest", "disabled", "locked", "fail", "na", "timeout"):
            assert not nxc_plus.MatrixCell(st).is_valid


# ── cell classification from canned nxc output ──────────────────────────
class TestProbe:
    def test_admin(self, monkeypatch):
        r = _make()
        monkeypatch.setattr(r, "_run_nxc_probe", _probe(
            "SMB 10.0.0.12 445 HOST2 [*] Windows 10 (name:HOST2) (domain:corp.local)\n"
            "SMB 10.0.0.12 445 HOST2 [+] corp.local\\svc_sql:Summer2024! (Pwn3d!)"))
        cell, hn, isdc = r._matrix_probe("10.0.0.12", r.creds[0], "smb", False)
        assert cell.status == "admin"
        assert hn == "HOST2"

    def test_valid_not_admin(self, monkeypatch):
        r = _make()
        monkeypatch.setattr(r, "_run_nxc_probe", _probe(
            "SMB 10.0.0.12 445 HOST2 [*] Windows 10 (name:HOST2) (domain:corp.local)\n"
            "SMB 10.0.0.12 445 HOST2 [+] corp.local\\alice:pw"))
        cell, _hn, _d = r._matrix_probe("10.0.0.12", r.creds[0], "smb", False)
        assert cell.status == "valid"

    def test_winrm_pwn3d_is_shell_not_admin(self, monkeypatch):
        # nxc WinRM "(Pwn3d!)" = Remote Management shell, NOT local admin.
        r = _make()
        monkeypatch.setattr(r, "_run_nxc_probe", _probe(
            "WINRM 10 5985 HOST1 [*] x (name:HOST1)\n"
            "WINRM 10 5985 HOST1 [+] corp.local\\alice:pw (Pwn3d!)"))
        cell, _h, _d = r._matrix_probe("10", r.creds[0], "winrm", False)
        assert cell.status == "shell"

    def test_smb_pwn3d_is_admin(self, monkeypatch):
        r = _make()
        monkeypatch.setattr(r, "_run_nxc_probe", _probe(
            "SMB 10 445 HOST2 [*] x\nSMB 10 445 HOST2 [+] corp.local\\a:p (Pwn3d!)"))
        cell, _h, _d = r._matrix_probe("10", r.creds[0], "smb", False)
        assert cell.status == "admin"

    def test_mssql_pwn3d_is_admin(self, monkeypatch):
        r = _make()
        monkeypatch.setattr(r, "_run_nxc_probe", _probe(
            "MSSQL 10 1433 HOST2 [*] x\nMSSQL 10 1433 HOST2 [+] corp.local\\svc_sql:p (Pwn3d!)"))
        cell, _h, _d = r._matrix_probe("10", r.creds[0], "mssql", False)
        assert cell.status == "admin"

    def test_guest(self, monkeypatch):
        r = _make()
        monkeypatch.setattr(r, "_run_nxc_probe", _probe(
            "SMB 10 445 HOST2 [*] x\nSMB 10 445 HOST2 [+] corp.local\\u:p (Guest)"))
        cell, _h, _d = r._matrix_probe("10", r.creds[0], "smb", False)
        assert cell.status == "guest"

    def test_disabled(self, monkeypatch):
        r = _make()
        monkeypatch.setattr(r, "_run_nxc_probe", _probe(
            "SMB 10 445 HOST2 [*] x (name:HOST2)\n"
            "SMB 10 445 HOST2 [-] corp.local\\bob:pw STATUS_ACCOUNT_DISABLED"))
        cell, _h, _d = r._matrix_probe("10", r.creds[0], "smb", False)
        assert cell.status == "disabled"

    def test_no_logon_is_valid(self, monkeypatch):
        r = _make()
        monkeypatch.setattr(r, "_run_nxc_probe", _probe(
            "WINRM 10 5985 HOST2 [*] x\n"
            "WINRM 10 5985 HOST2 [-] corp.local\\u:p STATUS_LOGON_TYPE_NOT_GRANTED"))
        cell, _h, _d = r._matrix_probe("10", r.creds[0], "winrm", False)
        assert cell.status == "no-logon"
        assert cell.is_valid

    def test_wrong_secret(self, monkeypatch):
        r = _make()
        monkeypatch.setattr(r, "_run_nxc_probe", _probe(
            "SMB 10 445 HOST2 [*] x\nSMB 10 445 HOST2 [-] corp.local\\u:bad STATUS_LOGON_FAILURE"))
        cell, _h, _d = r._matrix_probe("10", r.creds[0], "smb", False)
        assert cell.status == "fail"

    def test_connection_error_is_na(self, monkeypatch):
        r = _make()
        monkeypatch.setattr(r, "_run_nxc_probe", _probe(
            "RDP 10 3389 HOST2 [-] Connection Error: Error while reading from remote"))
        cell, _h, _d = r._matrix_probe("10", r.creds[0], "rdp", False)
        assert cell.status == "na"

    def test_timeout(self, monkeypatch):
        r = _make()
        monkeypatch.setattr(r, "_run_nxc_probe", lambda cmd, t: ("", "", True))
        cell, _h, _d = r._matrix_probe("10", r.creds[0], "smb", False)
        assert cell.status == "timeout"


# ── scope / plan logic ──────────────────────────────────────────────────
class TestPlan:
    def test_ldap_domain_only_smb_both(self):
        r = _make(protocols=["smb", "ldap"])
        plan = r._matrix_plan(["smb", "ldap"])
        scopes = {(proto, la) for _h, _ci, _c, proto, la in plan}
        assert ("smb", False) in scopes and ("smb", True) in scopes   # local + domain
        assert ("ldap", False) in scopes and ("ldap", True) not in scopes  # domain only

    def test_columns_default_skips_ldap(self):
        r = _make()   # default protocols = ALL
        assert r._matrix_columns() == ["smb", "winrm", "rdp", "mssql"]

    def test_columns_explicit_protocols_allows_ldap(self):
        r = _make(protocols=["smb", "ldap", "winrm"])
        assert r._matrix_columns() == ["smb", "winrm", "ldap"]   # MATRIX_ALL order

    def test_hash_skips_non_windows(self):
        r = _make(users=["admin"], passwords=[],
                  hashes=["aad3b435b51404eeaad3b435b51404ee"],
                  protocols=["smb", "ssh"])
        plan = r._matrix_plan(["smb", "ssh"])
        protos = {proto for _h, _ci, _c, proto, _la in plan}
        assert "smb" in protos and "ssh" not in protos   # hash is Windows-only


# ── hits-only table rendering ────────────────────────────────────────────
class TestHitsOnly:
    def _grid(self):
        C = nxc_plus.MatrixCell
        # cred 0 (a:p) lands on smb; cred 1 (b:p) misses everything
        return {"h": {
            (0, False, "smb"):   C("valid"),
            (0, False, "winrm"): C("fail"),
            (1, False, "smb"):   C("fail"),
            (1, False, "winrm"): C("fail"),
        }}, {"h": {"hostname": "H", "is_dc": False}}

    def test_all_miss_rows_hidden_by_default(self, capsys):
        r = _make(users=["a", "b"], passwords=["p"]); r.targets = ["h"]
        grid, meta = self._grid()
        r._print_matrix_table(grid, meta, ["smb", "winrm"])
        out = capsys.readouterr().out
        assert "a:p" in out          # the hit row shows
        assert "b:p" not in out      # the all-miss row is hidden
        assert "landed nothing" in out       # and it's accounted for

    def test_verbose_shows_full_grid(self, capsys):
        r = _make(users=["a", "b"], passwords=["p"], verbose=True); r.targets = ["h"]
        grid, meta = self._grid()
        r._print_matrix_table(grid, meta, ["smb", "winrm"])
        out = capsys.readouterr().out
        assert "a:p" in out and "b:p" in out     # both rows, nothing hidden

    def test_no_hits_says_so(self, capsys):
        r = _make(users=["b"], passwords=["p"]); r.targets = ["h"]
        grid = {"h": {(0, False, "smb"): nxc_plus.MatrixCell("fail"),
                      (0, False, "winrm"): nxc_plus.MatrixCell("fail")}}
        meta = {"h": {"hostname": "H", "is_dc": False}}
        r._print_matrix_table(grid, meta, ["smb", "winrm"])
        out = capsys.readouterr().out
        assert "no login landed" in out.lower()


# ── impacket / nxc command strings ──────────────────────────────────────
class TestCmdStrings:
    def test_impacket_password(self):
        r = _make()
        s = r._impacket_target(r.creds[0], "10.0.0.10")
        assert s == "'corp.local/svc_sql:Summer2024!@10.0.0.10'"

    def test_impacket_hash(self):
        r = _make(users=["Administrator"], passwords=[],
                  hashes=["31d6cfe0d16ae931b73c59d7e0c089c0"])
        s = r._impacket_target(r.creds[0], "10.0.0.12")
        assert "-hashes :31d6cfe0d16ae931b73c59d7e0c089c0" in s

    def test_nxc_creds_local_auth(self):
        r = _make()
        assert "--local-auth" in r._nxc_creds_str(r.creds[0], True)
        assert "-d corp.local" in r._nxc_creds_str(r.creds[0], False)
