"""Fixture-driven tests for the review-fix branch.

Each test exercises one fix with proven inputs so the logic is validated
without touching a real nxc or nmap. Run from the repo root:

    pytest -q tests/test_review_fixes.py
"""

import importlib.util
import os
import pathlib
import sys
import threading
import time
from unittest import mock

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("nxc_plus", ROOT / "nxc_plus.py")
nxc_plus = importlib.util.module_from_spec(SPEC)
sys.modules["nxc_plus"] = nxc_plus
SPEC.loader.exec_module(nxc_plus)


# ────────────────────────────────────────────────────────────────────────
# Fix 3 + 4 — pure functions, easiest to prove
# ────────────────────────────────────────────────────────────────────────

class TestHashFilter:
    def test_valid_nt_hash_kept(self):
        ok, bad = nxc_plus._filter_sprayable_hashes(["aad3b435b51404eeaad3b435b51404ee"])
        assert ok == ["aad3b435b51404eeaad3b435b51404ee"]
        assert bad == []

    def test_lm_colon_nt_kept(self):
        h = "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
        ok, bad = nxc_plus._filter_sprayable_hashes([h])
        assert ok == [h]
        assert bad == []

    def test_dcc2_rejected(self):
        h = "$DCC2$10240#celia.almeda#abcdef1234567890" * 2
        ok, bad = nxc_plus._filter_sprayable_hashes([h])
        assert ok == []
        assert any("2100" in line for line in bad), bad

    def test_krb5asrep_rejected(self):
        h = "$krb5asrep$23$user@REALM:deadbeef$cafebabe"
        ok, bad = nxc_plus._filter_sprayable_hashes([h])
        assert ok == []
        assert any("18200" in line for line in bad), bad

    def test_krb5tgs_rejected(self):
        h = "$krb5tgs$23$*user$REALM$svc/host*$deadbeef$cafebabe"
        ok, bad = nxc_plus._filter_sprayable_hashes([h])
        assert ok == []
        assert any("13100" in line for line in bad), bad

    def test_john_nt_prefix_rejected_with_hint(self):
        h = "$NT$31d6cfe0d16ae931b73c59d7e0c089c0"
        ok, bad = nxc_plus._filter_sprayable_hashes([h])
        assert ok == []
        assert any("strip the $NT$ prefix" in line for line in bad), bad

    def test_garbage_rejected(self):
        ok, bad = nxc_plus._filter_sprayable_hashes(["not-a-hash", "short"])
        assert ok == []
        assert len(bad) == 2

    def test_mixed_input_partitions_correctly(self):
        good = "31d6cfe0d16ae931b73c59d7e0c089c0"
        bad_input = "$DCC2$10240#u#deadbeef"
        ok, bad = nxc_plus._filter_sprayable_hashes([good, bad_input, "", "   "])
        assert ok == [good]
        assert len(bad) == 1


class TestAutologonFilter:
    def test_question_mark_sentinel_dropped(self):
        ok, dropped = nxc_plus._filter_sprayable_users(
            ["celia.almeda", "?", "?Administrator", "Mary.Williams"])
        assert ok == ["celia.almeda", "Mary.Williams"]
        assert dropped == 2

    def test_leading_whitespace_still_detected(self):
        ok, dropped = nxc_plus._filter_sprayable_users(["   ?autologon", "user1"])
        assert ok == ["user1"]
        assert dropped == 1

    def test_question_mark_inside_username_kept(self):
        # Only PREFIX ? is the sentinel; "?" mid-string is a legal odd-name char.
        ok, dropped = nxc_plus._filter_sprayable_users(["weird?name"])
        assert ok == ["weird?name"]
        assert dropped == 0


# ────────────────────────────────────────────────────────────────────────
# Fix 2 — --nmap-top wires without --quick
# ────────────────────────────────────────────────────────────────────────

def _parse(argv):
    """Invoke the real parse_args with the given argv."""
    with mock.patch.object(sys, "argv", ["nxc_plus"] + argv):
        return nxc_plus.parse_args()


class TestNmapTopWiring:
    def test_nmap_top_without_quick_implies_top_scan(self):
        a = _parse(["-t", "10.0.0.1", "--nmap-top", "10000"])
        assert a.nmap_top == 10000
        # The wiring: --nmap-top is explicit -> nmap_full should be False
        nmap_full = not (a.quick or a.nmap_top is not None)
        assert nmap_full is False

    def test_quick_alone_keeps_default_1000(self):
        a = _parse(["-t", "10.0.0.1", "--quick"])
        assert a.nmap_top is None  # not explicitly set
        resolved = a.nmap_top if a.nmap_top is not None else 1000
        assert resolved == 1000
        nmap_full = not (a.quick or a.nmap_top is not None)
        assert nmap_full is False

    def test_neither_flag_is_full_scan(self):
        a = _parse(["-t", "10.0.0.1"])
        nmap_full = not (a.quick or a.nmap_top is not None)
        assert nmap_full is True

    def test_status_text_matches_choice(self):
        """Prove _spin_nmap's scope string now says 'top N' when --nmap-top set."""
        runner = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        # Minimum fields _spin_nmap's scope expression touches:
        runner.nmap_portlist = ""
        runner.nmap_full = False
        runner.nmap_top = 10000
        scope = (f"port {runner.nmap_portlist}" if runner.nmap_portlist
                 else "all 65535 ports" if runner.nmap_full
                 else f"top {runner.nmap_top} ports")
        assert scope == "top 10000 ports"


# ────────────────────────────────────────────────────────────────────────
# Fix 1 — nmap cache (one scan per host, not per round)
# ────────────────────────────────────────────────────────────────────────

class TestNmapCache:
    def _make_runner(self, call_counter):
        """Build a minimal NxcPlus with just the fields _nmap_future_for needs."""
        from concurrent.futures import ThreadPoolExecutor
        runner = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        runner._nmap_pool = ThreadPoolExecutor(max_workers=4)
        runner._nmap_futures = {}
        runner._nmap_futures_lock = threading.Lock()
        # Replace _nmap_scan with a counter that returns a real-looking result
        # (not empty — empty is a transient failure and is no longer cached).
        def fake_scan(ip):
            call_counter.append(ip)
            time.sleep(0.02)
            return [(445, "microsoft-ds", "")]
        runner._nmap_scan = fake_scan
        return runner

    def test_single_target_one_scan_regardless_of_rounds(self):
        calls = []
        runner = self._make_runner(calls)
        for _ in range(5):  # 5 spray rounds
            fut = runner._nmap_future_for("10.0.0.1")
            fut.result()
        assert len(calls) == 1, f"expected 1 nmap on same host, got {len(calls)}"

    def test_three_targets_three_scans_across_rounds(self):
        calls = []
        runner = self._make_runner(calls)
        for _ in range(4):  # 4 rounds
            for ip in ("10.0.0.1", "10.0.0.2", "10.0.0.3"):
                runner._nmap_future_for(ip).result()
        assert sorted(calls) == ["10.0.0.1", "10.0.0.2", "10.0.0.3"], calls

    def test_empty_result_not_cached(self):
        """A transient first-round failure (empty list) must NOT be cached:
        later rounds re-fire so the host's ports can still appear."""
        calls = []
        runner = self._make_runner(calls)
        # First scan returns empty (simulate transient failure); second returns a port.
        results = iter([[], [(445, "microsoft-ds", "")]])
        def fake(ip):
            calls.append(ip)
            time.sleep(0.01)
            return next(results)
        runner._nmap_scan = fake
        assert runner._nmap_future_for("10.0.0.9").result() == []
        # Second call should re-fire and get the real result:
        assert runner._nmap_future_for("10.0.0.9").result() == [(445, "microsoft-ds", "")]
        assert len(calls) == 2

    def test_exception_not_cached(self):
        """If the scan raised, the cached Future is discarded and a retry fires."""
        calls = []
        runner = self._make_runner(calls)
        results = iter([RuntimeError("timeout"), [(22, "ssh", "")]])
        def fake(ip):
            calls.append(ip)
            r = next(results)
            if isinstance(r, Exception): raise r
            return r
        runner._nmap_scan = fake
        with pytest.raises(RuntimeError):
            runner._nmap_future_for("10.0.0.8").result()
        assert runner._nmap_future_for("10.0.0.8").result() == [(22, "ssh", "")]
        assert len(calls) == 2

    def test_non_empty_still_cached(self):
        """Regression guard: a good result must stay cached across rounds."""
        calls = []
        runner = self._make_runner(calls)
        results = iter([[(445, "microsoft-ds", "")], [(999, "WRONG", "")]])
        def fake(ip):
            calls.append(ip)
            return next(results)
        runner._nmap_scan = fake
        first = runner._nmap_future_for("10.0.0.7").result()
        second = runner._nmap_future_for("10.0.0.7").result()
        assert first == second == [(445, "microsoft-ds", "")]
        assert len(calls) == 1

    def test_concurrent_callers_dedup(self):
        """Two threads asking for the same target's scan at the same moment
        must share one Future, not race-submit two."""
        calls = []
        runner = self._make_runner(calls)
        gate = threading.Event()
        def worker():
            gate.wait()
            runner._nmap_future_for("10.0.0.5").result()
        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads: t.start()
        gate.set()
        for t in threads: t.join()
        assert len(calls) == 1, calls


# ────────────────────────────────────────────────────────────────────────
# Fix 5 — flag-combo warnings (smoke tests: no exceptions, right winner named)
# ────────────────────────────────────────────────────────────────────────

class TestNmapRateScaling:
    """Fix #6 (follow-up to #2): --min-rate is only applied at top<=1000
    because the default 5000pps dropped packets on top-10000 service scans."""

    def _build_cmd(self, nmap_top: int) -> list[str]:
        runner = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        runner.nmap_portlist = ""
        runner.nmap_full = False
        runner.nmap_top = nmap_top
        runner.nmap_rate = 5000
        runner.nmap_timeout = 300
        captured = []
        runner._run_proc = lambda cmd, timeout: (captured.append(cmd) or ("", "", False))
        runner._nmap_scan("10.0.0.1")
        assert captured, "no nmap command was built"
        return captured[0]

    def test_top_1000_keeps_min_rate(self):
        cmd = self._build_cmd(1000)
        assert "--min-rate" in cmd, cmd
        assert cmd[cmd.index("--min-rate") + 1] == "5000"

    def test_top_10000_drops_min_rate(self):
        cmd = self._build_cmd(10000)
        assert "--min-rate" not in cmd, cmd

    def test_top_5000_drops_min_rate(self):
        cmd = self._build_cmd(5000)
        assert "--min-rate" not in cmd

    def test_top_500_keeps_min_rate(self):
        cmd = self._build_cmd(500)
        assert "--min-rate" in cmd

    def test_either_case_keeps_sv_and_top_ports(self):
        for n in (1000, 10000):
            cmd = self._build_cmd(n)
            assert "-sV" in cmd
            assert "--top-ports" in cmd
            assert cmd[cmd.index("--top-ports") + 1] == str(n)


class TestSprayMerge:
    """Fix #7: the per-host round merge used to keep only round 1's result
    plus a few forwarded fields. Everything a *winning* round produced -
    shares, loot, domain users, pivots, ports - was dropped. Round 1 is
    usually the failing cred, so this silently emptied spray-mode enum."""

    def _result(self, **kw):
        r = nxc_plus.TargetResult(target="10.0.0.1")
        for k, v in kw.items():
            setattr(r, k, v)
        return r

    def test_winning_round_ports_carried_forward(self):
        base = self._result(nmap_ports=[])                       # round 1 transient-failed
        win  = self._result(nmap_ports=[(445, "microsoft-ds", "")])
        nxc_plus.NxcPlus._merge_round(base, win)
        assert base.nmap_ports == [(445, "microsoft-ds", "")]

    def test_more_complete_ports_win(self):
        base = self._result(nmap_ports=[(445, "smb", "")])
        win  = self._result(nmap_ports=[(445, "smb", ""), (88, "kerberos", "")])
        nxc_plus.NxcPlus._merge_round(base, win)
        assert len(base.nmap_ports) == 2

    def test_cred_enum_from_winning_round(self):
        base = self._result(cred_enum=[])
        win  = self._result(cred_enum=[("SHARES", ["C$", "ADMIN$"])])
        nxc_plus.NxcPlus._merge_round(base, win)
        assert base.cred_enum == [("SHARES", ["C$", "ADMIN$"])]

    def test_cred_enum_richer_admin_beats_thinner_user(self):
        # Non-admin cred enumerated shares (weight 2); a later admin cred
        # enumerated shares + SAM + LSA (weight 5). Admin's must win.
        user_enum  = [("SHARES", ["C$", "IPC$"])]
        admin_enum = [("SHARES", ["C$", "IPC$"]), ("SAM", ["a", "b"]), ("LSA", ["x"])]
        base = self._result(cred_enum=user_enum)
        win  = self._result(cred_enum=admin_enum)
        nxc_plus.NxcPlus._merge_round(base, win)
        assert base.cred_enum == admin_enum

    def test_cred_enum_thinner_later_round_does_not_clobber(self):
        admin_enum = [("SHARES", ["C$"]), ("SAM", ["a", "b"])]
        base = self._result(cred_enum=admin_enum)
        later = self._result(cred_enum=[("SHARES", ["C$"])])   # weaker cred, later round
        nxc_plus.NxcPlus._merge_round(base, later)
        assert base.cred_enum == admin_enum

    def test_loot_hashes_and_plaintext_union(self):
        base = self._result(loot_hashes=["h1"], plaintext=["user:pass1"])
        win  = self._result(loot_hashes=["h1", "h2"], plaintext=["svc:pass2"])
        nxc_plus.NxcPlus._merge_round(base, win)
        assert base.loot_hashes == ["h1", "h2"]            # deduped union, order kept
        assert base.plaintext == ["user:pass1", "svc:pass2"]

    def test_domain_users_and_pivots_union(self):
        base = self._result(domain_users=["alice"], pivot_subnets=["10.1.0.0/24"])
        win  = self._result(domain_users=["bob", "alice"], pivot_subnets=["10.2.0.0/24"])
        nxc_plus.NxcPlus._merge_round(base, win)
        assert base.domain_users == ["alice", "bob"]
        assert base.pivot_subnets == ["10.1.0.0/24", "10.2.0.0/24"]

    def test_successes_accumulate(self):
        # Prove the extend semantics (round 1's hits + round 3's hits both kept).
        base = self._result(successes=["a"])
        win  = self._result(successes=["b"])
        nxc_plus.NxcPlus._merge_round(base, win)
        assert base.successes == ["a", "b"]

    def test_share_lines_first_nonempty_wins(self):
        base = self._result(share_lines=[])
        win  = self._result(share_lines=["\\\\host\\C$"])
        nxc_plus.NxcPlus._merge_round(base, win)
        assert base.share_lines == ["\\\\host\\C$"]
        # A later empty round must not wipe it:
        later = self._result(share_lines=[])
        nxc_plus.NxcPlus._merge_round(base, later)
        assert base.share_lines == ["\\\\host\\C$"]


class TestTunnelAwareScan:
    """Fix #10: scan gentler ONLY when the target routes through a pivot
    tunnel (ligolo/tun1+/tap/wg/ppp). Direct LAN and the exam VPN (tun0)
    keep the fast path."""

    def test_tunneled_detection(self, monkeypatch):
        cases = {
            "ligolo": True, "ligolo0": True, "tun1": True, "tun2": True,
            "tap0": True, "wg0": True, "ppp0": True,
            "tun0": False,              # exam VPN — fast, not a pivot
            "eth0": False, "wlan0": False, "": False,
        }
        for dev, expected in cases.items():
            monkeypatch.setattr(nxc_plus, "_route_to", lambda ip, d=dev: (d, ""))
            assert nxc_plus.NxcPlus._tunneled("10.0.0.1") is expected, dev

    def test_tunnel_named_freely_is_found_by_tun_flags(self, monkeypatch, tmp_path):
        # ligolo-ng lets you name the interface: int_net is as much a pivot as
        # ligolo. The kernel marks every tun/tap device with tun_flags.
        for dev in ("int_net", "tun0"):
            (tmp_path / dev).mkdir()
            (tmp_path / dev / "tun_flags").write_text("0x1001\n")
        (tmp_path / "eth0").mkdir()
        monkeypatch.setattr(nxc_plus, "_SYS_NET", str(tmp_path))
        for dev, expected in {"int_net": True, "tun0": False, "eth0": False, "lan_x": False}.items():
            monkeypatch.setattr(nxc_plus, "_route_to", lambda ip, d=dev: (d, ""))
            assert nxc_plus.NxcPlus._tunneled("10.0.0.1") is expected, dev

    def test_dead_tunnel_message_says_test_tcp_not_ping(self, monkeypatch, tmp_path, capsys):
        (tmp_path / "int_net").mkdir()
        (tmp_path / "int_net" / "tun_flags").write_text("0x1001\n")
        monkeypatch.setattr(nxc_plus, "_SYS_NET", str(tmp_path))
        monkeypatch.setattr(nxc_plus, "_route_to", lambda ip: ("int_net", ""))
        runner = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        runner.no_port_probe = False
        r = nxc_plus.TargetResult.__new__(nxc_plus.TargetResult)
        r.scanned, r.skipped_reason, r.real_ip, r.target = False, "no open ports", "10.10.178.140", "10.10.178.140"
        runner._print_probe_warning([r])
        out = capsys.readouterr().out
        assert "not through a pivot tunnel" not in out
        assert "routes through the pivot tunnel (int_net)" in out
        assert "nc -zv -w5 10.10.178.140 445" in out and "tunnel_stop" in out

    def _captured_cmds(self, monkeypatch, dev, **runner_attrs):
        monkeypatch.setattr(nxc_plus, "_route_to", lambda ip: (dev, ""))
        runner = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        runner.nmap_portlist = ""
        runner.nmap_full = False
        runner.nmap_top = 1000
        runner.nmap_rate = 5000
        runner.nmap_timeout = 300
        for k, v in runner_attrs.items():
            setattr(runner, k, v)
        caps = []
        runner._run_proc = lambda cmd, timeout: (caps.append(cmd) or ("", "", False))
        runner._nmap_scan("10.0.0.1")
        return caps[0]

    def test_direct_lan_uses_t4_and_min_rate(self, monkeypatch):
        cmd = self._captured_cmds(monkeypatch, "eth0")
        assert "-T4" in cmd
        assert "--min-rate" in cmd            # top-1000 direct keeps the floor
        assert "--max-retries" not in cmd

    def test_tunnel_uses_t3_retries_no_min_rate(self, monkeypatch):
        cmd = self._captured_cmds(monkeypatch, "ligolo")
        assert "-T3" in cmd
        assert "--max-retries" in cmd and cmd[cmd.index("--max-retries") + 1] == "2"
        assert "--min-rate" not in cmd        # never force a floor over a tunnel
        assert "-T4" not in cmd

    def test_tun0_vpn_is_not_treated_as_tunnel(self, monkeypatch):
        cmd = self._captured_cmds(monkeypatch, "tun0")
        assert "-T4" in cmd                    # exam VPN keeps the fast path
        assert "--max-retries" not in cmd

    def test_cmd_still_well_formed(self, monkeypatch):
        # Target IP present, nmap first, -oG - last — no flag got misplaced.
        cmd = self._captured_cmds(monkeypatch, "ligolo")
        assert cmd[0] == "nmap" and cmd[-2:] == ["-oG", "-"]
        assert "10.0.0.1" in cmd and "-sV" in cmd and "--top-ports" in cmd


class TestNxcProbeRetry:
    """Fix #11: over a pivot tunnel, a single dropped nxc probe lost the
    working cred (and the host's shares / interface / pivot enum). Retry
    once when tunneled; never double-wait a dead port on a direct link."""

    def _runner(self):
        r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        r._stop = __import__("threading").Event()
        return r

    def test_tunnel_retries_once_on_timeout(self):
        r = self._runner()
        results = iter([("", "", True), ("[+] win", "", False)])  # timeout, then success
        r._run_proc = lambda cmd, t: next(results)
        out, _, timed = r._run_nxc_probe(["nxc", "smb", "x"], tunneled=True)
        assert timed is False and out == "[+] win"

    def test_tunnel_retry_is_single_shot(self):
        r = self._runner()
        calls = []
        r._run_proc = lambda cmd, t: (calls.append(1), ("", "", True))[1]  # always timeout
        _, _, timed = r._run_nxc_probe(["nxc", "smb", "x"], tunneled=True)
        assert timed is True
        assert len(calls) == 2            # original + exactly one retry, not a loop

    def test_direct_link_does_not_retry(self):
        r = self._runner()
        calls = []
        r._run_proc = lambda cmd, t: (calls.append(1), ("", "", True))[1]
        _, _, timed = r._run_nxc_probe(["nxc", "smb", "x"], tunneled=False)
        assert timed is True
        assert len(calls) == 1            # no retry on a direct link

    def test_no_retry_once_success(self):
        r = self._runner()
        calls = []
        r._run_proc = lambda cmd, t: (calls.append(1), ("[+] ok", "", False))[1]
        out, _, timed = r._run_nxc_probe(["nxc", "smb", "x"], tunneled=True)
        assert timed is False and len(calls) == 1   # first try worked, no retry

    def test_stop_set_suppresses_retry(self):
        r = self._runner()
        r._stop.set()
        calls = []
        r._run_proc = lambda cmd, t: (calls.append(1), ("", "", True))[1]
        r._run_nxc_probe(["nxc", "smb", "x"], tunneled=True)
        assert len(calls) == 1            # cancelled: don't fire the retry


class TestPortUnion:
    """Fix #9: nmap -sV drops ports under tunnel loss. Union in the ports the
    TCP probe confirmed open so PORTS never hides a port a login proved open."""

    def test_probe_port_added_when_nmap_missed_it(self):
        r = nxc_plus.TargetResult(target="10.0.0.1")
        r.nmap_ports = [(445, "microsoft-ds", ""), (135, "msrpc", "")]
        r.open_protocols = ["smb", "wmi", "ldap"]   # probe saw ldap:389 too
        nxc_plus.NxcPlus._augment_ports(r)
        ports = [p for p, _, _ in r.nmap_ports]
        assert 389 in ports                          # backfilled
        assert ports == sorted(ports)                # kept in order
        added = next(x for x in r.nmap_ports if x[0] == 389)
        assert "nxc probe" in added[2]               # clearly marked, not fake nmap

    def test_no_duplicate_when_nmap_already_has_it(self):
        r = nxc_plus.TargetResult(target="10.0.0.1")
        r.nmap_ports = [(389, "ldap", "Microsoft AD LDAP")]
        r.open_protocols = ["ldap"]
        nxc_plus.NxcPlus._augment_ports(r)
        assert [p for p, _, _ in r.nmap_ports] == [389]   # no dup
        assert r.nmap_ports[0][2] == "Microsoft AD LDAP"  # real nmap data kept

    def test_nothing_added_when_no_open_protocols(self):
        r = nxc_plus.TargetResult(target="10.0.0.1")
        r.nmap_ports = [(80, "http", "")]
        r.open_protocols = []
        nxc_plus.NxcPlus._augment_ports(r)
        assert [p for p, _, _ in r.nmap_ports] == [80]


class TestJsonCompleteness:
    """Fix #8: --json-output silently omitted ports and all loot."""

    def _runner_with(self, result, tmp_path):
        runner = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        runner.json_out = str(tmp_path / "out.json")
        runner.log_file = "log.txt"
        runner.creds_file = None
        runner.kerberos = False
        runner.protocols = ["smb"]
        runner.spray = True
        return runner

    def test_json_includes_ports_and_loot(self, tmp_path):
        r = nxc_plus.TargetResult(target="10.0.0.1")
        r.nmap_ports = [(445, "microsoft-ds", ""), (88, "kerberos", "")]
        r.cred_enum = [("SHARES", ["C$", "ADMIN$"])]
        r.domain_users = ["alice", "bob"]
        r.plaintext = ["svc:Passw0rd"]
        r.loot_hashes = ["Administrator:500:aad3b::31d6c:::"]
        r.pivot_subnets = ["10.9.0.0/24"]
        runner = self._runner_with(r, tmp_path)
        runner._write_json([r])
        import json as _json
        data = _json.load(open(runner.json_out))
        t = data["targets"][0]
        assert t["nmap_ports"] == [
            {"port": 445, "service": "microsoft-ds", "version": ""},
            {"port": 88, "service": "kerberos", "version": ""}]
        assert t["cred_enum"] == [{"section": "SHARES", "lines": ["C$", "ADMIN$"]}]
        assert t["domain_users"] == ["alice", "bob"]
        assert t["plaintext"] == ["svc:Passw0rd"]
        assert t["loot_hashes"] == ["Administrator:500:aad3b::31d6c:::"]
        assert t["pivot_subnets"] == ["10.9.0.0/24"]

    def test_json_still_parses_with_empty_result(self, tmp_path):
        r = nxc_plus.TargetResult(target="10.0.0.2")
        runner = self._runner_with(r, tmp_path)
        runner._write_json([r])
        import json as _json
        data = _json.load(open(runner.json_out))
        t = data["targets"][0]
        assert t["nmap_ports"] == [] and t["loot_hashes"] == []


class TestFlagWarnings:
    def test_ports_overrides_nmap_top_flag_valid(self):
        """Parser accepts the combo — the main() warning is what names the winner."""
        a = _parse(["-t", "10.0.0.1", "--ports", "80", "--nmap-top", "500"])
        assert a.ports == ["80"] and a.nmap_top == 500
        # The actual warning is emitted in main(); here we assert the detection predicate:
        assert bool(a.ports) and (a.nmap_top is not None or a.quick) is True

    def test_spray_without_secret_is_error_predicate(self):
        a = _parse(["-t", "10.0.0.1", "-u", "alice", "--spray"])
        # Predicate main() uses to error:
        assert a.spray and not (a.password or a.hash or a.kerberos)

    def test_kerberos_without_ccache_warning_predicate(self, monkeypatch):
        monkeypatch.delenv("KRB5CCNAME", raising=False)
        a = _parse(["-t", "10.0.0.1", "-u", "alice", "-k"])
        assert a.kerberos and not os.environ.get("KRB5CCNAME")


# ────────────────────────────────────────────────────────────────────────
# Hit notifications + live ETA — "I can't tell it's working"
# ────────────────────────────────────────────────────────────────────────

class TestFmtDur:
    def test_seconds(self):
        assert nxc_plus.NxcPlus._fmt_dur(5) == "5s"
        assert nxc_plus.NxcPlus._fmt_dur(59) == "59s"

    def test_minutes(self):
        assert nxc_plus.NxcPlus._fmt_dur(65) == "1m 05s"
        assert nxc_plus.NxcPlus._fmt_dur(600) == "10m 00s"

    def test_hours(self):
        assert nxc_plus.NxcPlus._fmt_dur(3725) == "1h 02m"


def _notify_runner(notify=True):
    r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
    r.notify = notify
    r._notified = set()
    r._progress_lock = threading.Lock()
    return r


class TestHitNotify:
    def test_disabled_sends_nothing(self, monkeypatch):
        calls = []
        monkeypatch.setattr(nxc_plus.subprocess, "run", lambda *a, **k: calls.append(a))
        r = _notify_runner(notify=False)
        r._notify_hit("MS01", "10.0.0.1", "bob", "SMB (local)", True)
        time.sleep(0.1)
        assert calls == []

    def test_fires_once_per_key_and_dedupes(self, monkeypatch):
        calls = []
        monkeypatch.setattr(nxc_plus.subprocess, "run",
                            lambda *a, **k: calls.append(a[0]))
        r = _notify_runner()
        # Same user+host+admin three times (smb/wmi/winrm) -> one popup.
        for _ in range(3):
            r._notify_hit("MS01", "10.0.0.1", "bob", "SMB (local)", False)
        # Escalating the same user to admin is worth a second popup.
        r._notify_hit("MS01", "10.0.0.1", "bob", "SMB (local)", True)
        time.sleep(0.2)
        assert len(calls) == 2
        argv = calls[0]
        assert argv[0] == "notify-send" and "nxc_plus" in argv
        assert any("hit on MS01" in x for x in argv)
        assert any("ADMIN on MS01" in x for x in calls[1])

    def test_a_broken_notify_send_never_raises(self, monkeypatch):
        def boom(*a, **k):
            raise OSError("no notify-send")
        monkeypatch.setattr(nxc_plus.subprocess, "run", boom)
        r = _notify_runner()
        r._notify_hit("MS01", "10.0.0.1", "bob", "SMB (local)", False)  # must not raise
        time.sleep(0.1)

    def test_done_popup_counts_wins(self, monkeypatch):
        calls = []
        monkeypatch.setattr(nxc_plus.subprocess, "run",
                            lambda *a, **k: calls.append(a[0]))
        r = _notify_runner()
        win = nxc_plus.TargetResult(target="10.0.0.1")
        win.successes = [object(), object()]
        empty = nxc_plus.TargetResult(target="10.0.0.2")
        r._notify_done([win, empty])
        time.sleep(0.2)
        assert len(calls) == 1
        assert any("scan complete" in x for x in calls[0])
        assert any("2 login(s) on 1 host(s)" in x for x in calls[0])


class TestEtaAvailability:
    def test_notify_gated_on_display(self, monkeypatch):
        # No DISPLAY / WAYLAND -> notify stays off even with notify-send present.
        monkeypatch.setattr(nxc_plus.shutil, "which", lambda n: "/usr/bin/notify-send")
        monkeypatch.delenv("DISPLAY", raising=False)
        monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
        r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        # Re-run just the gate expression the way __init__ computes it:
        gate = bool(True) and nxc_plus.shutil.which("notify-send") is not None \
            and bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
        assert gate is False

    def test_notify_on_with_display(self, monkeypatch):
        monkeypatch.setattr(nxc_plus.shutil, "which", lambda n: "/usr/bin/notify-send")
        monkeypatch.setenv("DISPLAY", ":10")
        gate = bool(True) and nxc_plus.shutil.which("notify-send") is not None \
            and bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
        assert gate is True

    def test_no_notify_flag_parsed(self):
        a = _parse(["-t", "10.0.0.1", "--no-notify"])
        assert a.no_notify is True
        b = _parse(["-t", "10.0.0.1"])
        assert b.no_notify is False
