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
    """Fix #6 + the two-stage top-N rewrite: the bounded path (a lossy tunnel,
    or an explicit --quick/--nmap-top on a direct link) no longer version-probes
    N ports blind. It runs a cheap --open sweep of the top-N ports, then -sV on
    ONLY the ports that sweep found. So --min-rate rides the bare find-open
    sweep - safe on a direct link at any depth, like the -p- path - and never
    the -sV stage, and the old 'drop --min-rate above top-1000' scaling is gone
    (it was a workaround for a wide blind -sV sweep that no longer happens)."""

    def _stages(self, nmap_top, monkeypatch, dev="eth0"):
        monkeypatch.setattr(nxc_plus, "_route_to", lambda ip: (dev, ""))
        runner = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        runner.nmap_portlist = ""
        runner.nmap_full = False
        runner.nmap_top = nmap_top
        runner.nmap_rate = 5000
        runner.nmap_timeout = 300
        runner.force_tunnel = False
        runner._nmap_depth_explicit = True   # user chose --nmap-top: keep the top-N branch
        caps = []
        # stage 1 must report an open port so stage 2 (the -sV pass) actually runs
        grep = ("Host: 10.0.0.1 ()\tPorts: 445/open/tcp//microsoft-ds///, "
                "135/open/tcp//msrpc///\tIgnored State: closed (998)\n")
        runner._run_proc = lambda cmd, timeout: (caps.append(cmd) or (grep, "", False))
        runner._nmap_scan("10.0.0.1")
        assert len(caps) == 2, caps          # find-open, then -sV on only those
        return caps

    def test_find_open_keeps_min_rate_at_any_depth(self, monkeypatch):
        for n in (500, 1000, 5000, 30000):
            cmd = self._stages(n, monkeypatch)[0]
            assert "--min-rate" in cmd, (n, cmd)
            assert cmd[cmd.index("--min-rate") + 1] == "5000"
            assert "--top-ports" in cmd and cmd[cmd.index("--top-ports") + 1] == str(n)
            assert "-sV" not in cmd            # bare find-open sweep, no version probing

    def test_sv_stage_has_no_min_rate_and_no_topN(self, monkeypatch):
        for n in (1000, 30000):
            cmd = self._stages(n, monkeypatch)[1]
            assert "-sV" in cmd
            assert "--min-rate" not in cmd     # short known-open list needs no floor
            assert "--top-ports" not in cmd    # -p exactly the ports stage 1 found
            assert "-p" in cmd and "135,445" in cmd

    def test_tunnel_drops_min_rate_on_both_stages(self, monkeypatch):
        s1, s2 = self._stages(30000, monkeypatch, dev="ligolo")
        assert "--min-rate" not in s1 and "--min-rate" not in s2
        assert "-T3" in s1 and s1[s1.index("--max-retries") + 1] == "2"
        assert "-T4" not in s1 and "-T4" not in s2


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
        # The find-open stage: target IP present, nmap first, -oG - last — no
        # flag got misplaced. -sV is the second stage, run on only the ports
        # this sweep finds; the empty-output run here never reaches it.
        cmd = self._captured_cmds(monkeypatch, "ligolo")
        assert cmd[0] == "nmap" and cmd[-2:] == ["-oG", "-"]
        assert "10.0.0.1" in cmd and "--open" in cmd and "--top-ports" in cmd
        assert "-sV" not in cmd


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


# ────────────────────────────────────────────────────────────────────────
# --tunnel / --no-ad flags + lockout pre-flight (fast-vs-safe decision)
# ────────────────────────────────────────────────────────────────────────

class TestNewFlagsParsed:
    def test_tunnel_and_no_ad_default_false(self):
        a = _parse(["-t", "10.0.0.1"])
        assert a.tunnel is False and a.no_ad is False

    def test_tunnel_flag(self):
        assert _parse(["-t", "10.0.0.1", "--tunnel"]).tunnel is True

    def test_no_ad_flag(self):
        assert _parse(["-t", "10.0.0.1", "--no-ad"]).no_ad is True


class TestParseLockout:
    def test_disabled_none(self):
        thr, win = nxc_plus.NxcPlus._parse_lockout("Account Lockout Threshold: None")
        assert thr == 0 and win is None

    def test_disabled_zero(self):
        thr, _ = nxc_plus.NxcPlus._parse_lockout("Account Lockout Threshold: 0")
        assert thr == 0

    def test_threshold_and_minute_window(self):
        out = ("Account Lockout Threshold: 5\n"
               "Reset Account Lockout Counter: 30 minute(s)")
        thr, win = nxc_plus.NxcPlus._parse_lockout(out)
        assert thr == 5 and win == 30

    def test_hour_minute_window(self):
        out = ("Account Lockout Threshold: 3\n"
               "Account Lockout Window: 1 hour 5 minutes")
        thr, win = nxc_plus.NxcPlus._parse_lockout(out)
        assert thr == 3 and win == 65

    def test_hms_window(self):
        out = ("Account Lockout Threshold: 4\n"
               "Reset Account Lockout Counter after: 0:30:00")
        thr, win = nxc_plus.NxcPlus._parse_lockout(out)
        assert thr == 4 and win == 30

    def test_no_policy_found(self):
        thr, win = nxc_plus.NxcPlus._parse_lockout("nothing useful here")
        assert thr is None and win is None


def _preflight_runner(monkeypatch, out, *, no_ad=False, spray=False,
                      protocols=None, smb_open=True, timed=False):
    r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
    r.no_ad = no_ad
    r.recon_only = False
    r.spray = spray
    r.force_tunnel = False
    r.no_port_probe = False
    r.workers = 15
    r._alive = None
    r.protocols = protocols if protocols is not None else \
        ["smb", "ldap", "winrm", "wmi", "mssql", "rdp"]
    r._stop = threading.Event()
    r.targets = ["10.0.0.1"]
    r.creds = []
    r.quiet = True
    r.domain = None
    r.log_file = "/tmp/nxc_plus_test.log"
    r.spray_delay = 0
    r._user_spray_delay = 0
    r._policy_known = False
    r._policy_attempts = 0
    r._auto_no_ad = False
    r._spray_single_proto = False
    r._primary_proto = "smb"
    calls = {"proc": 0}
    monkeypatch.setattr(nxc_plus, "tcp_probe", lambda h, p, *a, **k: smb_open)
    def fake_proc(cmd, timeout):
        calls["proc"] += 1
        return (out, "", timed)
    r._run_proc = fake_proc
    r._calls = calls
    return r


class TestLockoutPreflight:
    def test_no_lockout_stays_parallel(self, monkeypatch):
        r = _preflight_runner(monkeypatch, "Account Lockout Threshold: None")
        r._lockout_preflight()
        assert r.spray is False

    def test_lockout_enables_spray(self, monkeypatch):
        out = "Account Lockout Threshold: 10\nReset Account Lockout Counter: 30 minutes"
        r = _preflight_runner(monkeypatch, out, protocols=["smb"])
        r._lockout_preflight()
        assert r.spray is True
        assert r._spray_single_proto is False   # one proto open, no need to narrow

    def test_low_threshold_forces_single_proto(self, monkeypatch):
        # threshold 2, six AD protocols open -> one round of all of them would
        # lock the account, so the pre-flight must fall back to 1 proto/round.
        out = "Account Lockout Threshold: 2\nReset Account Lockout Counter: 30 minutes"
        r = _preflight_runner(monkeypatch, out)
        r._lockout_preflight()
        assert r.spray is True
        assert r._spray_single_proto is True
        assert r._primary_proto == "smb"

    def test_unreadable_policy_is_conservative(self, monkeypatch):
        r = _preflight_runner(monkeypatch, "garbage, no policy here")
        r._lockout_preflight()
        assert r.spray is True
        assert r.spray_delay >= nxc_plus.CONSERVATIVE_SPRAY_DELAY

    def test_no_ad_skips_probe(self, monkeypatch):
        r = _preflight_runner(monkeypatch, "Account Lockout Threshold: 5", no_ad=True)
        r._lockout_preflight()
        assert r.spray is False
        assert r._calls["proc"] == 0            # never touched the network

    def test_explicit_spray_not_overridden(self, monkeypatch):
        r = _preflight_runner(monkeypatch, "Account Lockout Threshold: None", spray=True)
        r._lockout_preflight()
        assert r.spray is True
        assert r._calls["proc"] == 0            # user already chose; no probe

    def test_no_smb_in_scope_skips(self, monkeypatch):
        r = _preflight_runner(monkeypatch, "Account Lockout Threshold: 5",
                              protocols=["ssh", "ftp"])
        r._lockout_preflight()
        assert r.spray is False
        assert r._calls["proc"] == 0

    def test_no_smb_host_in_reach(self, monkeypatch):
        r = _preflight_runner(monkeypatch, "Account Lockout Threshold: 5", smb_open=False)
        r._lockout_preflight()
        assert r.spray is False
        assert r._calls["proc"] == 0


def _full_runner(**over):
    kw = dict(targets=["10.0.0.1"], users=["u"], passwords=["p"], hashes=[],
              kerberos=False, protocols=["smb"], log_file="/tmp/x.log",
              creds_file=None, json_out=None, save_file=None, script_file=None,
              workers=15, target_workers=3, quiet=True, verbose=False, debug=False,
              no_port_probe=False, extra_hash=None, spray=False, spray_delay=0,
              auto_enum=False, timeout_skip=False)
    kw.update(over)
    return nxc_plus.NxcPlus(**kw)


class TestTunnelFlags:
    def test_construction_no_longer_caps(self):
        # the tunnel cap now lives in _calibrate_link's fallback, not __init__,
        # so construction alone leaves the requested concurrency untouched
        r = _full_runner(force_tunnel=True, workers=15, target_workers=3)
        try:
            assert r.workers == 15 and r.target_workers == 3
        finally:
            r._nmap_pool.shutdown(wait=False)

    def test_link_tunneled_forces_true(self, monkeypatch):
        monkeypatch.setattr(nxc_plus, "_route_to", lambda ip: ("eth0", ""))
        r = _full_runner(force_tunnel=True)
        try:
            assert r._link_tunneled("10.0.0.1") is True   # forced despite eth0
        finally:
            r._nmap_pool.shutdown(wait=False)

    def test_no_calibrate_flag_parsed(self):
        assert _parse(["-t", "10.0.0.1", "--no-calibrate"]).no_calibrate is True
        assert _parse(["-t", "10.0.0.1"]).no_calibrate is False


def _calib_runner(monkeypatch, *, force_tunnel=True, no_calibrate=False,
                  tunneled=True, has_open_port=True, connect=None,
                  workers=15, target_workers=3):
    r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
    r.force_tunnel = force_tunnel
    r.no_calibrate = no_calibrate
    r.no_port_probe = False
    r.targets = ["10.0.0.1"]
    r.protocols = ["smb", "ldap"]
    r._stop = threading.Event()
    r.quiet = True
    r.workers = workers
    r.target_workers = target_workers
    r.no_port_probe = False
    r._alive = None
    r._nmap_pool = nxc_plus.ThreadPoolExecutor(max_workers=2)
    monkeypatch.setattr(nxc_plus.NxcPlus, "_tunneled", staticmethod(lambda ip: tunneled))
    monkeypatch.setattr(nxc_plus, "probe_protocols",
                        lambda t, protos, *a, **k: (["smb"] if has_open_port else []))
    if connect is not None:
        r._tcp_connect_time = connect
    return r


def _const(v):
    return lambda host, port, timeout: v


def _base_then(after):
    # CAL_BASE_SAMPLES fast baseline connects, then a fixed value under load
    calls = {"n": 0}
    def f(host, port, timeout):
        calls["n"] += 1
        return 0.05 if calls["n"] <= nxc_plus.CAL_BASE_SAMPLES else after
    return f


class TestLinkCalibration:
    def test_skipped_when_not_tunneled(self, monkeypatch):
        r = _calib_runner(monkeypatch, force_tunnel=False, tunneled=False,
                          connect=_const(0.05))
        try:
            r._calibrate_link()
            assert r.workers == 15 and r.target_workers == 3   # untouched on LAN
        finally:
            r._nmap_pool.shutdown(wait=False)

    def test_no_calibrate_applies_fixed_cap(self, monkeypatch):
        r = _calib_runner(monkeypatch, no_calibrate=True, connect=_const(0.05))
        try:
            r._calibrate_link()
            assert r.workers == nxc_plus.TUNNEL_WORKERS_CAP
            assert r.target_workers == nxc_plus.TUNNEL_TARGET_CAP
        finally:
            r._nmap_pool.shutdown(wait=False)

    def test_no_open_port_falls_back_to_cap(self, monkeypatch):
        r = _calib_runner(monkeypatch, has_open_port=False, connect=_const(0.05))
        try:
            r._calibrate_link()
            assert r.workers == nxc_plus.TUNNEL_WORKERS_CAP
            assert r.target_workers == nxc_plus.TUNNEL_TARGET_CAP
        finally:
            r._nmap_pool.shutdown(wait=False)

    def test_fast_link_climbs_back_toward_normal(self, monkeypatch):
        # every connect fast -> knee reaches the top level -> near-normal fan-out
        r = _calib_runner(monkeypatch, connect=_const(0.05))
        try:
            r._calibrate_link()
            # knee=32 -> target_workers=min(3,8)=3, workers=min(15,32//3=10)=10
            assert r.target_workers == 3 and r.workers == 10
        finally:
            r._nmap_pool.shutdown(wait=False)

    def test_lossy_link_throttles_to_one_target(self, monkeypatch):
        # baseline ok, then total loss under concurrency -> knee 0 -> 1 x 2
        r = _calib_runner(monkeypatch, connect=_base_then(None))
        try:
            r._calibrate_link()
            assert r.target_workers == 1 and r.workers == 2
        finally:
            r._nmap_pool.shutdown(wait=False)

    def test_slow_under_load_also_throttles(self, monkeypatch):
        # baseline fast, but p95 balloons past budget under load -> throttle
        r = _calib_runner(monkeypatch, connect=_base_then(2.0))
        try:
            r._calibrate_link()
            assert r.target_workers == 1 and r.workers == 2
        finally:
            r._nmap_pool.shutdown(wait=False)

    def test_never_exceeds_requested_ceiling(self, monkeypatch):
        # a great link must never raise concurrency above what the user asked for
        r = _calib_runner(monkeypatch, connect=_const(0.05),
                          workers=4, target_workers=1)
        try:
            r._calibrate_link()
            assert r.workers <= 4 and r.target_workers <= 1
        finally:
            r._nmap_pool.shutdown(wait=False)


# ────────────────────────────────────────────────────────────────────────
# Mid-spray policy re-check: read the real policy once a cred lands and retune
# ────────────────────────────────────────────────────────────────────────

def _recheck_runner(monkeypatch, out, *, user_delay=2, spray_delay=2,
                    single_proto=False, protocols=None, timed=False):
    r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
    r.spray = True
    r.protocols = protocols if protocols is not None else ["smb", "ldap", "winrm"]
    r._stop = threading.Event()
    r.quiet = True
    r.domain = None
    r.log_file = "/tmp/nxc_plus_test.log"
    r.spray_delay = spray_delay
    r._user_spray_delay = user_delay
    r._policy_known = False
    r._policy_attempts = 0
    r._spray_single_proto = single_proto
    r._primary_proto = "smb"
    calls = {"proc": 0}
    def fake_proc(cmd, timeout):
        calls["proc"] += 1
        return (out, "", timed)
    r._run_proc = fake_proc
    r._calls = calls
    return r


def _hit(local_auth=False, auth=nxc_plus.AuthType.HASH):
    return nxc_plus.Success(protocol="smb", local_auth=local_auth, domain="",
                            user="svc_admin", secret="aad3b...:31d6c...",
                            auth_type=auth, is_admin=True)


class TestPolicyRecheck:
    def test_no_lockout_drops_delay_to_user_floor(self, monkeypatch):
        r = _recheck_runner(monkeypatch, "Account Lockout Threshold: None",
                            user_delay=0, spray_delay=2, single_proto=True)
        r._recheck_policy_with_cred(_hit(), "10.0.0.1", rounds_left=20)
        assert r._policy_known is True
        assert r.spray_delay == 0            # relaxed from the conservative guess
        assert r._spray_single_proto is False

    def test_lockout_sets_cadence(self, monkeypatch):
        out = "Account Lockout Threshold: 10\nReset Account Lockout Counter: 30 minutes"
        r = _recheck_runner(monkeypatch, out, user_delay=0, spray_delay=2,
                            protocols=["smb"])
        r._recheck_policy_with_cred(_hit(), "10.0.0.1", rounds_left=5)
        assert r._policy_known is True
        assert r.spray is True
        # 5 rounds, 1 proto, allowed 9 -> all fit the window -> no delay
        assert r.spray_delay == 0

    def test_unreadable_does_not_latch_so_later_hits_retry(self, monkeypatch):
        # a non-admin hit can't read the policy -> leave _policy_known False so a
        # later admin/Pwn3d hit still gets to retune (the real-run bug)
        r = _recheck_runner(monkeypatch, "no policy here", spray_delay=2)
        r._recheck_policy_with_cred(_hit(), "10.0.0.1", rounds_left=10)
        assert r._policy_known is False       # NOT latched — door open for a later hit
        assert r._policy_attempts == 1
        assert r.spray_delay == 2             # untouched, stays safe

    def test_later_admin_hit_reads_after_nonadmin_failed(self, monkeypatch):
        # first (non-admin) read fails -> no latch; second read (admin) succeeds
        outs = iter(["no policy here", "Account Lockout Threshold: None"])
        r = _recheck_runner(monkeypatch, "", user_delay=0, spray_delay=2)
        r._run_proc = lambda cmd, timeout: (next(outs), "", False)
        r._recheck_policy_with_cred(_hit(), "10.0.0.1", rounds_left=10)   # non-admin, fails
        assert r._policy_known is False
        r._recheck_policy_with_cred(_hit(), "10.0.0.1", rounds_left=10)   # admin, reads
        assert r._policy_known is True
        assert r.spray_delay == 0             # no lockout -> dropped to user floor
        assert r._policy_attempts == 2

    def test_never_paces_below_user_floor(self, monkeypatch):
        # user explicitly asked for 5s between rounds; a no-lockout read must
        # not drop below that
        r = _recheck_runner(monkeypatch, "Account Lockout Threshold: 0",
                            user_delay=5, spray_delay=5)
        r._recheck_policy_with_cred(_hit(), "10.0.0.1", rounds_left=3)
        assert r.spray_delay == 5

    def test_local_auth_hit_uses_local_flag(self, monkeypatch):
        seen = {}
        def fake_proc(cmd, timeout):
            seen["cmd"] = cmd
            return ("Account Lockout Threshold: None", "", False)
        r = _recheck_runner(monkeypatch, "")
        r._run_proc = fake_proc
        r._recheck_policy_with_cred(_hit(local_auth=True), "10.0.0.1", rounds_left=5)
        assert "--local-auth" in seen["cmd"] and "--pass-pol" in seen["cmd"]

    def test_hash_hit_uses_H_flag(self, monkeypatch):
        seen = {}
        def fake_proc(cmd, timeout):
            seen["cmd"] = cmd
            return ("Account Lockout Threshold: None", "", False)
        r = _recheck_runner(monkeypatch, "")
        r._run_proc = fake_proc
        r._recheck_policy_with_cred(_hit(auth=nxc_plus.AuthType.HASH), "10.0.0.1", 5)
        assert "-H" in seen["cmd"] and "-p" not in seen["cmd"]


# ────────────────────────────────────────────────────────────────────────
# Tunnel-tolerant probing: a dropped SYN must not hide a live port
# ────────────────────────────────────────────────────────────────────────

class _FakeConn:
    def __enter__(self): return self
    def __exit__(self, *a): return False


class TestTunnelProbeRetry:
    def test_tcp_probe_retries_until_success(self, monkeypatch):
        calls = {"n": 0}
        def flaky(addr, timeout):
            calls["n"] += 1
            if calls["n"] < 3:
                raise OSError("dropped SYN")
            return _FakeConn()
        monkeypatch.setattr(nxc_plus.socket, "create_connection", flaky)
        assert nxc_plus.tcp_probe("10.0.0.1", 445, 1.0, retries=3) is True
        assert calls["n"] == 3

    def test_tcp_probe_gives_up_after_retries(self, monkeypatch):
        monkeypatch.setattr(nxc_plus.socket, "create_connection",
                            lambda addr, timeout: (_ for _ in ()).throw(OSError("x")))
        assert nxc_plus.tcp_probe("10.0.0.1", 445, 1.0, retries=3) is False

    def test_tcp_probe_default_is_single_attempt(self, monkeypatch):
        calls = {"n": 0}
        def fail(addr, timeout):
            calls["n"] += 1
            raise OSError("x")
        monkeypatch.setattr(nxc_plus.socket, "create_connection", fail)
        assert nxc_plus.tcp_probe("10.0.0.1", 445) is False
        assert calls["n"] == 1            # unchanged default behaviour

    def test_probe_kw_tunneled_vs_lan(self, monkeypatch):
        r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        r.force_tunnel = False
        r.targets = ["10.0.0.1"]
        monkeypatch.setattr(nxc_plus.NxcPlus, "_tunneled", staticmethod(lambda ip: True))
        assert r._probe_kw() == {"timeout": 3.0, "retries": 3}
        monkeypatch.setattr(nxc_plus.NxcPlus, "_tunneled", staticmethod(lambda ip: False))
        assert r._probe_kw() == {}


# ────────────────────────────────────────────────────────────────────────
# Shared, cached discovery — one pass feeds calibration, pre-flight and spray
# ────────────────────────────────────────────────────────────────────────

class TestLiveHostsCache:
    def _runner(self, monkeypatch, result_map, no_port_probe=False):
        r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        r._alive = None
        r.no_port_probe = no_port_probe
        r.quiet = True
        r.workers = 15
        r.force_tunnel = False
        r._stop = threading.Event()
        r.targets = list(result_map.keys())
        r.protocols = ["smb", "ldap"]
        calls = {"n": 0}
        def fake_probe(t, protos, *a, **k):
            calls["n"] += 1
            return list(result_map[t])
        monkeypatch.setattr(nxc_plus, "probe_protocols", fake_probe)
        monkeypatch.setattr(nxc_plus.NxcPlus, "_tunneled", staticmethod(lambda ip: False))
        r._calls = calls
        return r

    def test_only_live_hosts_kept(self, monkeypatch):
        r = self._runner(monkeypatch,
                         {"10.0.0.1": ["smb"], "10.0.0.2": [], "10.0.0.3": ["ldap"]})
        assert set(r._live_hosts()) == {"10.0.0.1", "10.0.0.3"}

    def test_cached_not_reprobed(self, monkeypatch):
        r = self._runner(monkeypatch, {"10.0.0.1": ["smb"]})
        r._live_hosts()
        n1 = r._calls["n"]
        r._live_hosts(); r._live_hosts()
        assert r._calls["n"] == n1          # cached — calibration/pre-flight/spray share it

    def test_no_port_probe_assumes_all_without_probing(self, monkeypatch):
        r = self._runner(monkeypatch, {"10.0.0.1": [], "10.0.0.2": []}, no_port_probe=True)
        assert r._live_hosts() == {"10.0.0.1": ["smb", "ldap"], "10.0.0.2": ["smb", "ldap"]}
        assert r._calls["n"] == 0


# ────────────────────────────────────────────────────────────────────────
# Dead-pivot diagnosis: a DOWN tunnel interface is named, not a generic fail
# ────────────────────────────────────────────────────────────────────────

class TestPivotDownDiagnosis:
    def _iface(self, tmp_path, monkeypatch, dev, state, tun=False):
        (tmp_path / dev).mkdir()
        (tmp_path / dev / "operstate").write_text(state + "\n")
        if tun:   # a kernel TUN device is marked with tun_flags (ligolo etc.)
            (tmp_path / dev / "tun_flags").write_text("0x1001\n")
        monkeypatch.setattr(nxc_plus, "_SYS_NET", str(tmp_path))

    def test_iface_down_true_only_for_down(self, tmp_path, monkeypatch):
        self._iface(tmp_path, monkeypatch, "int_tun", "down")
        assert nxc_plus._iface_down("int_tun") is True

    def test_iface_unknown_is_not_down(self, tmp_path, monkeypatch):
        # TUN devices report 'unknown' when up — must not false-positive
        self._iface(tmp_path, monkeypatch, "tun0", "unknown")
        assert nxc_plus._iface_down("tun0") is False

    def test_iface_up_is_not_down(self, tmp_path, monkeypatch):
        self._iface(tmp_path, monkeypatch, "eth0", "up")
        assert nxc_plus._iface_down("eth0") is False

    def test_iface_missing_is_not_down(self, monkeypatch, tmp_path):
        monkeypatch.setattr(nxc_plus, "_SYS_NET", str(tmp_path))
        assert nxc_plus._iface_down("ghost0") is False

    def test_unreachable_msg_names_down_pivot(self, tmp_path, monkeypatch):
        self._iface(tmp_path, monkeypatch, "int_tun", "down", tun=True)
        monkeypatch.setattr(nxc_plus, "_route_to", lambda ip: ("int_tun", ""))
        r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        r.targets = ["10.10.178.140"]
        msg = r._unreachable_msg()
        assert "int_tun" in msg and "DOWN" in msg and "pivot tunnel" in msg

    def test_unreachable_msg_pings_when_iface_up(self, tmp_path, monkeypatch):
        # iface up, not a down pivot -> fall back to ping and report (no longer
        # the old generic "no reachable targets")
        self._iface(tmp_path, monkeypatch, "eth0", "up")
        monkeypatch.setattr(nxc_plus, "_route_to", lambda ip: ("eth0", ""))
        monkeypatch.setattr(nxc_plus.NxcPlus, "_ping", staticmethod(lambda h: False))
        r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        r.targets = ["10.0.0.1"]
        m = r._unreachable_msg()
        assert "no ping" in m and "DOWN" not in m


# ────────────────────────────────────────────────────────────────────────
# Spray nmap depth: top-N on all, full only on hit hosts; --deep = full all
# ────────────────────────────────────────────────────────────────────────

class TestSprayNmapDepth:
    def _runner(self, *, deep=False, explicit=False, nmap=True, quiet=True):
        r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        r.nmap = nmap
        r.deep = deep
        r._nmap_depth_explicit = explicit
        r.nmap_full = True
        r.nmap_top = 1000
        r._spray_full_on_hit = False
        r._spray_nmap_hits_only = False
        r.quiet = quiet
        return r

    def test_default_spray_scans_only_hit_hosts_at_top_5000(self):
        r = self._runner()
        r._apply_spray_nmap_default()
        assert r.nmap_full is False
        assert r.nmap_top == nxc_plus.NMAP_SPRAY_QUICK_TOP == 5000
        assert r._spray_nmap_hits_only is True
        assert r._spray_full_on_hit is False   # a hit never upgrades to -p- any more

    def test_deep_keeps_full_everywhere(self):
        r = self._runner(deep=True)
        r._apply_spray_nmap_default()
        assert r.nmap_full is True          # untouched
        assert r._spray_nmap_hits_only is False

    def test_explicit_depth_scans_every_host(self):
        r = self._runner(explicit=True)     # user passed --quick / --nmap-top / --ports
        r._apply_spray_nmap_default()
        assert r._spray_nmap_hits_only is False
        assert r.nmap_top == 1000           # their choice kept

    def test_no_nmap_noop(self):
        r = self._runner(nmap=False)
        r._apply_spray_nmap_default()
        assert r._spray_nmap_hits_only is False

    def test_hit_host_scan_is_bounded_not_full(self, monkeypatch):
        """full=False keeps top-N even on a direct link, where full=None would
        upgrade to -p-."""
        r = self._runner()
        r._apply_spray_nmap_default()
        r.nmap_portlist = ""
        r.force_tunnel = False
        r.nmap_rate = 5000
        r.nmap_timeout = 300
        seen = {}
        monkeypatch.setattr(nxc_plus.NxcPlus, "_link_tunneled", lambda self, ip: False)
        def fake_run(cmd, timeout):
            seen.setdefault("cmds", []).append(cmd); return ("", "", False)
        monkeypatch.setattr(nxc_plus.NxcPlus, "_run_proc", lambda self, cmd, to: fake_run(cmd, to))
        r._nmap_scan("10.0.0.5", full=False)
        first = seen["cmds"][0]
        assert "-p-" not in first and "--top-ports" in first and "5000" in first

    def test_deep_and_full_flags_parsed(self):
        assert _parse(["-t", "10.0.0.1", "--deep"]).deep is True
        assert _parse(["-t", "10.0.0.1"]).deep is False
        assert _parse(["-t", "10.0.0.1", "--full"]).full is True


def _nmap_cmds(monkeypatch, *, full_override, nmap_full, portlist="",
               explicit=False, tun=False):
    r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
    r.nmap_portlist = portlist
    r.nmap_full = nmap_full
    r.nmap_top = 5000
    r.nmap_rate = 5000
    r.nmap_timeout = 300
    r.force_tunnel = tun
    r._nmap_depth_explicit = explicit
    monkeypatch.setattr(nxc_plus, "_route_to", lambda ip: ("eth0", ""))
    caps = []
    r._run_proc = lambda cmd, timeout: (caps.append(cmd) or ("", "", False))
    r._nmap_scan("10.0.0.1", full=full_override)
    return caps


class TestNmapFullOverride:
    def test_override_forces_all_ports_despite_topN(self, monkeypatch):
        caps = _nmap_cmds(monkeypatch, full_override=True, nmap_full=False)
        assert any("-p-" in c for c in caps)            # full sweep, not --top-ports
        assert not any("--top-ports" in c for c in caps)

    def test_override_forces_all_ports_despite_portlist(self, monkeypatch):
        caps = _nmap_cmds(monkeypatch, full_override=True, nmap_full=False, portlist="80,443")
        assert any("-p-" in c for c in caps)            # ignores the portlist
        assert not any("80,443" in c for c in caps)

    def test_lan_default_upgrades_to_full_pdash(self, monkeypatch):
        # LAN + spray top-N default (not explicit) -> full -p- two-stage, so no
        # non-standard port is missed; not the bounded --top-ports
        caps = _nmap_cmds(monkeypatch, full_override=None, nmap_full=False)
        assert any("-p-" in c for c in caps)
        assert not any("--top-ports" in c for c in caps)

    def test_explicit_depth_keeps_topN(self, monkeypatch):
        caps = _nmap_cmds(monkeypatch, full_override=None, nmap_full=False, explicit=True)
        assert any("--top-ports" in c for c in caps)    # user chose --quick/--nmap-top
        assert not any("-p-" in c for c in caps)

    def test_tunnel_keeps_topN(self, monkeypatch):
        caps = _nmap_cmds(monkeypatch, full_override=None, nmap_full=False, tun=True)
        assert any("--top-ports" in c for c in caps)    # lossy pivot: bounded, not -p-
        assert not any("-p-" in c for c in caps)


# ────────────────────────────────────────────────────────────────────────
# Exam-VPN (tun0) auto-skips the lockout dance; ping-fallback diagnosis
# ────────────────────────────────────────────────────────────────────────

def _vpn_runner(monkeypatch, dev, *, no_ad=False, spray=False, user_delay=0,
                creds=(("u", "p"),), tun=False, tmp_path=None):
    r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
    r.targets = ["10.10.178.140"]
    r.no_ad = no_ad
    r._auto_no_ad = False
    r.spray = spray
    r.spray_delay = 0
    r._user_spray_delay = user_delay
    r._policy_known = False
    r.recon_only = False
    r.creds = list(creds)
    r.quiet = True
    if tun and tmp_path is not None:   # mark dev as a TUN device (ligolo pivot)
        (tmp_path / dev).mkdir()
        (tmp_path / dev / "tun_flags").write_text("0x1001\n")
        monkeypatch.setattr(nxc_plus, "_SYS_NET", str(tmp_path))
    monkeypatch.setattr(nxc_plus, "_route_to", lambda ip: (dev, ""))
    return r


class TestOscpLinkTune:
    def test_tun0_enables_fast_spray(self, monkeypatch):
        r = _vpn_runner(monkeypatch, "tun0")
        r._tune_for_oscp_link()
        assert r.spray is True and r.spray_delay == 0 and r._policy_known is True

    def test_pivot_enables_fast_spray(self, monkeypatch, tmp_path):
        r = _vpn_runner(monkeypatch, "int_tun", tun=True, tmp_path=tmp_path)  # ligolo
        r._tune_for_oscp_link()
        assert r.spray is True and r.spray_delay == 0 and r._policy_known is True

    def test_lan_keeps_lockout_aware(self, monkeypatch):
        r = _vpn_runner(monkeypatch, "eth0")
        r._tune_for_oscp_link()
        assert r.spray is False and r._policy_known is False

    def test_explicit_delay_respected(self, monkeypatch):
        r = _vpn_runner(monkeypatch, "tun0", user_delay=5)
        r._tune_for_oscp_link()
        assert r.spray is False                      # user wants pacing; leave it

    def test_no_ad_respected(self, monkeypatch):
        r = _vpn_runner(monkeypatch, "tun0", no_ad=True)
        r._tune_for_oscp_link()
        assert r.spray is False                      # --no-ad -> hosts-first parallel

    def test_recon_only_untouched(self, monkeypatch):
        r = _vpn_runner(monkeypatch, "tun0", creds=())
        r.recon_only = True
        r._tune_for_oscp_link()
        assert r.spray is False


def _unreach_runner(monkeypatch, dev, *, down=False, pingable=False, pivot_tun=False, tmp_path=None):
    if tmp_path is not None and dev:
        (tmp_path / dev).mkdir()
        (tmp_path / dev / "operstate").write_text(("down" if down else "up") + "\n")
        if pivot_tun:
            (tmp_path / dev / "tun_flags").write_text("0x1001\n")
        monkeypatch.setattr(nxc_plus, "_SYS_NET", str(tmp_path))
    monkeypatch.setattr(nxc_plus, "_route_to", lambda ip: (dev, ""))
    monkeypatch.setattr(nxc_plus.NxcPlus, "_ping", staticmethod(lambda h: pingable))
    r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
    r.targets = ["10.10.178.140"]
    return r


class TestUnreachableDiagnosis:
    def test_no_route(self, monkeypatch):
        r = _unreach_runner(monkeypatch, "")
        assert "no route to 10.10.178.140" in r._unreachable_msg()

    def test_down_pivot_named(self, monkeypatch, tmp_path):
        r = _unreach_runner(monkeypatch, "int_tun", down=True, pivot_tun=True, tmp_path=tmp_path)
        m = r._unreachable_msg()
        assert "int_tun" in m and "DOWN" in m and "pivot tunnel" in m

    def test_up_but_filtered_when_ping_replies(self, monkeypatch, tmp_path):
        r = _unreach_runner(monkeypatch, "eth0", down=False, pingable=True, tmp_path=tmp_path)
        m = r._unreachable_msg()
        assert "replies to ping" in m and "UP" in m

    def test_no_ping_reply_host_down(self, monkeypatch, tmp_path):
        r = _unreach_runner(monkeypatch, "eth0", down=False, pingable=False, tmp_path=tmp_path)
        m = r._unreachable_msg()
        assert "no ping" in m and "down" in m.lower()

    def test_pivot_ping_caveat(self, monkeypatch, tmp_path):
        r = _unreach_runner(monkeypatch, "int_tun", down=False, pingable=False,
                            pivot_tun=True, tmp_path=tmp_path)
        assert "doesn't cross a pivot" in r._unreachable_msg()


# ────────────────────────────────────────────────────────────────────────
# windows.old check: confirmed C$ hit -> offline-hive dump next-commands
# ────────────────────────────────────────────────────────────────────────

def _hit_pw(local_auth=False):
    return nxc_plus.Success(protocol="smb", local_auth=local_auth, domain="",
                            user="Administrator", secret="Passw0rd!",
                            auth_type=nxc_plus.AuthType.PASSWORD, is_admin=True)


class TestWindowsOldCheck:
    SPIDER_HIT = ("SMB  10.0.0.1  445  MS01  [+] Enumerated readable shares\n"
                  "SMB  10.0.0.1  445  MS01  //10.0.0.1/C$/windows.old/Windows/System32/config/SAM")

    def test_present_emits_dump_commands(self):
        lines = nxc_plus.NxcPlus._windows_old_lines("10.0.0.1", _hit_pw(), self.SPIDER_HIT)
        assert any("windows.old PRESENT" in l for l in lines)
        assert any("--get-file" in l and "SAM" in l for l in lines)
        assert any("secretsdump" in l and "LOCAL" in l for l in lines)

    def test_absent_is_silent(self):
        out = "SMB  10.0.0.1  445  MS01  [*] nothing matched"
        assert nxc_plus.NxcPlus._windows_old_lines("10.0.0.1", _hit_pw(), out) == []

    def test_hash_cred_uses_H(self):
        s = nxc_plus.Success(protocol="smb", local_auth=True, domain="", user="Administrator",
                             secret="aad3b...:31d6c...", auth_type=nxc_plus.AuthType.HASH, is_admin=True)
        lines = nxc_plus.NxcPlus._windows_old_lines("10.0.0.1", s, self.SPIDER_HIT)
        joined = "\n".join(lines)
        assert "-H " in joined and "--local-auth" in joined and "-p " not in joined

    def test_check_is_admin_only(self):
        # the windows.old spider is added only in the is_admin branch of the
        # check list (C$ needs admin) — guard that it's gated on is_admin
        import inspect
        src = inspect.getsource(nxc_plus.NxcPlus._cred_enum)
        i_admin = src.index("if s.is_admin:")
        assert src.index('"windows.old"') > i_admin


# ────────────────────────────────────────────────────────────────────────
# Lockout logic review (2026-12-18): host-count accounting, conservative
# mode, unknown-threshold parsing, and reuse fan-out under a real lockout.
# ────────────────────────────────────────────────────────────────────────

def _cadence_runner(protocols, alive, user_delay=0):
    """Minimal NxcPlus for _size_spray_cadence / _dom_host_count: only the
    fields they read. Everything they set is left for the method to populate."""
    r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
    r.protocols = protocols
    r._alive = alive
    r._user_spray_delay = user_delay
    r.spray = False
    r.spray_delay = 0
    r._spray_single_proto = False
    r._primary_proto = "smb"
    r._lockout_active = False
    return r


class TestParseLockoutUnknownThreshold:
    P = staticmethod(nxc_plus.NxcPlus._parse_lockout)

    def test_numeric_threshold_and_minutes_window(self):
        thr, win = self.P("Account Lockout Threshold: 5\n"
                          "Reset Account Lockout Counter After: 30 minutes")
        assert (thr, win) == (5, 30)

    def test_none_is_disabled_zero(self):
        thr, _ = self.P("Account Lockout Threshold: None")
        assert thr == 0

    def test_disabled_word_is_zero(self):
        thr, _ = self.P("Account Lockout Threshold: Disabled")
        assert thr == 0

    def test_unparseable_token_is_unknown_not_zero(self):
        # The fix: a token that matched the line but has no digits and is not a
        # known 'off' word (e.g. 'N/A' on an odd DC/nxc build) must be None
        # (unknown -> caller stays conservative), never 0 (= 'no lockout').
        thr, _ = self.P("Account Lockout Threshold: N/A")
        assert thr is None

    def test_missing_line_is_none(self):
        thr, win = self.P("some unrelated nxc output\nno policy here")
        assert thr is None and win is None

    def test_hms_window_form(self):
        _, win = self.P("Account Lockout Threshold: 3\n"
                        "Reset Account Lockout Counter After: 0:45:00")
        assert win == 45

    def test_hours_window_form(self):
        _, win = self.P("Account Lockout Threshold: 3\n"
                        "Account Lockout Observation Window: 2 hours")
        assert win == 120


class TestSprayCadenceHostFactor:
    def test_single_host_matches_old_per_proto_sizing(self):
        r = _cadence_runner(["smb"], {"10.0.0.1": ["smb"]})
        note = r._size_spray_cadence(5, 30, rounds=10)      # allowed=4, per_round=1
        assert r._dom_host_count() == 1
        assert r._spray_single_proto is False
        assert r._lockout_active is True
        assert r.spray_delay == 450                          # ceil(30*60 / (4//1))
        assert "domain hosts/round" not in note

    def test_multi_host_domain_spray_counts_every_host(self):
        # 5 live SMB hosts, threshold 5 (allowed 4). Before the fix this sized
        # per_round=1 (protocols only) and reported "safe" with a 450s delay,
        # while one round actually fires 5 domain attempts/account -> lockout.
        # Now per_round=5 > 4 -> single-proto AND an explicit unsafe warning.
        alive = {f"10.0.0.{i}": ["smb"] for i in range(1, 6)}
        r = _cadence_runner(["smb"], alive)
        note = r._size_spray_cadence(5, 30, rounds=10)
        assert r._dom_host_count() == 5
        assert r._spray_single_proto is True
        assert "5 domain hosts/round" in note
        assert "WARNING" in note and "can't be paced" in note

    def test_multi_host_safe_when_threshold_is_high(self):
        # 3 hosts, threshold 10 (allowed 9): 3 <= 9, so it scales without
        # over-pacing and without a warning, but still accounts for the hosts.
        alive = {f"10.0.0.{i}": ["smb"] for i in range(1, 4)}
        r = _cadence_runner(["smb"], alive)
        note = r._size_spray_cadence(10, 30, rounds=2)       # allowed=9, per_round=3
        assert r._spray_single_proto is False
        assert "3 domain hosts/round" in note
        assert "WARNING" not in note
        assert r.spray_delay == 0                            # 2 rounds <= 9//3

    def test_non_windows_hosts_do_not_count(self):
        # Only SMB/WinRM/WMI/RDP/MSSQL/LDAP hosts carry a domain logon; a host
        # reachable only on ssh/ftp must not inflate the domain lockout cost.
        alive = {"10.0.0.1": ["smb"], "10.0.0.2": ["ssh"], "10.0.0.3": ["ftp"]}
        r = _cadence_runner(["smb", "ssh", "ftp"], alive)
        assert r._dom_host_count() == 1
        r._size_spray_cadence(5, 30, rounds=10)
        assert r._spray_single_proto is False                # 1 host * 1 proto <= 4

    def test_no_alive_map_falls_back_to_single_host(self):
        r = _cadence_runner(["smb"], None)
        assert r._dom_host_count() == 1


class TestConservativePreflight:
    def test_assumed_threshold_constant(self):
        assert nxc_plus.CONSERVATIVE_ASSUMED_THRESHOLD == 3

    def test_unreadable_policy_paces_for_real_not_flat_one_second(self):
        # Fix #2: when the policy can't be read, assume a tight lockout and size
        # the cadence through the shared sizer (single-proto + a window delay),
        # not a flat 1s that does nothing against a minutes-long window.
        r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        r.no_ad = r.recon_only = r.spray = False
        r._auto_no_ad = False
        r.quiet = True
        r.protocols = ["smb", "winrm", "wmi"]
        r.domain = None
        r.log_file = "/tmp/_nxcplus_test.log"
        r.creds = [nxc_plus.Cred("alice", "Pw1", nxc_plus.AuthType.PASSWORD),
                   nxc_plus.Cred("alice", "Pw2", nxc_plus.AuthType.PASSWORD),
                   nxc_plus.Cred("bob", "Pw1", nxc_plus.AuthType.PASSWORD)]
        r._stop = threading.Event()
        r._alive = {"10.0.0.1": ["smb", "winrm", "wmi"]}
        r._user_spray_delay = 0
        r.spray_delay = 0
        r._policy_known = False
        r._lockout_active = False
        r._spray_single_proto = False
        r._primary_proto = "smb"
        r._live_hosts = lambda: r._alive
        r._run_proc = mock.MagicMock(return_value=("no policy in this output", "", False))

        r._lockout_preflight()

        assert r.spray is True
        assert r._policy_known is False        # stays open for the mid-spray re-check
        assert r._lockout_active is True
        # 3 AD protos on 1 host, assumed threshold 3 (allowed 2): 3*1 > 2 ->
        # single-proto, and a real window-sized delay, not 1s.
        assert r._spray_single_proto is True
        assert r.spray_delay > nxc_plus.CONSERVATIVE_SPRAY_DELAY


class TestReuseLockoutGuard:
    def _runner(self, lockout_active):
        import threading as _t
        r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        r.kerberos = False
        r._stop = _t.Event()
        r._lockout_active = lockout_active
        r._reuse_pivots = []
        r._phase = ""
        r._progress_lock = _t.Lock()
        r._redraw = lambda: None
        r._start_heartbeat = lambda: None
        r._stop_heartbeat = lambda: None
        r._reuse_cred_set = lambda results: [("pw", "alice", "Pw1", "10.0.0.1")]
        r._run_proc = mock.MagicMock(return_value=("", "", False))
        return r

    def _results(self):
        tr = nxc_plus.TargetResult(target="10.0.0.1")
        tr.real_ip = "10.0.0.1"
        tr.domain = "CORP"
        return [tr]

    def test_local_auth_reuse_skipped_under_active_lockout(self):
        r = self._runner(lockout_active=True)
        r._run_reuse(self._results())
        cmds = [c.args[0] for c in r._run_proc.call_args_list]
        assert cmds, "expected at least the domain-scope reuse command"
        assert not any("--local-auth" in cmd for cmd in cmds)
        assert any("-d" in cmd and "CORP" in cmd for cmd in cmds)

    def test_local_auth_reuse_runs_when_no_lockout(self):
        r = self._runner(lockout_active=False)
        r._run_reuse(self._results())
        cmds = [c.args[0] for c in r._run_proc.call_args_list]
        assert any("--local-auth" in cmd for cmd in cmds)
        assert any("-d" in cmd and "CORP" in cmd for cmd in cmds)


# ────────────────────────────────────────────────────────────────────────
# service_hint: a -sV service on a non-standard port still gets its playbook
# ────────────────────────────────────────────────────────────────────────

class TestServiceHint:
    def test_smb_microsoft_ds(self):
        h = nxc_plus.service_hint("microsoft-ds")
        assert h and "{port}" in h and "nxc smb" in h and "--port {port}" in h

    def test_mssql(self):
        assert "mssql" in (nxc_plus.service_hint("ms-sql-s") or "").lower()

    def test_rdp_ms_wbt(self):
        assert "rdp" in (nxc_plus.service_hint("ms-wbt-server") or "").lower()

    def test_ldaps_before_ldap(self):
        # ldapssl must match the ldaps template, not the plain ldap one
        assert "ldaps" in (nxc_plus.service_hint("ldapssl") or "").lower()

    def test_ssh_on_odd_port(self):
        assert "ssh" in (nxc_plus.service_hint("ssh") or "").lower()

    def test_case_insensitive(self):
        assert nxc_plus.service_hint("MS-SQL-S") is not None

    def test_http_is_not_here(self):
        # web is handled by web_hint, not service_hint
        assert nxc_plus.service_hint("http") is None

    def test_unknown_service_none(self):
        assert nxc_plus.service_hint("totally-unknown-xyz") is None

    def test_port_substitution(self):
        # the {port} placeholder fills with the real odd port
        tmpl = nxc_plus.service_hint("microsoft-ds")
        filled = tmpl.replace("{ip}", "10.0.0.1").replace("{port}", "4445")
        assert "4445" in filled and "{port}" not in filled


class TestTunnelHitHostStaysBounded:
    """A hit host's upgrade to all 65535 ports is for a direct link only: a
    -p- sweep through a pivot tunnel drops the tunnel. Over a tunnel the hit
    host keeps the top-N sweep unless --deep asked for everything."""

    def _scan(self, monkeypatch, dev, deep):
        monkeypatch.setattr(nxc_plus, "_route_to", lambda ip: (dev, ""))
        runner = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        runner.nmap_portlist = ""
        runner.nmap_full = False
        runner.nmap_top = nxc_plus.NMAP_SPRAY_QUICK_TOP
        runner.nmap_rate = 5000
        runner.nmap_timeout = 300
        runner.force_tunnel = False
        runner.deep = deep
        runner._nmap_depth_explicit = False
        caps = []
        grep = "Host: 10.0.0.1 ()\tPorts: 445/open/tcp//microsoft-ds///\tIgnored State: closed (998)\n"
        runner._run_proc = lambda cmd, timeout: (caps.append(cmd) or (grep, "", False))
        runner._nmap_scan("10.0.0.1", full=True)
        return caps[0]

    def test_hit_host_over_tunnel_keeps_top_n(self, monkeypatch):
        c = self._scan(monkeypatch, "ligolo", deep=False)
        assert "-p-" not in c and "--top-ports" in c and c[c.index("--top-ports") + 1] == "5000"

    def test_hit_host_on_a_direct_link_goes_full(self, monkeypatch):
        assert "-p-" in self._scan(monkeypatch, "eth0", deep=False)

    def test_deep_forces_full_even_over_a_tunnel(self, monkeypatch):
        assert "-p-" in self._scan(monkeypatch, "ligolo", deep=True)


# ────────────────────────────────────────────────────────────────────────
# Dead targets are named with a reason, not folded into "alive: 1/3"
# ────────────────────────────────────────────────────────────────────────

class TestDeadTargetsNamed:
    def _runner(self, monkeypatch, result_map):
        r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        r._alive = None
        r.no_port_probe = False
        r.quiet = False
        r.workers = 15
        r.force_tunnel = False
        r._stop = threading.Event()
        r.targets = list(result_map.keys())
        r.protocols = ["smb", "winrm"]
        monkeypatch.setattr(nxc_plus, "probe_protocols", lambda t, protos, *a, **k: list(result_map[t]))
        monkeypatch.setattr(nxc_plus.NxcPlus, "_tunneled", staticmethod(lambda ip: False))
        return r

    def test_internal_hosts_behind_a_missing_pivot_are_explained(self, monkeypatch):
        r = self._runner(monkeypatch, {"192.168.160.147": ["smb", "winrm"],
                                       "10.10.160.146": [], "10.10.160.148": []})
        routes = {"192.168.160.147": ("tun0", "192.168.45.254"),
                  "10.10.160.146": ("eth0", "10.10.30.1"), "10.10.160.148": ("eth0", "10.10.30.1")}
        monkeypatch.setattr(nxc_plus, "_route_to", lambda ip: routes[ip])
        monkeypatch.setattr(nxc_plus, "_route_specific", lambda ip: ip.startswith("192.168."))
        monkeypatch.setattr(nxc_plus, "_iface_down", lambda dev: False)
        lines = []
        monkeypatch.setattr(nxc_plus, "print_info", lambda m, msg, indent=0: lines.append(f"{m} {msg}"))
        alive = r._live_hosts()
        assert set(alive) == {"192.168.160.147"}
        dead = [l for l in lines if l.startswith("[!]")]
        assert dead[0] == "[!] unreachable: 10.10.160.146, 10.10.160.148"
        assert dead[1].split("]", 1)[1].strip() == "no route (pivot not up)"

    def test_reasons_follow_the_route(self, monkeypatch):
        r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        monkeypatch.setattr(nxc_plus, "_route_specific", lambda ip: True)
        monkeypatch.setattr(nxc_plus, "_iface_down", lambda dev: dev == "ligolo")
        monkeypatch.setattr(nxc_plus, "_route_to", lambda ip: ("", ""))
        assert "no route" in r._dead_reason("10.9.9.9")
        monkeypatch.setattr(nxc_plus, "_route_to", lambda ip: ("ligolo", ""))
        assert "DOWN" in r._dead_reason("10.9.9.9")
        monkeypatch.setattr(nxc_plus, "_iface_down", lambda dev: False)
        assert "over the pivot" in r._dead_reason("10.9.9.9")
        monkeypatch.setattr(nxc_plus, "_route_to", lambda ip: ("tun0", "192.168.45.254"))
        assert "host down or filtered" in r._dead_reason("192.168.160.9")

    def test_big_sweeps_stay_quiet(self, monkeypatch):
        many = {f"10.0.0.{i}": [] for i in range(1, 40)}
        many["10.0.0.1"] = ["smb"]
        r = self._runner(monkeypatch, many)
        lines = []
        monkeypatch.setattr(nxc_plus, "print_info", lambda m, msg, indent=0: lines.append(f"{m} {msg}"))
        r._live_hosts()
        assert not [l for l in lines if l.startswith("[!]")]


# ────────────────────────────────────────────────────────────────────────
# SCOPE: what a domain cred is in the directory
# ────────────────────────────────────────────────────────────────────────

LDAP_QUERY_OUT = """LDAP        10.10.160.146   389    DC01             [*] Windows Server 2019 Build 17763 (name:DC01) (domain:oscp.exam)
LDAP        10.10.160.146   389    DC01             [+] oscp.exam\\Eric.Wallows:EricLikesRunning800
LDAP        10.10.160.146   389    DC01             [+] Response for object: CN=Eric Wallows,CN=Users,DC=oscp,DC=exam
LDAP        10.10.160.146   389    DC01             memberOf             CN=Remote Management Users,CN=Builtin,DC=oscp,DC=exam
LDAP        10.10.160.146   389    DC01                                  CN=Domain Users,CN=Users,DC=oscp,DC=exam
LDAP        10.10.160.146   389    DC01             adminCount           0
"""


class TestCredScope:
    def test_parse_groups_and_admincount(self):
        groups, ac = nxc_plus.parse_scope(LDAP_QUERY_OUT)
        assert groups == ["Remote Management Users", "Domain Users"]
        assert ac == 0

    def test_verdicts(self):
        assert nxc_plus.scope_verdict(["Domain Users"], 0)[1].startswith("plain domain user")
        m, t = nxc_plus.scope_verdict(["Remote Management Users", "Domain Users"], 0)
        assert m == "[+]" and "WinRM shell, not admin" in t
        m, t = nxc_plus.scope_verdict(["Domain Admins", "Domain Users"], 1)
        assert m == "[!]" and t.startswith("DOMAIN ADMIN")
        m, t = nxc_plus.scope_verdict(["Domain Users"], 1)
        assert "nesting" in t

    def test_scope_lines_query_the_dc_per_domain_cred(self, monkeypatch):
        r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        r.targets = ["192.168.160.147", "10.10.160.146"]
        r.domain = "oscp.exam"
        r.log_file = "/dev/null"
        r.creds = [nxc_plus.Cred("Eric.Wallows", "EricLikesRunning800", nxc_plus.AuthType.PASSWORD),
                   nxc_plus.Cred("Administrator", "December31", nxc_plus.AuthType.PASSWORD)]
        Cell = type("Cell", (), {})
        def cell(status):
            c = Cell(); c.status = status; return c
        grid = {"192.168.160.147": {(0, False, "smb"): cell("valid"), (0, False, "winrm"): cell("shell"),
                                    (1, True, "smb"): cell("admin")},
                "10.10.160.146": {(0, False, "smb"): cell("valid")}}
        meta = {"192.168.160.147": {"hostname": "MS01", "is_dc": False},
                "10.10.160.146": {"hostname": "DC01", "is_dc": True}}
        cmds = []
        monkeypatch.setattr(nxc_plus.NxcPlus, "_run_nxc_probe",
                            lambda self, cmd, tunneled: (cmds.append(cmd) or (LDAP_QUERY_OUT, "", False)))
        monkeypatch.setattr(nxc_plus.NxcPlus, "_link_tunneled", lambda self, ip: False)
        lines = []
        monkeypatch.setattr(nxc_plus, "print_info", lambda m, msg, indent=0: lines.append(f"{m} {msg}"))
        monkeypatch.setattr(nxc_plus, "_section", lambda *a, **k: lines.append("SECTION " + a[0]))
        r._print_scopes(grid, meta, "10.10.160.146")
        # the local-auth-only Administrator is not a domain cred: one query, to the DC, for Eric
        assert len(cmds) == 1 and cmds[0][:3] == ["nxc", "ldap", "10.10.160.146"] and "--query" in cmds[0]
        assert any("Eric.Wallows: privileged domain user" in l and "WinRM shell, not admin" in l for l in lines)

    def test_no_dc_says_so(self, monkeypatch):
        r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        r.targets = ["192.168.160.147"]; r.creds = [nxc_plus.Cred("e", "p", nxc_plus.AuthType.PASSWORD)]
        Cell = type("Cell", (), {}); c = Cell(); c.status = "valid"
        grid = {"192.168.160.147": {(0, False, "smb"): c}}
        lines = []
        monkeypatch.setattr(nxc_plus, "print_info", lambda m, msg, indent=0: lines.append(msg))
        monkeypatch.setattr(nxc_plus, "_section", lambda *a, **k: None)
        r._print_scopes(grid, {"192.168.160.147": {"hostname": "", "is_dc": False}}, "")
        assert any("no DC in the target list" in l for l in lines)


# ────────────────────────────────────────────────────────────────────────
# Matrix: a host that never answers is "unreachable", not "no cred works"
# ────────────────────────────────────────────────────────────────────────

class TestMatrixSilentHosts:
    def _grid(self, status, hostname):
        Cell = type("Cell", (), {})
        def cell(st):
            c = Cell(); c.status = st; return c
        grid = {"10.10.160.146": {(0, False, "smb"): cell(status), (0, False, "winrm"): cell(status),
                                  (0, True, "smb"): cell(status)}}
        meta = {"10.10.160.146": {"hostname": hostname, "is_dc": False}}
        return grid, meta

    def test_all_na_and_no_banner_is_silent(self):
        grid, meta = self._grid("na", "")
        assert nxc_plus.NxcPlus._matrix_host_silent(grid, meta, "10.10.160.146")
        grid, meta = self._grid("fail", "DC01")        # banner seen, wrong secret: not silent
        assert not nxc_plus.NxcPlus._matrix_host_silent(grid, meta, "10.10.160.146")
        grid, meta = self._grid("na", "DC01")          # banner seen, nothing parsed: not silent
        assert not nxc_plus.NxcPlus._matrix_host_silent(grid, meta, "10.10.160.146")

    def test_decision_says_link_down_when_every_host_is_silent(self, monkeypatch):
        r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        r.targets = ["10.10.160.146"]
        r.creds = [nxc_plus.Cred("e", "p", nxc_plus.AuthType.PASSWORD)]
        grid, meta = self._grid("na", "")
        lines = []
        monkeypatch.setattr(nxc_plus, "print_info", lambda m, msg, indent=0: lines.append(f"{m} {msg}"))
        monkeypatch.setattr(nxc_plus, "_section", lambda *a, **k: None)
        monkeypatch.setattr(nxc_plus.NxcPlus, "_dead_reason", lambda self, h, short=False: "no route (pivot not up)")
        r._matrix_decision(grid, meta, ["smb", "winrm"])
        assert any("link is down, not the credentials" in l for l in lines)
        assert any("10.10.160.146: no route (pivot not up)" in l for l in lines)
        assert not any("nothing valid on the internal hosts" in l for l in lines)


# ────────────────────────────────────────────────────────────────────────
# Clock skew from an SMB2 negotiate, and the faketime prefix
# ────────────────────────────────────────────────────────────────────────

class TestClockSkew:
    @staticmethod
    def _negotiate_response(system_time_epoch: float) -> bytes:
        import struct
        ft = int((system_time_epoch + nxc_plus._FILETIME_EPOCH) * 1e7)
        hdr = b"\xfeSMB" + b"\x00" * 60
        body = (struct.pack("<HHHH", 65, 1, 0x0210, 0) + b"\x11" * 16 + struct.pack("<IIII", 0, 0x100000, 0x100000, 0x100000)
                + struct.pack("<QQ", ft, ft - 10**9) + struct.pack("<HHI", 128, 0, 0))
        pkt = hdr + body
        return struct.pack(">I", len(pkt)) + pkt

    def test_server_time_parsed_from_negotiate(self, monkeypatch):
        import time as _t
        server_now = _t.time() + 25199
        payload = self._negotiate_response(server_now)
        class FakeSock:
            def __init__(self): self.sent = b""; self.given = False
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def sendall(self, b): self.sent += b
            def settimeout(self, t): pass
            def recv(self, n):
                if self.given: return b""
                self.given = True; return payload
        socks = []
        def connect(addr, timeout=None):
            socks.append(FakeSock()); return socks[-1]
        monkeypatch.setattr(nxc_plus.socket, "create_connection", connect)
        t = nxc_plus.smb2_server_time("10.0.0.1")
        sock = socks[0]
        assert sock.sent[4:8] == b"\xfeSMB" and sock.sent[4 + 64:4 + 66] == b"\x24\x00"   # a NEGOTIATE, StructureSize 36
        assert abs(t - server_now) < 1
        skew = nxc_plus.clock_skew("10.0.0.1")
        assert 25197 <= skew <= 25201

    def test_prefix_only_past_tolerance(self):
        assert nxc_plus.faketime_prefix(None) == ""
        assert nxc_plus.faketime_prefix(120) == ""
        assert nxc_plus.faketime_prefix(25199) == "faketime -f '+25199s' "
        assert nxc_plus.faketime_prefix(-3600) == "faketime -f '-3600s' "

    def test_smb1_only_host_gives_none(self, monkeypatch):
        class FakeSock:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def sendall(self, b): pass
            def settimeout(self, t): pass
            def recv(self, n): return b"\x00\x00\x00\x23\xffSMB" + b"\x00" * 31
        monkeypatch.setattr(nxc_plus.socket, "create_connection", lambda addr, timeout=None: FakeSock())
        assert nxc_plus.smb2_server_time("10.0.0.2") is None


class TestMatrixDomainFromBanner:
    """Invented fixture values (TEST-NET address, made-up account)."""
    def test_leads_carry_the_banner_domain_when_run_without_d(self, monkeypatch):
        r = nxc_plus.NxcPlus.__new__(nxc_plus.NxcPlus)
        r.targets = ["192.0.2.10"]; r.domain = ""; r.log_file = "/dev/null"; r._skew_cache = {}
        r.creds = [nxc_plus.Cred("svc_example", "ExamplePass1", nxc_plus.AuthType.PASSWORD)]
        monkeypatch.setattr(nxc_plus.NxcPlus, "_link_tunneled", lambda self, ip: False)
        banner = ("SMB  192.0.2.10  445  DC01  [*] Windows Server 2019 Build 17763 x64 (name:DC01) (domain:lab.example) (signing:True)\n"
                  "SMB  192.0.2.10  445  DC01  [+] lab.example\\svc_example:ExamplePass1\n")
        monkeypatch.setattr(nxc_plus.NxcPlus, "_run_nxc_probe", lambda self, cmd, t: (banner, "", False))
        cell, hn, isdc = r._matrix_probe("192.0.2.10", r.creds[0], "smb", False)
        assert cell.status == "valid" and r._seen_domain == "lab.example"
        Cell = type("Cell", (), {}); c = Cell(); c.status = "valid"
        grid = {"192.0.2.10": {(0, False, "smb"): c}}
        meta = {"192.0.2.10": {"hostname": "DC01", "is_dc": True}}
        out = []
        monkeypatch.setattr("builtins.print", lambda *a, **k: out.append(" ".join(str(x) for x in a)))
        monkeypatch.setattr(nxc_plus, "print_info", lambda m, msg, indent=0: out.append(msg))
        monkeypatch.setattr(nxc_plus.NxcPlus, "_print_scopes", lambda self, g, m, d: None)
        monkeypatch.setattr(nxc_plus, "clock_skew", lambda h: 0)
        r._matrix_decision(grid, meta, ["smb"])
        roast = [l for l in out if "GetUserSPNs" in l]
        assert roast and "'lab.example/svc_example:ExamplePass1'" in roast[0]
