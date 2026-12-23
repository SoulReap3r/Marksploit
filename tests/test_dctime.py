"""The clock wrapper must not run a command when it cannot measure the DC."""

import pathlib
import runpy
import sys


def test_missing_dc_time_stops_command(monkeypatch):
    wrapper = runpy.run_path(str(pathlib.Path(__file__).resolve().parent.parent / "dctime"), run_name="dctime_test")
    monkeypatch.setattr(wrapper["nxc_plus"], "clock_skew", lambda _dc: None)
    monkeypatch.setattr(wrapper["subprocess"], "call", lambda _cmd: (_ for _ in ()).throw(AssertionError("command ran")))
    monkeypatch.setattr(sys, "argv", ["dctime", "10.0.0.12", "example-command"])

    assert wrapper["main"]() == 1
