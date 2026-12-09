import argparse
import socket

from fake_ntp import FakeNTP

from ntpaudit import cli


def args(**kw):
    a = argparse.Namespace(timeout=1.0, port=123, max_offset=60, no_mode6=False, no_monlist=False, no_peers=False, no_chrony=True)
    a.__dict__.update(kw)
    return a


def run(srv, **kw):
    return cli.audit("127.0.0.1", args(port=srv.port, **kw))


def start(**kw):
    return FakeNTP(bind="127.0.0.1", port=0, **kw)


def checks(res):
    return {f.check: f for f in res[1]}


def test_monlist_request_bytes():
    assert cli.MONLIST[:4] == bytes([0x17, 0x00, 0x03, 0x2A]) and len(cli.MONLIST) == 48


def test_old_ntpd_everything():
    srv = start()
    try:
        res = run(srv)
        row, c = res[0][0], checks(res)
        assert row["stratum"] == 3 and row["refid"] == "10.77.0.10" and abs(row["offset_s"]) < 1
        assert row["version"] == "4.2.6p5" and row["system"] == "Linux/3.10.0-1160"
        ml = c["ntp-monlist"]
        assert ml.severity == "high" and len(ml.evidence["clients"]) == 30 and ml.evidence["packets"] == 5
        assert ml.evidence["clients"][0] == "10.77.1.1"
        assert c["ntp-mode6"].evidence["stratum"] == "3"
        assert c["ntp-cve-2014-9295"].severity == "critical"
        assert c["ntp-cve-2015-7871"].severity == "medium" and "not verified" in c["ntp-cve-2015-7871"].detail
        assert c["ntp-eol"].severity == "medium"
    finally:
        srv.close()


def test_hardened_server():
    srv = start(mode6=False, mode7=False)
    try:
        res = run(srv)
        assert res[1] == [] and res[0][0]["mode6"] == "no" and res[0][0]["monlist"] == "no"
    finally:
        srv.close()


def test_unsynchronised_and_offset():
    srv = start(mode6=False, mode7=False, stratum=16)
    try:
        assert "ntp-unsynchronized" in checks(run(srv))
    finally:
        srv.close()
    srv = start(mode6=False, mode7=False, skew=900)
    try:
        c = checks(run(srv))
        assert c["ntp-clock-offset"].severity == "medium" and 890 < c["ntp-clock-offset"].evidence["offset"] < 910
    finally:
        srv.close()
    srv = start(mode6=False, mode7=False, skew=120)
    try:
        assert checks(run(srv))["ntp-clock-offset"].severity == "low"
    finally:
        srv.close()


def test_skip_options():
    srv = start()
    try:
        res = run(srv, no_mode6=True, no_monlist=True)
        assert res[1] == [] and srv.seen == [3]
    finally:
        srv.close()


def test_small_monlist_is_medium():
    srv = start(mode6=False, clients=0)
    try:
        c = checks(run(srv))
        assert "ntp-monlist" not in c  # nothing in the list -> no reply packets at all
    finally:
        srv.close()
    srv = start(mode6=False, clients=2)
    try:
        assert checks(run(srv))["ntp-monlist"].severity == "medium"
    finally:
        srv.close()


def test_silent_host():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    try:
        assert cli.audit("127.0.0.1", args(port=port, timeout=0.3)) is None
    finally:
        s.close()


def test_version_of():
    assert cli.version_of({"version": '"ntpd 4.2.8p15@1.3728-o"'}) == "4.2.8p15"
    assert cli.version_of({"version": '"ntpsec-1.2.2"'}) == ""
    assert cli.version_of(None) == ""


def test_parser():
    a = cli.parser().parse_args(["10.0.0.1", "--max-offset", "5"])
    assert a.max_offset == 5 and a.port == 123


def test_mode6_peers():
    srv = start()
    try:
        res = run(srv)
        row = res[0][0]
        assert row["peers"] == "10.77.0.10 (st 2), pool.corp.local (st 3)"
        mode6 = checks(res)["ntp-mode6"]
        assert [p["assoc"] for p in mode6.evidence["peers"]] == [40001, 40002]
        assert run(srv, no_peers=True)[0][0]["peers"] == ""
    finally:
        srv.close()


def test_chrony_cmdmon_parse(monkeypatch):
    def fake_udp(host, port, payload, timeout, multi=False, max_packets=2000):
        assert port == 323 and payload[:2] == bytes([6, 1]) and len(payload) >= 96
        rep = bytes([6, 2, 0, 0]) + (14).to_bytes(2, "big") + (2).to_bytes(2, "big") + (0).to_bytes(2, "big") + bytes(6) + payload[8:12] + bytes(8)
        return [rep + (3).to_bytes(4, "big")]
    monkeypatch.setattr(cli, "udp", fake_udp)
    assert cli.chrony_cmdmon("10.0.0.5", 1) == {"status": "success", "sources": 3}
