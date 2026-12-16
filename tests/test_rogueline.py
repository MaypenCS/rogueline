"""Tests for RogueLine — run with `pytest tests`."""
import http.server
import json
import threading
import time

import pytest
from scapy.all import (RadioTap, Dot11, Dot11Beacon, Dot11ProbeResp,
                       Dot11Disas, Dot11Elt, Dot11EltRSN, RSNCipherSuite, AKMSuite,
                       Dot11EltMicrosoftWPA, wrpcap, Raw)
from scapy.utils import PcapNgWriter

from rogueline import sniffer
from rogueline.engine import Engine, FrameMeta
from rogueline.alerts import AlertDispatcher

B = "ff:ff:ff:ff:ff:ff"
LEGIT, LEGIT2, TWIN, NEIGH = "02:00:00:aa:aa:01", "02:00:00:aa:aa:02", "02:00:00:bb:bb:02", "02:00:00:dd:dd:04"
CLIENT = "02:00:00:12:34:56"


def rsn(akms):
    return Dot11EltRSN(group_cipher_suite=RSNCipherSuite(cipher=4),
                       pairwise_cipher_suites=[RSNCipherSuite(cipher=4)],
                       akm_suites=[AKMSuite(suite=a) for a in akms])


def beacon(bssid, ssid, sec, ch=6, t=0.0, kind="beacon"):
    cap = "ESS" if sec == "OPEN" else "ESS+privacy"
    hdr = Dot11(type=0, subtype=8 if kind == "beacon" else 5, addr1=B if kind == "beacon" else CLIENT,
                addr2=bssid, addr3=bssid)
    body = (Dot11Beacon(cap=cap) if kind == "beacon" else Dot11ProbeResp(cap=cap))
    p = RadioTap() / hdr / body / Dot11Elt(ID=0, info=ssid.encode()) / Dot11Elt(ID=3, info=bytes([ch]))
    if sec == "WPA2":
        p = p / rsn([2])
    elif sec == "WPA3":
        p = p / rsn([8])
    elif sec == "WPA3T":   # transition mode PSK+SAE
        p = p / rsn([2, 8])
    elif sec == "WPA":
        p = p / Dot11EltMicrosoftWPA(group_cipher_suite=RSNCipherSuite(cipher=2),
                                     pairwise_cipher_suites=[RSNCipherSuite(cipher=2)],
                                     akm_suites=[AKMSuite(suite=2)])
    p.time = t
    return p


def roundtrip(pkt, tmp_path):
    """Write to pcap and read back so we test bytes-on-disk parsing, not in-memory objects."""
    f = tmp_path / "x.pcap"
    wrpcap(str(f), [pkt])
    got = []
    sniffer.replay(str(f), got.append)
    return got[0]


CFG = {"protected_networks": [{"ssid": "HomeNet", "bssid": LEGIT, "security": "WPA2"}]}


def eng(cfg=CFG, **kw):
    d = AlertDispatcher(cooldown_seconds=kw.pop("cooldown", 60), **kw)
    return Engine(cfg, d), d


# ---------------- parsing ----------------
@pytest.mark.parametrize("sec,expect", [("OPEN", "OPEN"), ("WEP", "WEP"), ("WPA", "WPA"),
                                        ("WPA2", "WPA2"), ("WPA3", "WPA3"), ("WPA3T", "WPA3")])
def test_security_classification(sec, expect, tmp_path):
    m = roundtrip(beacon(LEGIT, "HomeNet", sec), tmp_path)
    assert m.security == expect


def test_channel_ssid_unicode_hidden(tmp_path):
    m = roundtrip(beacon(LEGIT, "Café☕", "WPA2", ch=11), tmp_path)
    assert (m.ssid, m.channel) == ("Café☕", 11)
    m = roundtrip(beacon(LEGIT, "", "WPA2"), tmp_path)
    assert m.ssid == ""


def test_probe_resp_kind(tmp_path):
    m = roundtrip(beacon(TWIN, "X", "OPEN", kind="probe_resp"), tmp_path)
    assert m.kind == "probe_resp"


def test_disassoc_reason(tmp_path):
    p = RadioTap() / Dot11(type=0, subtype=10, addr1=CLIENT, addr2=LEGIT, addr3=LEGIT) / Dot11Disas(reason=8)
    m = roundtrip(p, tmp_path)
    assert (m.kind, m.reason) == ("disassoc", 8)


def test_pcapng(tmp_path):
    f = tmp_path / "x.pcapng"
    w = PcapNgWriter(str(f))
    w.write(beacon(LEGIT, "HomeNet", "WPA2"))
    w.close()
    got = []
    assert sniffer.replay(str(f), got.append) == 1


def test_garbage_frame_doesnt_crash(tmp_path):
    p = RadioTap() / Dot11(type=0, subtype=8, addr2=TWIN, addr3=TWIN) / Dot11Beacon() / Raw(b"\x00\xff\x30\x02\x01")
    m = roundtrip(p, tmp_path)
    assert m.kind == "beacon"


# ---------------- detection logic ----------------
def feed_beacon(e, bssid, ssid, sec, t=0.0, kind="beacon"):
    e.feed(FrameMeta(ts=t, kind=kind, addr1=B, addr2=bssid, addr3=bssid, ssid=ssid, security=sec, channel=6))


def types(d):
    return [a.atype for a in d.recent]


def test_legit_ap_is_quiet():
    e, d = eng()
    for i in range(100):
        feed_beacon(e, LEGIT, "HomeNet", "WPA2", t=i)
    assert d.total == 0 and e.aps[LEGIT].status == "protected"


def test_mesh_second_bssid_listed_is_quiet():
    cfg = {"protected_networks": [{"ssid": "HomeNet", "bssid": LEGIT, "security": "WPA2"},
                                  {"ssid": "HomeNet", "bssid": LEGIT2, "security": "WPA2"}]}
    e, d = eng(cfg)
    feed_beacon(e, LEGIT2, "HomeNet", "WPA2")
    assert d.total == 0


def test_bssid_case_insensitive():
    cfg = {"protected_networks": [{"ssid": "HomeNet", "bssid": LEGIT.upper(), "security": "wpa2"}]}
    e, d = eng(cfg)
    feed_beacon(e, LEGIT, "HomeNet", "WPA2")
    assert d.total == 0


def test_twin_same_security_only_twin_alert():
    e, d = eng()
    feed_beacon(e, TWIN, "HomeNet", "WPA2")
    assert types(d) == ["evil_twin"]


def test_downgrade_on_own_bssid():
    e, d = eng()
    feed_beacon(e, LEGIT, "HomeNet", "OPEN")
    assert types(d) == ["security_downgrade"]


def test_wpa3_network_seen_as_wpa2_is_downgrade():
    cfg = {"protected_networks": [{"ssid": "HomeNet", "bssid": LEGIT, "security": "WPA3"}]}
    e, d = eng(cfg)
    feed_beacon(e, LEGIT, "HomeNet", "WPA2")
    assert types(d) == ["security_downgrade"]


def test_no_bssid_configured_twin_not_flagged_but_downgrade_is():
    cfg = {"protected_networks": [{"ssid": "HomeNet", "security": "WPA2"}]}
    e, d = eng(cfg)
    feed_beacon(e, TWIN, "HomeNet", "WPA2")
    assert d.total == 0
    feed_beacon(e, TWIN, "HomeNet", "OPEN", t=1)
    assert types(d) == ["security_downgrade"]


def test_ssid_match_is_exact():
    e, d = eng()
    feed_beacon(e, TWIN, "homenet", "OPEN")
    feed_beacon(e, TWIN, "HomeNet ", "OPEN")
    assert d.total == 0   # documents behaviour: lookalike SSIDs aren't caught in v0.1


def deauths(e, bssid, n, start=0.0, step=0.1, target=CLIENT, kind="deauth"):
    for i in range(n):
        e.feed(FrameMeta(ts=start + i * step, kind=kind, addr1=target, addr2=bssid, addr3=bssid, reason=7))


def test_deauth_below_threshold_quiet():
    e, d = eng()
    deauths(e, LEGIT, 19)
    assert d.total == 0


def test_deauth_at_threshold_fires_once():
    e, d = eng()
    deauths(e, LEGIT, 200)
    assert types(d) == ["deauth_flood"]


def test_deauth_slow_trickle_quiet():
    e, d = eng()
    deauths(e, LEGIT, 100, step=1.0)   # 1/s, never 20 in 10s
    assert d.total == 0


def test_disassoc_counts_toward_flood():
    e, d = eng()
    deauths(e, LEGIT, 10)
    deauths(e, LEGIT, 10, start=1.0, kind="disassoc")
    assert types(d) == ["deauth_flood"]


def test_deauth_against_neighbour_network():
    e, d = eng()
    deauths(e, NEIGH, 25)
    assert types(d) == ["deauth_flood"]   # v0.1 behaviour: a flood on any nearby BSSID alerts


def test_deauth_broadcast_wording():
    e, d = eng()
    deauths(e, LEGIT, 20, target=B)
    assert "the whole network" in d.recent[0].detail


def test_karma_fires_at_threshold():
    e, d = eng()
    for i in range(8):
        feed_beacon(e, TWIN, f"Net{i}", "OPEN", t=i, kind="probe_resp")
    assert types(d) == ["karma"]
    assert e.aps[TWIN].status == "ROGUE"


def test_karma_below_threshold_quiet():
    e, d = eng()
    for i in range(7):
        feed_beacon(e, TWIN, f"Net{i}", "OPEN", t=i, kind="probe_resp")
    assert d.total == 0


def test_karma_spread_outside_window_quiet():
    e, d = eng()
    for i in range(20):
        feed_beacon(e, TWIN, f"Net{i}", "OPEN", t=i * 10, kind="probe_resp")
    assert d.total == 0


def test_karma_ignores_beacons():
    e, d = eng()
    for i in range(20):
        feed_beacon(e, TWIN, f"Net{i}", "OPEN", t=i * 0.1)
    assert d.total == 0


def test_cooldown_and_refire():
    e, d = eng(cooldown=60)
    feed_beacon(e, TWIN, "HomeNet", "WPA2", t=0)
    feed_beacon(e, TWIN, "HomeNet", "WPA2", t=30)
    assert d.total == 1
    feed_beacon(e, TWIN, "HomeNet", "WPA2", t=61)
    assert d.total == 2


def test_learning_mode_silent_and_discovers():
    e, d = eng({})
    e.learning = True
    feed_beacon(e, LEGIT, "HomeNet", "WPA2")
    feed_beacon(e, NEIGH, "", "WPA2")
    assert d.total == 0
    assert e.discovered_networks() == [{"ssid": "HomeNet", "bssid": LEGIT, "security": "WPA2"}]


# ---------------- sinks ----------------
def test_jsonl_log(tmp_path):
    log = tmp_path / "a.jsonl"
    e, d = eng(log_file=str(log))
    feed_beacon(e, TWIN, "HomeNet", "OPEN")
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    assert {r["atype"] for r in rows} == {"evil_twin", "security_downgrade"}


def test_webhook_posts_and_dead_webhook_is_harmless():
    got = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    e, d = eng(webhook_url=f"http://127.0.0.1:{srv.server_port}/hook")
    feed_beacon(e, TWIN, "HomeNet", "WPA2")
    srv.shutdown()
    assert got and got[0]["atype"] == "evil_twin"
    e, d = eng(webhook_url="http://127.0.0.1:1/dead")
    t0 = time.time()
    feed_beacon(e, TWIN, "HomeNet", "WPA2")
    assert d.total == 1 and time.time() - t0 < 5


def test_bad_log_path_harmless(tmp_path):
    e, d = eng(log_file=str(tmp_path / "nonexistent" / "dir" / "a.jsonl"))
    feed_beacon(e, TWIN, "HomeNet", "WPA2")
    assert d.total == 1


# ---------------- live-mode plumbing ----------------
def test_channel_hopper_stop_and_join():
    h = sniffer.ChannelHopper("nosuchiface", [1, 6], dwell=0.05)
    h.start()
    time.sleep(0.15)
    h.stop()
    h.join(timeout=2)
    assert not h.is_alive()


def test_bad_interface_raises_capture_error():
    stop = threading.Event()
    with pytest.raises(sniffer.CaptureError) as ei:
        sniffer.live_capture("rl-nosuchiface0", lambda m: None, stop)
    assert "rl-nosuchiface0" in str(ei.value)


def test_capture_thread_records_error():
    stop = threading.Event()
    t = sniffer.CaptureThread("rl-nosuchiface0", lambda m: None, stop)
    t.start()
    t.join(timeout=5)
    assert not t.is_alive()
    assert isinstance(t.error, sniffer.CaptureError)
    assert stop.is_set()


def test_snapshot_thread_safety():
    """Dashboard thread calls snapshot() while capture thread feeds new APs."""
    e, d = eng({})
    errors, stop = [], threading.Event()

    def feeder():
        i = 0
        while not stop.is_set():
            mac = "02:%02x:%02x:%02x:%02x:%02x" % tuple((i >> s) & 255 for s in (32, 24, 16, 8, 0))
            feed_beacon(e, mac, f"n{i}", "WPA2", t=i)
            i += 1

    th = threading.Thread(target=feeder)
    th.start()
    t_end = time.time() + 2
    while time.time() < t_end:
        try:
            e.snapshot()
        except RuntimeError as ex:
            errors.append(str(ex))
    stop.set()
    th.join()
    assert not errors, errors[:1]


# ---------------- CLI / demo ----------------
def test_demo_scenario_fires_all_four(tmp_path):
    from rogueline.demo import DEMO_CONFIG, write_pcap
    f = tmp_path / "s.pcap"
    write_pcap(str(f))
    e, d = eng(DEMO_CONFIG)
    sniffer.replay(str(f), e.feed)
    assert set(types(d)) == {"evil_twin", "security_downgrade", "deauth_flood", "karma"}


def test_cli_demo_plain(capsys):
    from rogueline.cli import main
    assert main(["demo", "--plain"]) == 0
    out = capsys.readouterr().out
    for word in ("Possible evil twin", "Security downgrade", "Deauthentication flood", "Karma"):
        assert word in out
    assert "alerts raised    : 4" in out


def test_cli_monitor_bad_iface_exits_cleanly(capsys):
    from rogueline.cli import main
    assert main(["monitor", "-i", "rl-nosuchiface0", "--no-dashboard"]) == 1
    assert "can't capture on rl-nosuchiface0" in capsys.readouterr().err


def test_dashboard_escapes_attacker_ssid():
    from rich.console import Console
    from rogueline.dashboard import Dashboard
    e, d = eng({"protected_networks": [{"ssid": "[red]x[/red]", "bssid": LEGIT}]})
    feed_beacon(e, TWIN, "[red]x[/red]", "OPEN")
    con = Console(width=140, record=True)
    con.print(Dashboard("t", "test").render(e.snapshot()))
    assert "[red]x[/red]" in con.export_text()


def test_version():
    import rogueline
    from rogueline.cli import build_parser
    assert rogueline.__version__ == "0.1.0"
    with pytest.raises(SystemExit):
        build_parser().parse_args(["--version"])
