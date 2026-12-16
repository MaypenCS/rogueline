"""Command-line entry point for RogueLine."""

from __future__ import annotations

import argparse
import copy
import sys
import threading
import time
from datetime import datetime

from . import __version__
from .alerts import AlertDispatcher
from .engine import Engine

BANNER = r"""
  ___                        _     _
 | _ \___  __ _ _  _ ___ ___| |   (_)_ _  ___
 |   / _ \/ _` | || / -_)___| |__ | | ' \/ -_)
 |_|_\___/\__, |\_,_\___|   |____||_|_||_\___|
          |___/   wireless intrusion detection (defensive)
"""

_SEV_PLAIN = {"info": "[info]", "warn": "[WARN]", "critical": "[CRIT]"}


def _load_config(path: str | None) -> dict:
    if not path:
        return {}
    try:
        import yaml
    except ImportError:
        print("PyYAML is required to read a config file (pip install pyyaml)",
              file=sys.stderr)
        sys.exit(2)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}
    except FileNotFoundError:
        print(f"config not found: {path}", file=sys.stderr)
        sys.exit(2)


def _dispatcher_from_config(cfg: dict, log_override: str | None,
                            webhook: str | None, notify: bool) -> AlertDispatcher:
    a = cfg.get("alerting", {}) or {}
    return AlertDispatcher(
        log_file=log_override or a.get("log_file"),
        desktop_notify=notify or bool(a.get("desktop_notify", False)),
        webhook_url=webhook or a.get("webhook_url", ""),
        cooldown_seconds=float(a.get("cooldown_seconds", 60)),
    )


def _print_new_alerts(engine: Engine, seen: int) -> int:
    """Print alerts emitted since we last checked; return new 'seen' count."""
    recent = list(engine.dispatch.recent)
    total = engine.dispatch.total
    new = total - seen
    if new > 0:
        for a in recent[-new:]:
            ts = datetime.fromtimestamp(a.ts).strftime("%H:%M:%S")
            print(f"{ts} {_SEV_PLAIN.get(a.severity, '[?]')} {a.title}: {a.detail}")
    return total


def _capture_failed(err: BaseException | None) -> int:
    print(f"[!] {err}", file=sys.stderr)
    return 1


# ---------------------------------------------------------------------------
def _run_dashboard_loop(engine: Engine, dash, stop: threading.Event) -> None:
    from rich.live import Live
    with Live(dash.render(engine.snapshot()), refresh_per_second=4, screen=False) as live:
        while not stop.is_set():
            live.update(dash.render(engine.snapshot()))
            time.sleep(0.25)
        live.update(dash.render(engine.snapshot()))


def cmd_monitor(args) -> int:
    from . import sniffer
    from .dashboard import Dashboard

    cfg = _load_config(args.config)
    dispatcher = _dispatcher_from_config(cfg, args.log, args.webhook, args.notify)
    engine = Engine(cfg, dispatcher)

    if args.set_monitor:
        print(f"[*] putting {args.iface} into monitor mode ...")
        if not sniffer.set_monitor(args.iface):
            print("[!] couldn't set monitor mode — do it manually "
                  "(airmon-ng start <iface>) and retry.", file=sys.stderr)
            return 1

    hopper = None
    if args.hop:
        channels = args.channels or [1, 6, 11, 36, 40, 44, 48]
        hopper = sniffer.ChannelHopper(args.iface, channels, dwell=args.dwell)
        hopper.start()

    stop = threading.Event()
    rc = 0
    try:
        if args.no_dashboard:
            print(BANNER)
            print(f"[*] listening on {args.iface} (Ctrl-C to stop)")
            seen = 0
            orig_feed = engine.feed

            def feed_and_print(m):
                nonlocal seen
                orig_feed(m)
                seen = _print_new_alerts(engine, seen)

            try:
                sniffer.live_capture(args.iface, feed_and_print, stop)
            except KeyboardInterrupt:
                pass
            except sniffer.CaptureError as e:
                return _capture_failed(e)
        else:
            dash = Dashboard(args.iface, mode="live", hopper=hopper)
            cap = sniffer.CaptureThread(args.iface, engine.feed, stop)
            try:
                cap.start()
                # Give a bad interface a moment to fail before drawing.
                cap.join(timeout=1.0)
                if cap.error is not None:
                    return _capture_failed(cap.error)
                _run_dashboard_loop(engine, dash, stop)
            except KeyboardInterrupt:
                pass
            finally:
                stop.set()
            if cap.error is not None:
                return _capture_failed(cap.error)
    finally:
        if hopper is not None:
            hopper.stop()

    _summary(engine)
    return rc


def cmd_replay(args) -> int:
    from . import sniffer

    cfg = _load_config(args.config)
    dispatcher = _dispatcher_from_config(cfg, args.log, args.webhook, args.notify)
    engine = Engine(cfg, dispatcher)

    print(BANNER)
    print(f"[*] replaying {args.pcap}")
    seen = 0
    orig_feed = engine.feed

    def feed_and_print(m):
        nonlocal seen
        orig_feed(m)
        seen = _print_new_alerts(engine, seen)

    try:
        n = sniffer.replay(args.pcap, feed_and_print)
    except (RuntimeError, FileNotFoundError) as e:
        print(f"[!] {e}", file=sys.stderr)
        return 1
    print(f"[*] processed {n} 802.11 frames")
    _summary(engine)
    return 0


def cmd_demo(args) -> int:
    """Play the built-in attack scenario through the live dashboard."""
    from . import sniffer
    from .dashboard import Dashboard
    from .demo import DEMO_CONFIG, build_packets

    cfg = copy.deepcopy(DEMO_CONFIG)
    engine = Engine(cfg, AlertDispatcher(log_file=args.log))
    try:
        packets = build_packets(t0=time.time())
    except ImportError:
        print("[!] scapy is required for the demo (pip install scapy)", file=sys.stderr)
        return 1

    if args.plain:
        print(BANNER)
        seen = 0
        for pkt in packets:
            meta = sniffer.parse(pkt)
            if meta is not None:
                engine.feed(meta)
                seen = _print_new_alerts(engine, seen)
        _summary(engine)
        return 0

    from rich.live import Live

    dash = Dashboard("demo", mode="demo")
    delay = max(0.0, args.speed)
    try:
        with Live(dash.render(engine.snapshot()), refresh_per_second=8,
                  screen=False) as live:
            for pkt in packets:
                meta = sniffer.parse(pkt)
                if meta is not None:
                    meta.ts = time.time()
                    engine.feed(meta)
                live.update(dash.render(engine.snapshot()))
                time.sleep(delay)
            time.sleep(args.hold)
            live.update(dash.render(engine.snapshot()))
    except KeyboardInterrupt:
        pass
    _summary(engine)
    return 0


def cmd_learn(args) -> int:
    from . import sniffer

    dispatcher = AlertDispatcher()  # silent during learning
    engine = Engine({}, dispatcher)
    engine.learning = True

    if args.set_monitor:
        sniffer.set_monitor(args.iface)

    print(f"[*] learning the airspace on {args.iface} for {args.seconds}s — "
          f"stay near your own router ...")
    stop = threading.Event()
    cap = sniffer.CaptureThread(args.iface, engine.feed, stop)
    try:
        cap.start()
        stop.wait(args.seconds)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()

    if cap.error is not None:
        return _capture_failed(cap.error)

    nets = engine.discovered_networks()
    if not nets:
        print("[!] no beacons captured — is the interface in monitor mode?",
              file=sys.stderr)
        return 1

    try:
        import yaml
    except ImportError:
        print("PyYAML required to write config (pip install pyyaml)", file=sys.stderr)
        return 2

    doc = {
        "protected_networks": nets,
        "detection": {
            "deauth": {"window_seconds": 10, "flood_threshold": 20},
            "evil_twin": {"enabled": True},
            "karma": {"enabled": True, "distinct_ssid_threshold": 8,
                      "window_seconds": 30},
        },
        "alerting": {"log_file": "rogueline-alerts.jsonl", "desktop_notify": False,
                     "webhook_url": "", "cooldown_seconds": 60},
    }
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write("# Generated by `rogueline learn`. Review and trim to the\n"
                 "# networks you actually own before using as a baseline.\n")
        yaml.safe_dump(doc, fh, sort_keys=False, allow_unicode=True)
    print(f"[*] wrote {len(nets)} networks to {args.output}")
    return 0


def _summary(engine: Engine) -> None:
    snap = engine.snapshot()
    print("\n── summary " + "─" * 50)
    print(f"frames seen      : {snap['counters'].get('total', 0)}")
    print(f"access points    : {len(snap['aps'])}")
    print(f"alerts raised    : {snap['alert_total']}")
    rogue = [a for a in snap["aps"] if a.status == "ROGUE"]
    if rogue:
        print(f"flagged BSSIDs   : {', '.join(a.bssid for a in rogue)}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rogueline",
        description="RogueLine — defensive wireless intrusion detection. "
                    "Listens only; never transmits.",
    )
    p.add_argument("--version", action="version", version=f"RogueLine {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("-c", "--config", help="path to config.yaml")
        sp.add_argument("--log", help="override alert JSONL log path")
        sp.add_argument("--webhook", help="override alert webhook URL")
        sp.add_argument("--notify", action="store_true", help="desktop notifications")

    m = sub.add_parser("monitor", help="live monitoring on a wireless interface")
    m.add_argument("-i", "--iface", required=True, help="monitor-mode interface (e.g. wlan0mon)")
    m.add_argument("--hop", action="store_true", help="channel-hop while listening")
    m.add_argument("--channels", type=int, nargs="+", help="channels to hop")
    m.add_argument("--dwell", type=float, default=0.4, help="seconds per channel")
    m.add_argument("--set-monitor", action="store_true", help="try to enable monitor mode first")
    m.add_argument("--no-dashboard", action="store_true", help="plain text output")
    common(m)
    m.set_defaults(func=cmd_monitor)

    r = sub.add_parser("replay", help="replay a .pcap capture (no hardware needed)")
    r.add_argument("pcap", help="path to a .pcap/.pcapng file")
    common(r)
    r.set_defaults(func=cmd_replay)

    d = sub.add_parser("demo", help="watch a built-in attack scenario on the dashboard "
                                    "(no hardware, works on Windows/macOS too)")
    d.add_argument("--speed", type=float, default=0.12,
                   help="seconds between frames (default 0.12)")
    d.add_argument("--hold", type=float, default=3.0,
                   help="seconds to keep the final screen up (default 3)")
    d.add_argument("--plain", action="store_true", help="text output instead of dashboard")
    d.add_argument("--log", help="also write alerts to this JSONL file")
    d.set_defaults(func=cmd_demo)

    lw = sub.add_parser("learn", help="learn a baseline and write a config file")
    lw.add_argument("-i", "--iface", required=True, help="monitor-mode interface")
    lw.add_argument("--seconds", type=int, default=60, help="how long to listen")
    lw.add_argument("-o", "--output", default="config.yaml", help="config file to write")
    lw.add_argument("--set-monitor", action="store_true")
    lw.set_defaults(func=cmd_learn)
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
