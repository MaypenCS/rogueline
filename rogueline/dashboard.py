"""Live terminal dashboard (rich)."""

from __future__ import annotations

import time
from datetime import datetime

from rich.console import Group
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

_SEV_STYLE = {"info": "cyan", "warn": "yellow", "critical": "bold red"}
_STATUS_STYLE = {"protected": "green", "seen": "white", "ROGUE": "bold red"}


def _fmt_uptime(secs: float) -> str:
    secs = int(secs)
    h, rem = divmod(secs, 3600)
    m, s = divmod(rem, 60)
    return f"{h:d}:{m:02d}:{s:02d}"


class Dashboard:
    """Builds a renderable from an engine snapshot; tracks packet rate."""

    def __init__(self, iface: str, mode: str, hopper=None):
        self.iface = iface
        self.mode = mode
        self.hopper = hopper
        self._last_total = 0
        self._last_t = time.time()
        self._rate = 0.0

    def render(self, snap: dict):
        now = time.time()
        total = snap["counters"].get("total", 0)
        dt = now - self._last_t
        if dt >= 1.0:
            self._rate = (total - self._last_total) / dt
            self._last_total = total
            self._last_t = now

        channel = self.hopper.current if self.hopper is not None else "fixed"
        header = Text.assemble(
            ("RogueLine", "bold magenta"),
            ("  ·  ", "dim"),
            (f"iface={self.iface}", "white"),
            ("  ·  ", "dim"),
            (f"mode={self.mode}", "white"),
            ("  ·  ", "dim"),
            (f"channel={channel}", "white"),
            ("  ·  ", "dim"),
            (f"uptime={_fmt_uptime(snap['uptime'])}", "white"),
        )

        c = snap["counters"]
        stats = Text.assemble(
            (f"{self._rate:6.0f} pkt/s", "bold white"), ("   ", ""),
            (f"beacons={c.get('beacon', 0)}", "cyan"), ("  ", ""),
            (f"probe_resp={c.get('probe_resp', 0)}", "cyan"), ("  ", ""),
            (f"data={c.get('data', 0)}", "cyan"), ("  ", ""),
            (f"deauth={c.get('deauth', 0)}", "yellow"), ("  ", ""),
            (f"disassoc={c.get('disassoc', 0)}", "yellow"), ("   ", ""),
            (f"alerts={snap['alert_total']}", "bold red"),
        )

        # AP table
        aps = Table(expand=True, highlight=True)
        aps.add_column("SSID", no_wrap=True, max_width=22)
        aps.add_column("BSSID", no_wrap=True)
        aps.add_column("Ch", justify="right", width=3)
        aps.add_column("Security", width=8)
        aps.add_column("Sig", justify="right", width=4)
        aps.add_column("Status", width=9)
        for ap in snap["aps"][:16]:
            style = _STATUS_STYLE.get(ap.status, "white")
            aps.add_row(
                Text(ap.ssid or "·hidden·"),
                ap.bssid,
                str(ap.channel if ap.channel is not None else "?"),
                ap.security or "?",
                str(ap.signal if ap.signal is not None else "?"),
                Text(ap.status, style=style),
            )

        # Alert feed
        alerts = Table(expand=True, highlight=True)
        alerts.add_column("Time", width=8, no_wrap=True)
        alerts.add_column("Sev", width=8)
        alerts.add_column("What", ratio=1)
        for a in list(snap["alerts"])[-12:][::-1]:
            ts = datetime.fromtimestamp(a.ts).strftime("%H:%M:%S")
            alerts.add_row(
                ts,
                Text(a.severity.upper(), style=_SEV_STYLE.get(a.severity, "white")),
                # SSIDs are attacker-controlled: escape so they can't inject markup.
                f"[b]{escape(a.title)}[/b] — {escape(a.detail)}",
            )

        return Panel(
            Group(
                stats,
                Panel(aps, title="Access points in range", border_style="blue"),
                Panel(alerts, title="Alerts", border_style="red"),
            ),
            title=header,
            border_style="magenta",
        )
