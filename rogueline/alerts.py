"""Alert model and dispatcher.

Alerts are deduplicated with a per-(type, key) cooldown so a single attack
doesn't bury you in notifications. Each alert can be written to a JSONL log,
raised as a Linux desktop notification, and POSTed to a webhook.
"""

from __future__ import annotations

import json
import subprocess
import urllib.request
from collections import deque
from dataclasses import asdict, dataclass, field

SEVERITY_ORDER = {"info": 0, "warn": 1, "critical": 2}


@dataclass
class Alert:
    ts: float
    severity: str          # info | warn | critical
    atype: str             # deauth_flood | evil_twin | security_downgrade | karma
    title: str
    detail: str
    key: str               # stable identity for dedup/cooldown
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"))


class AlertDispatcher:
    """Receives alerts, applies cooldown, fans them out to sinks."""

    def __init__(
        self,
        log_file: str | None = None,
        desktop_notify: bool = False,
        webhook_url: str = "",
        cooldown_seconds: float = 60,
        ring: int = 300,
    ):
        self.log_file = log_file
        self.desktop_notify = desktop_notify
        self.webhook_url = webhook_url or ""
        self.cooldown = cooldown_seconds
        self.recent: deque[Alert] = deque(maxlen=ring)
        self.total = 0
        self._last: dict[tuple[str, str], float] = {}

    def emit(self, alert: Alert) -> bool:
        """Record an alert unless an identical one fired within the cooldown.

        Returns True if the alert was actually dispatched.
        """
        last = self._last.get((alert.atype, alert.key))
        if last is not None and (alert.ts - last) < self.cooldown:
            return False
        self._last[(alert.atype, alert.key)] = alert.ts
        self.recent.append(alert)
        self.total += 1
        self._write_log(alert)
        self._desktop(alert)
        self._post(alert)
        return True

    # -- sinks -----------------------------------------------------------
    def _write_log(self, alert: Alert) -> None:
        if not self.log_file:
            return
        try:
            with open(self.log_file, "a", encoding="utf-8") as fh:
                fh.write(alert.to_json() + "\n")
        except OSError:
            pass

    def _desktop(self, alert: Alert) -> None:
        if not self.desktop_notify:
            return
        urgency = {"info": "low", "warn": "normal", "critical": "critical"}.get(
            alert.severity, "normal"
        )
        try:
            subprocess.run(
                ["notify-send", "-u", urgency, f"RogueLine: {alert.title}", alert.detail],
                check=False,
                timeout=3,
            )
        except (OSError, subprocess.SubprocessError):
            pass

    def _post(self, alert: Alert) -> None:
        if not self.webhook_url:
            return
        try:
            data = alert.to_json().encode("utf-8")
            req = urllib.request.Request(
                self.webhook_url,
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=4).close()
        except Exception:
            # A dead webhook must never take the detector down.
            pass
