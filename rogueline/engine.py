"""The detection engine.

Pure Python, no scapy dependency, so it can be unit-tested and replayed
offline. The sniffer turns raw 802.11 frames into `FrameMeta` records and
feeds them here; the engine updates its view of the airspace and asks each
detector whether the frame looks like an attack.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Optional

from .alerts import Alert, AlertDispatcher

# Relative strength of link-layer security. A beacon claiming *weaker*
# security than you expect for your SSID is a downgrade red flag.
SEC_RANK = {"OPEN": 0, "WEP": 1, "WPA": 2, "WPA2": 3, "WPA3": 4}


@dataclass
class FrameMeta:
    ts: float
    kind: str                       # beacon|probe_resp|probe_req|deauth|disassoc|data|other
    addr1: Optional[str] = None     # destination / receiver
    addr2: Optional[str] = None     # source / transmitter
    addr3: Optional[str] = None     # BSSID
    ssid: Optional[str] = None
    channel: Optional[int] = None
    security: Optional[str] = None
    signal: Optional[int] = None    # dBm
    reason: Optional[int] = None     # deauth/disassoc reason code


@dataclass
class ApInfo:
    bssid: str
    ssid: str = ""
    channel: Optional[int] = None
    security: str = ""
    signal: Optional[int] = None
    first_seen: float = 0.0
    last_seen: float = 0.0
    beacons: int = 0
    status: str = "seen"            # seen | protected | ROGUE


class Engine:
    def __init__(self, config: dict, dispatcher: AlertDispatcher):
        self.cfg = config or {}
        self.dispatch = dispatcher
        self.start = time.time()
        self.learning = False

        self.aps: dict[str, ApInfo] = {}
        self.counters: dict[str, int] = defaultdict(int)

        # --- protected networks -----------------------------------------
        # ssid -> {"bssids": set(), "security": "WPA2"|None}
        self.protected_by_ssid: dict[str, dict] = {}
        self.protected_bssids: set[str] = set()
        for net in self.cfg.get("protected_networks", []) or []:
            ssid = net.get("ssid")
            if ssid is None:
                continue
            entry = self.protected_by_ssid.setdefault(
                ssid, {"bssids": set(), "security": None}
            )
            if net.get("bssid"):
                b = net["bssid"].lower()
                entry["bssids"].add(b)
                self.protected_bssids.add(b)
            if net.get("security"):
                entry["security"] = net["security"].upper()

        # --- detection tunables -----------------------------------------
        det = self.cfg.get("detection", {}) or {}
        d_de = det.get("deauth", {}) or {}
        self.deauth_window = float(d_de.get("window_seconds", 10))
        self.deauth_threshold = int(d_de.get("flood_threshold", 20))

        d_et = det.get("evil_twin", {}) or {}
        self.eviltwin_enabled = bool(d_et.get("enabled", True))

        d_ka = det.get("karma", {}) or {}
        self.karma_enabled = bool(d_ka.get("enabled", True))
        self.karma_threshold = int(d_ka.get("distinct_ssid_threshold", 8))
        self.karma_window = float(d_ka.get("window_seconds", 30))

        # --- sliding-window state ---------------------------------------
        self._deauth: dict[str, deque] = defaultdict(deque)   # bssid -> ts deque
        self._karma: dict[str, dict] = defaultdict(dict)       # bssid -> {ssid: ts}

    # ====================================================================
    def feed(self, m: FrameMeta) -> None:
        self.counters["total"] += 1
        self.counters[m.kind] += 1

        if m.kind in ("beacon", "probe_resp"):
            self._track_ap(m)
            if not self.learning:
                if self.eviltwin_enabled:
                    self._check_eviltwin(m)
                if m.kind == "probe_resp" and self.karma_enabled:
                    self._check_karma(m)
        elif m.kind in ("deauth", "disassoc"):
            self._check_deauth(m)

    # -- AP table --------------------------------------------------------
    def _track_ap(self, m: FrameMeta) -> None:
        b = (m.addr3 or "").lower()
        if not b:
            return
        ap = self.aps.get(b)
        if ap is None:
            ap = ApInfo(bssid=b, first_seen=m.ts)
            self.aps[b] = ap
        ap.last_seen = m.ts
        if m.ssid:
            ap.ssid = m.ssid
        if m.channel is not None:
            ap.channel = m.channel
        if m.security:
            ap.security = m.security
        if m.signal is not None:
            ap.signal = m.signal
        if m.kind == "beacon":
            ap.beacons += 1
        if ap.status != "ROGUE":
            ap.status = "protected" if b in self.protected_bssids else "seen"

    def _mark_rogue(self, bssid: str) -> None:
        ap = self.aps.get(bssid)
        if ap is not None:
            ap.status = "ROGUE"

    # -- detectors -------------------------------------------------------
    def _check_eviltwin(self, m: FrameMeta) -> None:
        ssid = m.ssid
        if not ssid:
            return
        prot = self.protected_by_ssid.get(ssid)
        if not prot:
            return
        b = (m.addr3 or "").lower()

        # 1) Your SSID advertised by a BSSID that isn't yours.
        if prot["bssids"] and b not in prot["bssids"]:
            self._mark_rogue(b)
            self.dispatch.emit(Alert(
                ts=m.ts,
                severity="critical",
                atype="evil_twin",
                title="Possible evil twin",
                detail=(f'SSID "{ssid}" is being advertised by {b}, which is not '
                        f"one of your known access points."),
                key=f"{ssid}|{b}",
                extra={"ssid": ssid, "rogue_bssid": b,
                       "known_bssids": sorted(prot["bssids"]),
                       "security": m.security, "channel": m.channel,
                       "signal": m.signal},
            ))

        # 2) Your SSID (or a clone of it) claiming weaker security than expected.
        exp = prot["security"]
        if exp and m.security and SEC_RANK.get(m.security, 99) < SEC_RANK.get(exp, 0):
            self.dispatch.emit(Alert(
                ts=m.ts,
                severity="critical",
                atype="security_downgrade",
                title="Security downgrade",
                detail=(f'SSID "{ssid}" on {b} is advertising {m.security}, '
                        f"but you expect {exp}. Clients may be lured onto it."),
                key=f"{ssid}|{b}|{m.security}",
                extra={"ssid": ssid, "bssid": b,
                       "observed": m.security, "expected": exp},
            ))

    def _check_karma(self, m: FrameMeta) -> None:
        b = (m.addr3 or "").lower()
        ssid = m.ssid
        if not b or not ssid:
            return
        seen = self._karma[b]
        seen[ssid] = m.ts
        cutoff = m.ts - self.karma_window
        for s, t in list(seen.items()):
            if t < cutoff:
                del seen[s]
        if len(seen) >= self.karma_threshold:
            self._mark_rogue(b)
            self.dispatch.emit(Alert(
                ts=m.ts,
                severity="warn",
                atype="karma",
                title="Karma / MANA responder",
                detail=(f"{b} answered probe requests for {len(seen)} different "
                        f"SSIDs in {int(self.karma_window)}s — classic rogue-AP "
                        f"behaviour."),
                key=f"karma|{b}",
                extra={"bssid": b, "distinct_ssids": len(seen),
                       "ssids": sorted(seen)[:20]},
            ))

    def _check_deauth(self, m: FrameMeta) -> None:
        b = (m.addr3 or m.addr2 or "unknown").lower()
        dq = self._deauth[b]
        dq.append(m.ts)
        cutoff = m.ts - self.deauth_window
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= self.deauth_threshold:
            target = (m.addr1 or "").lower()
            who = "the whole network" if target in ("", "ff:ff:ff:ff:ff:ff") else target
            self.dispatch.emit(Alert(
                ts=m.ts,
                severity="critical",
                atype="deauth_flood",
                title="Deauthentication flood",
                detail=(f"{len(dq)} deauth/disassoc frames for {b} in "
                        f"{int(self.deauth_window)}s, aimed at {who}. Someone is "
                        f"trying to knock clients off."),
                key=f"deauth|{b}",
                extra={"bssid": b, "frames": len(dq),
                       "window_s": self.deauth_window, "reason": m.reason},
            ))

    # -- views -----------------------------------------------------------
    def snapshot(self) -> dict:
        return {
            "uptime": time.time() - self.start,
            "counters": dict(self.counters),
            "aps": sorted(list(self.aps.values()), key=lambda a: a.last_seen, reverse=True),
            "alerts": list(self.dispatch.recent),
            "alert_total": self.dispatch.total,
        }

    def discovered_networks(self) -> list[dict]:
        """For `learn` mode: emit a protected_networks block from what we saw."""
        out = []
        for ap in self.aps.values():
            if not ap.ssid:
                continue
            out.append({"ssid": ap.ssid, "bssid": ap.bssid,
                        "security": ap.security or "WPA2"})
        return out
