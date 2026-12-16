"""802.11 frame capture and parsing (scapy).

This module is the only part that touches the radio, and it only ever
*receives*. It turns frames into `FrameMeta` records for the engine. It can
also replay a .pcap file so you can test or demo RogueLine with no hardware.
"""

from __future__ import annotations

import subprocess
import threading
import time
from typing import Callable, Iterable, Optional

from .engine import FrameMeta

# scapy is imported lazily so the engine/tests don't require it.
try:
    from scapy.all import (  # type: ignore
        Dot11,
        Dot11Beacon,
        Dot11Deauth,
        Dot11Disas,
        Dot11Elt,
        Dot11ProbeReq,
        Dot11ProbeResp,
        RadioTap,
        rdpcap,
        sniff,
    )
    try:
        from scapy.all import Dot11EltRSN  # type: ignore
    except Exception:  # older scapy
        Dot11EltRSN = None  # type: ignore
    _SCAPY = True
except Exception:  # pragma: no cover - scapy missing
    _SCAPY = False
    Dot11EltRSN = None  # type: ignore

# RSN/AKM suite selectors that mean SAE => WPA3.
_SAE_SUITES = {8, 9}  # SAE, FT-SAE


class CaptureError(RuntimeError):
    """Live capture could not start or died (bad interface, no privileges...)."""


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------
def _security(pkt) -> str:
    """Classify link-layer security from a beacon / probe-response."""
    has_rsn = False
    rsn_is_sae = False
    has_wpa = False
    privacy = False

    try:
        layer = pkt.getlayer(Dot11Beacon) or pkt.getlayer(Dot11ProbeResp)
        if layer is not None and hasattr(layer, "cap"):
            privacy = bool(getattr(layer.cap, "privacy", False) or "privacy" in layer.cap)
    except Exception:
        pass

    el = pkt.getlayer(Dot11Elt)
    while isinstance(el, Dot11Elt):
        try:
            if el.ID == 48:  # RSN
                has_rsn = True
            elif el.ID == 221 and el.info[:4] == b"\x00\x50\xf2\x01":  # Microsoft WPA1
                has_wpa = True
        except Exception:
            pass
        nxt = el.payload
        el = nxt if isinstance(nxt, Dot11Elt) else (nxt.getlayer(Dot11Elt) if nxt else None)

    if has_rsn and Dot11EltRSN is not None:
        try:
            rsn = pkt.getlayer(Dot11EltRSN)
            for suite in getattr(rsn, "akm_suites", []) or []:
                if getattr(suite, "suite", None) in _SAE_SUITES:
                    rsn_is_sae = True
        except Exception:
            pass

    if has_rsn:
        return "WPA3" if rsn_is_sae else "WPA2"
    if has_wpa:
        return "WPA"
    if privacy:
        return "WEP"
    return "OPEN"


def _channel(pkt) -> Optional[int]:
    el = pkt.getlayer(Dot11Elt)
    while isinstance(el, Dot11Elt):
        if el.ID == 3 and el.info:  # DS Parameter Set
            try:
                return el.info[0]
            except Exception:
                return None
        nxt = el.payload
        el = nxt if isinstance(nxt, Dot11Elt) else (nxt.getlayer(Dot11Elt) if nxt else None)
    return None


def _ssid(pkt) -> Optional[str]:
    el = pkt.getlayer(Dot11Elt)
    while isinstance(el, Dot11Elt):
        if el.ID == 0:  # SSID
            try:
                return el.info.decode("utf-8", "replace") if el.info else ""
            except Exception:
                return ""
        nxt = el.payload
        el = nxt if isinstance(nxt, Dot11Elt) else (nxt.getlayer(Dot11Elt) if nxt else None)
    return None


def _signal(pkt) -> Optional[int]:
    try:
        if pkt.haslayer(RadioTap):
            val = pkt[RadioTap].dBm_AntSignal
            if val is not None:
                return int(val)
    except Exception:
        pass
    return None


def parse(pkt, ts: Optional[float] = None) -> Optional[FrameMeta]:
    """Convert a scapy packet into a FrameMeta, or None if it isn't 802.11."""
    if not pkt.haslayer(Dot11):
        return None
    dot11 = pkt[Dot11]
    if ts is None:
        ts = float(getattr(pkt, "time", time.time()))

    if pkt.haslayer(Dot11Beacon):
        kind = "beacon"
    elif pkt.haslayer(Dot11ProbeResp):
        kind = "probe_resp"
    elif pkt.haslayer(Dot11ProbeReq):
        kind = "probe_req"
    elif pkt.haslayer(Dot11Deauth):
        kind = "deauth"
    elif pkt.haslayer(Dot11Disas):
        kind = "disassoc"
    elif getattr(dot11, "type", None) == 2:
        kind = "data"
    else:
        kind = "other"

    meta = FrameMeta(
        ts=ts,
        kind=kind,
        addr1=(dot11.addr1 or None),
        addr2=(dot11.addr2 or None),
        addr3=(dot11.addr3 or None),
    )

    if kind in ("beacon", "probe_resp"):
        meta.ssid = _ssid(pkt)
        meta.channel = _channel(pkt)
        meta.security = _security(pkt)
        meta.signal = _signal(pkt)
    elif kind == "probe_req":
        meta.ssid = _ssid(pkt)
    elif kind in ("deauth", "disassoc"):
        try:
            meta.reason = int(pkt[Dot11Deauth].reason) if kind == "deauth" else int(pkt[Dot11Disas].reason)
        except Exception:
            meta.reason = None

    return meta


# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------
def replay(path: str, callback: Callable[[FrameMeta], None]) -> int:
    """Feed every 802.11 frame from a pcap into `callback`. Returns frame count."""
    if not _SCAPY:
        raise RuntimeError("scapy is required for pcap replay (pip install scapy)")
    packets = rdpcap(path)
    n = 0
    for pkt in packets:
        meta = parse(pkt)
        if meta is not None:
            callback(meta)
            n += 1
    return n


def live_capture(
    iface: str,
    callback: Callable[[FrameMeta], None],
    stop: Optional[threading.Event] = None,
) -> None:
    """Sniff `iface` (must already be in monitor mode) until `stop` is set.

    Raises CaptureError with a one-line, human-readable reason if the
    interface can't be opened (wrong name, not root, no libpcap, ...).
    """
    if not _SCAPY:
        raise CaptureError("scapy is required for live capture (pip install scapy)")

    def _prn(pkt):
        meta = parse(pkt)
        if meta is not None:
            callback(meta)

    kwargs = dict(iface=iface, prn=_prn, store=False)
    if stop is not None:
        kwargs["stop_filter"] = lambda _p: stop.is_set()
    try:
        try:
            sniff(monitor=True, **kwargs)
        except TypeError:
            # Some backends don't accept monitor=.
            sniff(**kwargs)
    except PermissionError as e:
        raise CaptureError(
            f"can't capture on {iface}: permission denied — run with sudo"
        ) from e
    except (OSError, ValueError) as e:
        raise CaptureError(
            f"can't capture on {iface} ({e}) — check the name with `iw dev`, "
            f"make sure it's in monitor mode, and run with sudo"
        ) from e
    except Exception as e:  # scapy raises assorted types per platform
        raise CaptureError(f"can't capture on {iface} ({type(e).__name__}: {e})") from e


class CaptureThread(threading.Thread):
    """Runs live_capture in the background and remembers why it died."""

    def __init__(self, iface: str, callback: Callable[[FrameMeta], None],
                 stop: threading.Event):
        super().__init__(daemon=True)
        self.iface = iface
        self.callback = callback
        self.stop_event = stop
        self.error: Optional[BaseException] = None

    def run(self) -> None:
        try:
            live_capture(self.iface, self.callback, self.stop_event)
        except BaseException as e:  # noqa: BLE001 - reported by the caller
            self.error = e
            self.stop_event.set()


# ---------------------------------------------------------------------------
# Interface helpers (require root; optional convenience)
# ---------------------------------------------------------------------------
def set_monitor(iface: str) -> bool:
    """Try to flip an interface into monitor mode via iproute2 + iw."""
    cmds = [
        ["ip", "link", "set", iface, "down"],
        ["iw", "dev", iface, "set", "type", "monitor"],
        ["ip", "link", "set", iface, "up"],
    ]
    for cmd in cmds:
        try:
            subprocess.run(cmd, check=True, capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return False
    return True


def set_channel(iface: str, channel: int) -> bool:
    try:
        subprocess.run(["iw", "dev", iface, "set", "channel", str(channel)],
                       check=True, capture_output=True, timeout=5)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


class ChannelHopper(threading.Thread):
    """Background thread that walks the interface across channels."""

    def __init__(self, iface: str, channels: Iterable[int], dwell: float = 0.4):
        super().__init__(daemon=True)
        self.iface = iface
        self.channels = list(channels) or [1, 6, 11]
        self.dwell = dwell
        # NB: must not be called `_stop` — that name is a method on
        # threading.Thread and shadowing it breaks join() on Python < 3.13.
        self._halt = threading.Event()
        self.current: Optional[int] = None

    def run(self) -> None:
        idx = 0
        while not self._halt.is_set():
            ch = self.channels[idx % len(self.channels)]
            if set_channel(self.iface, ch):
                self.current = ch
            idx += 1
            self._halt.wait(self.dwell)

    def stop(self) -> None:
        self._halt.set()
