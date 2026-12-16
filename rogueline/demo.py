"""Synthetic 802.11 traffic for the offline demo and the tests.

All MAC addresses are locally-administered values (02:...). Nothing here is
ever transmitted: frames are only built in memory or written to a .pcap file.
The scenario contains, in order:

  * a legitimate WPA2 AP beaconing "HomeNet"
  * an OPEN evil twin beaconing the same "HomeNet" from a different BSSID
  * a deauthentication flood aimed at the legit AP's clients
  * a karma/MANA responder answering many different probe requests
"""

from __future__ import annotations

LEGIT_BSSID = "02:00:00:aa:aa:01"
TWIN_BSSID = "02:00:00:bb:bb:02"
KARMA_BSSID = "02:00:00:cc:cc:03"
CLIENT = "02:00:00:12:34:56"
BROADCAST = "ff:ff:ff:ff:ff:ff"
SSID = "HomeNet"

# Matches sample-config.yaml, so `rogueline demo` needs no files at all.
DEMO_CONFIG = {
    "protected_networks": [
        {"ssid": SSID, "bssid": LEGIT_BSSID, "security": "WPA2"},
    ],
    "detection": {
        "deauth": {"window_seconds": 10, "flood_threshold": 20},
        "evil_twin": {"enabled": True},
        "karma": {"enabled": True, "distinct_ssid_threshold": 8, "window_seconds": 30},
    },
    "alerting": {"log_file": None, "desktop_notify": False, "webhook_url": "",
                 "cooldown_seconds": 60},
}


def build_packets(t0: float = 1_700_000_000.0):
    """Return the demo scenario as a list of scapy packets with timestamps."""
    from scapy.all import (  # type: ignore
        AKMSuite,
        Dot11,
        Dot11Beacon,
        Dot11Deauth,
        Dot11Elt,
        Dot11EltRSN,
        Dot11ProbeResp,
        RadioTap,
        RSNCipherSuite,
    )

    def _rsn():
        return Dot11EltRSN(
            group_cipher_suite=RSNCipherSuite(cipher=0x4),      # CCMP
            pairwise_cipher_suites=[RSNCipherSuite(cipher=0x4)],
            akm_suites=[AKMSuite(suite=0x2)],                   # PSK => WPA2
        )

    def beacon(bssid, ssid, channel, secure, t):
        pkt = (
            RadioTap()
            / Dot11(type=0, subtype=8, addr1=BROADCAST, addr2=bssid, addr3=bssid)
            / Dot11Beacon(cap="ESS+privacy" if secure else "ESS")
            / Dot11Elt(ID=0, info=ssid.encode())
            / Dot11Elt(ID=3, info=bytes([channel]))
        )
        if secure:
            pkt = pkt / _rsn()
        pkt.time = t
        return pkt

    def deauth(bssid, target, t):
        pkt = (
            RadioTap()
            / Dot11(type=0, subtype=12, addr1=target, addr2=bssid, addr3=bssid)
            / Dot11Deauth(reason=7)
        )
        pkt.time = t
        return pkt

    def probe_resp(bssid, ssid, t):
        pkt = (
            RadioTap()
            / Dot11(type=0, subtype=5, addr1=CLIENT, addr2=bssid, addr3=bssid)
            / Dot11ProbeResp(cap="ESS")
            / Dot11Elt(ID=0, info=ssid.encode())
            / Dot11Elt(ID=3, info=bytes([6]))
        )
        pkt.time = t
        return pkt

    pkts = []
    t = t0
    for i in range(5):                       # legit AP
        pkts.append(beacon(LEGIT_BSSID, SSID, 6, True, t + i * 0.1))
    for i in range(5):                       # evil twin, OPEN
        pkts.append(beacon(TWIN_BSSID, SSID, 6, False, t + 1 + i * 0.1))
    for i in range(30):                      # deauth flood
        pkts.append(deauth(LEGIT_BSSID, CLIENT, t + 2 + i * 0.1))
    for i in range(12):                      # karma responder
        pkts.append(probe_resp(KARMA_BSSID, f"CoffeeShop-{i}", t + 6 + i * 0.1))
    return pkts


def write_pcap(path: str) -> int:
    from scapy.all import wrpcap  # type: ignore

    pkts = build_packets()
    wrpcap(path, pkts)
    return len(pkts)
