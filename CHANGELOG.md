# Changelog

## v0.1.0 — first release

RogueLine is a receive-only wireless intrusion detection tool from Maypen
Cybersecurity. It never transmits.

**Detections**
- Deauthentication / disassociation floods
- Evil-twin access points copying your network name
- Security downgrades (your network suddenly advertising weaker security)
- Karma / MANA responders answering probes for many network names

**Modes**
- `rogueline demo` — built-in attack scenario on the live dashboard, no hardware, works on Windows/macOS/Linux
- `rogueline replay` — run against a `.pcap` / `.pcapng` capture
- `rogueline learn` — record a baseline config near your own router (Linux, monitor mode)
- `rogueline monitor` — live dashboard with optional channel hopping, JSONL log, desktop and webhook alerts (Linux, monitor mode)

**Known limits**
- A deauth flood against any nearby access point alerts, not only yours.
- Network names must match exactly; look-alike names are not flagged yet.
- Live capture needs Linux and an adapter that supports monitor mode.

**Verify your download**
Compare the files against `SHA256SUMS.txt` on this release:
`sha256sum -c SHA256SUMS.txt --ignore-missing`
