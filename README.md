# RogueLine

**Defensive wireless intrusion detection.** RogueLine passively watches the
802.11 management traffic around you and raises an alert the moment something
attacks a network you own — a deauthentication flood, an evil-twin access
point, a security downgrade, or a karma/MANA probe responder.

It is a **blue-team** tool. RogueLine only ever *receives*. It never transmits,
injects, deauthenticates, associates, or cracks anything. Point it at your own
airspace and it tells you when someone else is misbehaving.

```
  ___                        _     _
 | _ \___  __ _ _  _ ___ ___| |   (_)_ _  ___
 |   / _ \/ _` | || / -_)___| |__ | | ' \/ -_)
 |_|_\___/\__, |\_,_\___|   |____||_|_||_\___|
          |___/   wireless intrusion detection (defensive)
```

<!-- Demo GIF goes here once recorded: ![RogueLine demo](docs/demo.gif) -->

---

## What it detects

| Detection | What it means |
|---|---|
| **Deauth flood** | A burst of deauthentication/disassociation frames aimed at an access point — the classic "knock everyone off the Wi-Fi" attack, and the setup step for handshake capture and evil-twin herding. |
| **Evil twin** | Your SSID being beaconed by a BSSID that isn't one of your access points — an impostor trying to get your devices to connect to it. |
| **Security downgrade** | Your SSID (or a clone) advertising weaker security than you expect — e.g. your WPA2 network suddenly showing up as OPEN. |
| **Karma / MANA** | A single AP answering probe requests for many different network names — a rogue AP trying to be whatever a device is looking for. |

Every alert is shown live, written to a JSONL log, and can optionally fire a
desktop notification or POST to a webhook.

---

## Authorized use only

Run RogueLine only on networks you own or have explicit permission to monitor.
It is passive and receive-only, but putting a card into monitor mode and
observing nearby traffic may be regulated where you live. You are responsible
for using it lawfully.

---

## Install

Requires Python 3.10+.

```bash
git clone https://github.com/MaypenCS/rogueline.git
cd rogueline
python3 -m venv .venv
.venv/bin/pip install .
```

Or install a release wheel from the
[Releases](https://github.com/MaypenCS/rogueline/releases) page and check it
against `SHA256SUMS.txt`:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
pip install rogueline-0.1.0-py3-none-any.whl
```

**Live monitoring** needs Linux and a wireless adapter that supports
**monitor mode** (e.g. Atheros AR9271, Realtek RTL8812AU, or MediaTek
MT7612U chipsets). The offline demo and pcap replay work on Linux, macOS and
Windows with no adapter at all.

---

## Quick start

### 1. See it work with no hardware

```bash
rogueline demo
```

This plays a built-in attack scenario through the live dashboard — a fake
copy of a network, a security downgrade, a deauth flood and a karma
responder — so you can watch all four detections fire. Add `--plain` for
text output.

To replay a capture file instead:

```bash
python tools/make_sample_pcap.py sample.pcap
rogueline replay sample.pcap -c sample-config.yaml
```

On **Windows** (PowerShell), the demo runs the same way:

```powershell
py -m venv .venv
.venv\Scripts\python -m pip install .
.venv\Scripts\rogueline demo
```

Use Windows Terminal so the colours and box lines draw properly. A
`No libpcap provider available` warning from scapy is harmless for the demo.

### 2. Learn your own network (Linux)

Put your adapter in monitor mode, sit near your router, and let RogueLine
record a baseline:

```bash
sudo airmon-ng start wlan0            # creates wlan0mon
sudo .venv/bin/rogueline learn -i wlan0mon --seconds 60 -o config.yaml
```

Open `config.yaml`, trim it to the networks you actually own, and confirm the
`security:` values look right.

### 3. Monitor live (Linux)

```bash
sudo .venv/bin/rogueline monitor -i wlan0mon -c config.yaml
```

Add `--hop` to sweep channels (`--channels 1 6 11 36 40 44 48` to choose
which), or `--no-dashboard` for plain log-style output that's easy to pipe.
Pass `--set-monitor` to let RogueLine flip the interface into monitor mode for
you instead of running `airmon-ng` first.

If the interface name is wrong or you forgot `sudo`, RogueLine stops with one
clear line telling you so, rather than sitting on an empty dashboard.

> Tip: for *detection* you usually want to **stay on your router's channel**
> rather than hop — you can't catch a deauth flood on channel 6 while you're
> parked on channel 44. Hop to survey, fix the channel to defend.

---

## Configuration

See `config.example.yaml`. The important part is `protected_networks` — the
networks RogueLine treats as yours:

```yaml
protected_networks:
  - ssid: "YourHomeSSID"
    bssid: "aa:bb:cc:dd:ee:ff"   # optional, but makes evil-twin detection exact
    security: "WPA2"             # OPEN | WEP | WPA | WPA2 | WPA3
```

Thresholds (`flood_threshold`, `distinct_ssid_threshold`, windows, and the
alert `cooldown_seconds`) are all tunable under `detection:` and `alerting:`.

---

## Alert log format

Each alert is one JSON object per line in the log file:

```json
{"ts":1700000002.0,"severity":"critical","atype":"deauth_flood","title":"Deauthentication flood","detail":"...","key":"deauth|02:00:00:aa:aa:01","extra":{"bssid":"02:00:00:aa:aa:01","frames":20,"window_s":10.0}}
```

Easy to tail, grep, or ship into a SIEM.

---

## Notes on false positives

Wireless is noisy and easy to spoof, so treat alerts as leads, not verdicts:

- **Mesh systems, extenders, and band-steering** legitimately beacon one SSID
  from several BSSIDs. Add all of their MACs to `protected_networks` so they
  aren't flagged as twins.
- A handful of deauths is normal network housekeeping; a *flood* is the signal.
  Tune `flood_threshold` to your environment. In v0.1 a flood against *any*
  nearby access point raises an alert, not only yours.
- Network names must match exactly in v0.1, so a look-alike such as
  `homenet` or `HomeNet ` (trailing space) is not flagged yet.
- A confident deauth/evil-twin alert is a cue to investigate physically —
  locate the source, check your router, rotate credentials if a downgrade or
  twin is real.

---

## How it's built

- `rogueline/engine.py` — pure-Python detection engine and airspace state (no
  scapy dependency, so it's testable and replayable offline).
- `rogueline/sniffer.py` — scapy capture, 802.11 parsing, channel hopping, and
  pcap replay. The only module that touches the radio, and it only listens.
- `rogueline/alerts.py` — alert model + dispatcher (cooldown, JSONL, desktop,
  webhook).
- `rogueline/dashboard.py` — live `rich` terminal dashboard.
- `rogueline/demo.py` — the synthetic attack scenario used by `rogueline demo`
  and the tests.
- `rogueline/cli.py` — `monitor`, `replay`, `demo` and `learn` commands.

Run the tests with:

```bash
pip install ".[test]"
pytest tests
```

---

Part of the **Maypen Cybersecurity** toolkit · [maypencs.net](https://maypencs.net) · @MaypenCS.
MIT licensed — see `LICENSE`.
