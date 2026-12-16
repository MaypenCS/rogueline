#!/usr/bin/env python3
"""Write the synthetic demo capture to a .pcap file (nothing is transmitted).

Replay it with:  rogueline replay sample.pcap -c sample-config.yaml
Or skip the file entirely with:  rogueline demo
"""

import sys

from rogueline.demo import write_pcap

if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "sample.pcap"
    n = write_pcap(out)
    print(f"wrote {n} frames to {out}")
