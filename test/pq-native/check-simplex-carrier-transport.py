#!/usr/bin/env python3
"""Check that the private consensus overlay installs the direct Simplex peer allowance."""

import re
import sys
from pathlib import Path


def source(path: Path) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/|\s+", "", path.read_text(), flags=re.DOTALL)


root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
consensus = source(root / "validator/consensus/private-overlay.cpp")
overlay = source(root / "overlay/overlay.cpp")
if "options.min_peer_mtu_=simplex::simplex_carrier_peer_mtu_bytes;" not in consensus:
    sys.exit("The private consensus overlay must request the Simplex peer allowance")
if "max_broadcast_size_wide>=simplex::simplex_carrier_peer_mtu_bytes" in consensus:
    sys.exit("The private consensus overlay must start below the Simplex broadcast threshold")
if "mtu=opts_.peer_mtu_for_broadcast_limit(rules_.max_broadcast_size());" not in overlay:
    sys.exit("The overlay must pass the computed peer allowance to the transport")
