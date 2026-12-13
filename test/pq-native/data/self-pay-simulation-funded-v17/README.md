# Funded VM17 self-pay deployment replays

An isolated devnet at the source revision in `manifest.json` funded three
uninitialized basechain accounts with 5 test TOS each. ConfigParam 8 was 17.
ConfigParam 21 provided 32,000 gas credit and a 2,000,000 paid gas limit.
Each directory contains the anchor, target, policy clock and native acquisition
material for its own account. The full execution configuration and account proof
are authenticated against that target by the replay.

The signed deployments use the matching compiled wallet, initial authority,
zero nonce, a deadline 120 seconds after the recorded clock and one transfer
of 1 test TOS to the basechain address with account ID `12` repeated 32 times.
Each message runs independently against its pre-deployment checkpoint. The
V2 and V3 RESCUE cases use the versioned SLH signing contexts. The manifests
pin the public input bytes and deterministic local estimates. The test also
checks the compute and action outcomes, recipient and amount independently.

Run the registered `self-pay-simulation-embedded` test with CTest after
building `tos-proof-embedded`. The replay requires no network or signing keys.
