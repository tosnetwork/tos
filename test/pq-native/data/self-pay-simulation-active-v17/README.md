# Active VM17 self-pay replays

A second isolated VM17 devnet with basechain gas credit 32,000 deployed V1,
V2 and V3 using PRIMARY payments. The recipient received 1 test TOS per
deployment. The capture then acquired the deployed account proof and complete
execution configuration at each recorded target. Each follow-up message omits
StateInit, forcing execution to select code from the authenticated account.

PRIMARY uses nonce 1 and RESCUE uses nonce 0. The five follow-up messages
independently request a further 1 test TOS transfer to the same recipient.
The manifest contains the public input checksums and deterministic local
estimates. The embedded ABI suite verifies each inbound hash, compute and
action success, output, fee, balance and poststate. It also tests a changed
signature against each otherwise identical message and proof.
