# Third-Party Notices

This repository is licensed under the **GNU General Public License v3.0**. It bundles third-party components under their own licenses; the upstream license files remain in their respective directories.

This notice covers dependencies used by the current native build surface.

## Foundational Acknowledgments

TOS is derived from TON-family open-source blockchain work originally developed by Telegram and subsequent ecosystem contributors.

## Bundled Dependencies

| Path | Project | License |
|---|---|---|
| `third-party/abseil-cpp/` | Abseil C++ Common Libraries | Apache-2.0 |
| `third-party/blst/` | blst | Apache-2.0 |
| `third-party/lz4/` | LZ4 compression | BSD-2 / GPL-2, per-file |
| `third-party/ngtcp2/` | ngtcp2 | MIT |
| `third-party/openssl/` | OpenSSL | Apache-2.0 |
| `third-party/rocksdb/` | RocksDB | Apache-2.0 / GPL-2, per-file |
| `third-party/secp256k1/` | libsecp256k1 | MIT |
| `third-party/sodium/` | libsodium | ISC |
| `third-party/wingetopt/` | wingetopt | BSD-3 |

## Libraries linked into the release binaries

The release binaries also carry code from a system library that is not in
`third-party/`:

| Library | Version | License | How the release carries it |
|---|---|---|---|
| GNU Scientific Library (GSL) | 2.7.1 (Ubuntu 24.04 package `libgsl-dev` 2.7.1+dfsg-6ubuntu2) | GPL-3.0-or-later | AppImages bundle `libgsl.so.27` and `libgslcblas.so.0`. Native builds of `validator-engine`, `tos-rpc` and `tos-wallet-index` select static GSL if needed (`TOS_STATIC_GSL=ON`). The validator no longer uses the RLDP2 loss estimator. |

The corresponding source of that GSL build is published with every release as
the asset `gsl-2.7.1-source.tar`. It holds the Ubuntu source package the
binaries were built against (`gsl_2.7.1+dfsg-6ubuntu2.dsc`,
`gsl_2.7.1+dfsg.orig.tar.gz` and `gsl_2.7.1+dfsg-6ubuntu2.debian.tar.xz`),
whose SHA-256 digests the node-binaries workflow checks before packing them.

## License Compatibility

This work is distributed under GPL-3.0. Third-party components retain their original licenses, and their license texts are included in-tree.
