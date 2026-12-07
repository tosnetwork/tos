//! Build an independently rooted archive checkpoint catalog for offline recovery.
use anyhow::{Context, Result, ensure};
use service::indexer::{seal_checkpoints, store::BlockFullId};
use std::path::Path;

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [archive, output, floor, height, root, file] = args.as_slice() else {
        anyhow::bail!(
            "usage: indexer-archive-seal ARCHIVE_DB NEW_CHECKPOINT_DB FLOOR TRUSTED_HEIGHT ROOT_HEX FILE_HEX"
        );
    };
    for hash in [root, file] {
        ensure!(hex::decode(hash)?.len() == 32, "expected a 32-byte hash");
    }
    let anchor = BlockFullId {
        workchain: -1,
        shard: i64::MIN,
        seqno: height.parse().context("trusted height")?,
        root_hash: root.to_ascii_lowercase(),
        file_hash: file.to_ascii_lowercase(),
    };
    seal_checkpoints(Path::new(archive), Path::new(output), floor.parse().context("floor")?, anchor)
}
