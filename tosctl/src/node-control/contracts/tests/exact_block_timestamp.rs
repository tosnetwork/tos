/*
 * Copyright (C) 2025-2026 TOS Blockchain Teams.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! The generation time of an exact block is accepted only from a header that
//! names that block: the same coordinate can be another block on another
//! endpoint, or later on the same one.
mod served;

use std::sync::Arc;

use chain_rpc_client::v2::client_json_rpc::ClientJsonRpc;
use chain_rpc_client::v2::data_models::BlockIdExt;
use contracts::ChainProvider;
use contracts::chain_provider::DefaultChainProvider;
use served::{Reply, ServedNode, block_json};

fn requested(root_byte: u8) -> BlockIdExt {
    BlockIdExt {
        r#type: "tos.blockIdExt".to_owned(),
        workchain: -1,
        shard: i64::MIN,
        seqno: 7,
        root_hash: vec![root_byte; 32],
        file_hash: vec![0x22; 32],
    }
}

async fn provider_answering_header_of_block_7() -> (ServedNode, DefaultChainProvider) {
    let node = ServedNode::start(|method, _params| match method {
        "getBlockHeader" => Reply::ok(serde_json::json!({
            "@type": "tos.blocks.header",
            "id": block_json(7),
            "gen_utime": 1_700_000_007u32,
        })),
        _ => Reply::raw(500, "unexpected method"),
    })
    .await;
    let client = ClientJsonRpc::connect(node.url.clone(), None).expect("client");
    (node, DefaultChainProvider::new(Arc::new(client)))
}

#[tokio::test]
async fn the_time_of_the_block_asked_for_is_returned() {
    let (_node, provider) = provider_answering_header_of_block_7().await;
    // `block_json` names root hash 0x11..: the block asked for.
    let time = provider.get_exact_block_timestamp(&requested(0x11)).await.expect("same block");
    assert_eq!(time, 1_700_000_007);
}

#[tokio::test]
async fn a_header_for_another_block_at_the_coordinate_is_refused() {
    let (node, provider) = provider_answering_header_of_block_7().await;
    let error = provider
        .get_exact_block_timestamp(&requested(0x33))
        .await
        .expect_err("another block at the same coordinate");
    assert!(error.to_string().contains("different block"), "{error:#}");
    assert_eq!(node.calls(), vec!["getBlockHeader".to_owned()]);
}
