// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The endpoints of the configuration and the network they serve, over real connections.
use super::{super::live::LiveChain, Desk, RegistryChain, Signed};
use chain_block::{
    BuilderData, ExternalInboundMessageHeader, IBitstring, Message, MsgAddressExt, Serializable,
    base64_encode, write_boc,
};
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

/// An endpoint that knows its network, or answers nothing useful, and what it was asked.
#[derive(Clone)]
struct Endpoint {
    url: String,
    network: Arc<Mutex<Option<i32>>>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Endpoint {
    async fn new(network: Option<i32>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/jsonRPC", listener.local_addr().unwrap());
        let endpoint = Self { url, network: Arc::new(Mutex::new(network)), asked: Arc::default() };
        let served = endpoint.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                served.answer(socket).await;
            }
        });
        endpoint
    }

    async fn answer(&self, socket: TcpStream) {
        let mut socket = BufReader::new(socket);
        let mut length = 0;
        loop {
            let mut line = String::new();
            if socket.read_line(&mut line).await.unwrap() == 0 {
                return;
            }
            let line = line.trim().to_ascii_lowercase();
            if let Some(value) = line.strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
            if line.is_empty() {
                break;
            }
        }
        let mut body = vec![0; length];
        socket.read_exact(&mut body).await.unwrap();
        let query: serde_json::Value = serde_json::from_slice(&body).unwrap();
        self.asked.lock().unwrap().push(query["method"].as_str().unwrap().to_owned());
        let network = *self.network.lock().unwrap();
        let (status, answer) = match network {
            None => ("503 Service Unavailable", String::new()),
            Some(network) => {
                let mut parameter = BuilderData::new();
                parameter.append_i32(network).unwrap();
                let bytes = base64_encode(write_boc(&parameter.into_cell().unwrap()).unwrap());
                let result = serde_json::json!({"config": {"bytes": bytes}});
                let answer =
                    serde_json::json!({"jsonrpc": "2.0", "id": query["id"], "result": result});
                ("200 OK", answer.to_string())
            }
        };
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n",
            answer.len()
        );
        socket.write_all(head.as_bytes()).await.unwrap();
        socket.write_all(answer.as_bytes()).await.unwrap();
        socket.shutdown().await.unwrap();
    }

    fn asked(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

async fn open(endpoints: &[&Endpoint]) -> anyhow::Result<LiveChain> {
    let desk = Desk::new();
    let urls = endpoints.iter().map(|endpoint| &endpoint.url).collect::<Vec<_>>();
    let config = serde_json::json!({"nodes": {}, "http": {}, "chain_rpc": {"urls": urls}});
    secrets_vault::private_file::write_private_atomic(&desk.config, config.to_string().as_bytes())
        .unwrap();
    LiveChain::open(&desk.config).await
}

/// One answer about the network from elsewhere would choose the record of another network, while
/// the message goes to this one.
#[tokio::test]
async fn endpoints_of_two_networks_stop_the_command() {
    let (here, there) = (Endpoint::new(Some(-7)).await, Endpoint::new(Some(-8)).await);
    let silent = Endpoint::new(None).await;
    for order in [[&there, &here, &silent], [&here, &there, &silent], [&silent, &here, &there]] {
        let error = open(&order).await.err().expect("two networks").to_string();
        for (endpoint, network) in [(&here, "-7"), (&there, "-8")] {
            let origin = endpoint.url.trim_end_matches("/jsonRPC");
            assert!(error.contains(origin) && error.contains(network), "{error}");
        }
    }
    let same = Endpoint::new(Some(-7)).await;
    assert_eq!(open(&[&here, &same]).await.unwrap().network_id().await.unwrap(), -7);
}

/// What did not say its network at the start gets neither a question nor the message later.
#[tokio::test]
async fn an_endpoint_that_was_silent_does_not_come_back() {
    let (silent, here) = (Endpoint::new(None).await, Endpoint::new(Some(-7)).await);
    let chain = open(&[&silent, &here]).await.unwrap();
    *silent.network.lock().unwrap() = Some(-8);
    let asked = silent.asked();
    let header = ExternalInboundMessageHeader::new(
        MsgAddressExt::AddrNone,
        super::masterchain(super::WALLET),
    );
    let message = Message::with_ext_in_header(header).serialize().unwrap();
    let signed = Signed { boc: write_boc(&message).unwrap(), hash: [0; 32] };
    for _ in 0..4 {
        assert_eq!(chain.network_id().await.unwrap(), -7);
        // No parameter 46 is in the answers of this test. Only where the question goes counts.
        assert!(chain.named_registry().await.is_err());
    }
    chain.send(&signed).await.unwrap();
    assert_eq!(silent.asked(), asked);
    assert!(here.asked.lock().unwrap().iter().any(|method| method.starts_with("sendBoc")));

    let error = open(&[&Endpoint::new(None).await]).await.err().expect("no network").to_string();
    assert!(error.contains("no endpoint"), "{error}");
}
