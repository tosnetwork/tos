/*
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 */
//! A packet outside a channel is accepted only when its signature verifies under the key of
//! its source, also when it names only the ID of that key with `from_short`. These tests drive
//! real datagrams through a started node's receive path and observe what reaches subscribers
//! and what changes in the state kept about the source.
use super::*;
use std::net::UdpSocket;
use tl_api::AnyBoxedSerialize;
use tokio::sync::mpsc;

struct StartedNode(Arc<AdnlNode>);
impl Drop for StartedNode {
    fn drop(&mut self) {
        self.0.stop.stop();
    }
}

enum Signing<'a> {
    /// Signed by the key the packet names.
    Valid,
    /// Signed by another key.
    By(&'a Arc<dyn KeyOption>),
    /// Correct length, arbitrary bytes.
    Garbage,
    /// No signature at all.
    Unsigned,
}

/// Records custom messages together with the peer they are attributed to.
struct Witness(mpsc::UnboundedSender<(Vec<u8>, Arc<KeyId>)>);

#[async_trait::async_trait]
impl Subscriber for Witness {
    async fn try_consume_custom(&self, data: &[u8], peers: &AdnlPeers) -> Result<bool> {
        let seen = (data.to_vec(), peers.other().clone());
        self.0.send(seen).map_err(|_| error!("witness closed"))?;
        Ok(true)
    }
}

/// What the server keeps about its peer and a packet may change.
#[derive(Clone, Debug, PartialEq)]
struct Kept {
    /// First bytes of the IDs of the channel in use and of the one that waits.
    channels: [Option<[u8; 4]>; 2],
    /// Start date of the peer.
    date: i32,
    /// Numbers of the last packets outside of the urgent and stream parts.
    numbers: [u64; 2],
}

/// Two started nodes that have a channel, and a socket that belongs to neither of them.
struct Talk {
    server: StartedNode,
    client: StartedNode,
    witnessed: mpsc::UnboundedReceiver<(Vec<u8>, Arc<KeyId>)>,
    outside: UdpSocket,
    peers: AdnlPeers,
}

impl Talk {
    async fn node(seed: u8) -> StartedNode {
        let reservation = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = reservation.local_addr().unwrap().port();
        let (_, config) = AdnlNodeConfig::from_ip_address_and_private_keys(
            &format!("127.0.0.1:{port}"),
            vec![([seed; 32], 0)],
        )
        .unwrap();
        let node = AdnlNode::with_config(
            config,
            #[cfg(feature = "dump")]
            None,
        );
        StartedNode(node.await.unwrap())
    }

    async fn new() -> Self {
        let (server, client) = (Self::node(74).await, Self::node(75).await);
        let (tx, witnessed) = mpsc::unbounded_channel();
        server.0.start_over_udp(vec![Arc::new(Witness(tx))]).await.unwrap();
        client.0.start_over_udp(Vec::new()).await.unwrap();
        let (local, remote) = (client.0.key_by_tag(0).unwrap(), server.0.key_by_tag(0).unwrap());
        client.0.add_peer(local.id(), server.0.ip_address_adnl(), None, &remote).unwrap().unwrap();
        let peers = AdnlPeers::with_keys(local.id().clone(), remote.id().clone());
        let outside = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut talk = Self { server, client, witnessed, outside, peers };
        for _ in 0..50 {
            assert!(talk.ask().await);
            if talk.kept().channels[0].is_some() {
                break;
            }
        }
        assert!(talk.kept().channels[0].is_some(), "the nodes must talk over a channel");
        talk.quiet().await;
        talk
    }

    async fn ask(&self) -> bool {
        let query = TaggedTlObject {
            object: tl_api::tos::rpc::adnl::Ping { value: 7 }.into_tl_object(),
            #[cfg(feature = "telemetry")]
            tag: 0,
        };
        self.client.0.query(&query, &self.peers, Some(1000)).await.unwrap().is_some()
    }

    fn with_peer<T>(&self, get: impl FnOnce(&Peers, &Peer) -> T) -> T {
        let peers = self.server.0.peers(self.peers.other()).unwrap();
        let peer = peers.map_of.get(self.peers.local()).unwrap();
        get(&peers, peer.val())
    }

    fn kept(&self) -> Kept {
        self.with_peer(|peers, peer| {
            let channels = [&peers.channels_send, &peers.channels_wait].map(|map| {
                let found = map.get(self.peers.local())?;
                let id = &found.val().recv.normal.id;
                Some([id[0], id[1], id[2], id[3]])
            });
            let method = AdnlSendMethodDetailed::FastNormal;
            Kept {
                channels,
                date: peer.send_state.reinit_date(),
                numbers: [peer.send_state.seqno(&method), peer.recv_state.seqno(&method)],
            }
        })
    }

    /// Wait until the packets under way are processed, and forget what they have brought.
    async fn quiet(&mut self) {
        tokio::time::sleep(Duration::from_millis(300)).await;
        while self.witnessed.try_recv().is_ok() {}
    }

    /// The dates in a packet that the client itself would send now.
    fn dates(&self) -> Option<(i32, i32)> {
        Some((self.kept().date, self.with_peer(|_, peer| peer.recv_state.reinit_date())))
    }

    /// Send a packet that names the client only by its ID, and return what it has brought to
    /// the subscriber of the server.
    async fn send(
        &mut self,
        messages: Vec<AdnlMessage>,
        dates: Option<(i32, i32)>,
        seqno: Option<i64>,
        signing: Signing<'_>,
    ) -> Vec<Vec<u8>> {
        let source = self.client.0.key_by_tag(0).unwrap();
        let mut pkt = AdnlPacketContents {
            rand1: AdnlNode::gen_rand().into(),
            from_short: Some(AdnlIdShort { id: UInt256::with_array(*source.id().data()) }),
            messages: (!messages.is_empty()).then(|| messages.into()),
            seqno,
            reinit_date: dates.map(|(own, _)| own),
            dst_reinit_date: dates.map(|(_, other)| other),
            rand2: AdnlNode::gen_rand().into(),
            ..Default::default()
        };
        let to_sign = serialize_boxed(&pkt.clone().into_boxed()).unwrap();
        pkt.signature = match signing {
            Signing::Valid => Some(source.sign(&to_sign).unwrap()),
            Signing::By(other) => Some(other.sign(&to_sign).unwrap()),
            Signing::Garbage => Some(vec![0x5a; 64].into()),
            Signing::Unsigned => None,
        };
        let mut data = serialize_boxed(&pkt.into_boxed()).unwrap();
        let ephemeral = Ed25519KeyOption::generate().unwrap();
        let receiver = self.server.0.key_by_tag(0).unwrap();
        AdnlHandshake::build_packet(&mut data, &ephemeral, &receiver, None).unwrap();
        let to = self.server.0.ip_address_adnl().to_string();
        self.outside.send_to(&data, to).unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut brought = Vec::new();
        while let Ok((data, peer)) = self.witnessed.try_recv() {
            assert_eq!(&peer, self.peers.local());
            brought.push(data);
        }
        brought
    }

    async fn answered(&self) -> usize {
        let mut answered = 0;
        for _ in 0..6 {
            answered += usize::from(self.ask().await);
        }
        answered
    }
}

fn custom(data: &[u8]) -> AdnlMessage {
    AdnlCustomMessage { data: data.to_vec().into() }.into_boxed()
}

fn new_channel(seed: u8) -> AdnlMessage {
    let key = Ed25519KeyOption::from_private_key(&[seed; 32]).unwrap();
    let key = UInt256::with_array(key.pub_key().unwrap().try_into().unwrap());
    CreateChannel { key, date: Version::get() + 5 }.into_boxed()
}

/// Every kind of packet that names the client but is not signed by it leaves the server as it
/// was, and the nodes go on talking.
async fn is_refused(signing: impl Fn() -> Signing<'static>) {
    let mut talk = Talk::new().await;
    let dates = talk.dates();
    let newer = dates.map(|(own, _)| (own + 1, 0));
    let mut wrong = Vec::new();
    for (name, messages, dates, seqno) in [
        ("messages", vec![custom(b"m")], dates, None),
        ("messages without dates", vec![custom(b"m")], None, None),
        ("nothing but a number", Vec::new(), dates, Some(1_000_000)),
        ("new channel", vec![new_channel(76)], dates, None),
        ("newer start", Vec::new(), newer, None),
        ("newer start and new channel", vec![new_channel(77), custom(b"m")], newer, Some(1)),
    ] {
        talk.quiet().await;
        let before = talk.kept();
        let brought = talk.send(messages, dates, seqno, signing()).await;
        let after = talk.kept();
        let answered = talk.answered().await;
        if !brought.is_empty() || after != before || answered != 6 {
            wrong.push(format!(
                "{name}: brought {brought:?}, answered {answered} of 6\n  {before:?}\n  {after:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "accepted packets:\n{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_packet_from_a_known_id_without_a_signature_is_refused() {
    is_refused(|| Signing::Unsigned).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_packet_from_a_known_id_with_a_wrong_signature_is_refused() {
    is_refused(|| Signing::Garbage).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_packet_from_a_known_id_signed_by_another_key_is_refused() {
    let other: Arc<dyn KeyOption> = Ed25519KeyOption::from_private_key(&[78; 32]).unwrap();
    let other: &'static Arc<dyn KeyOption> = Box::leak(Box::new(other));
    is_refused(|| Signing::By(other)).await
}

/// The same packets are processed when the peer has signed them, so the refusals above come
/// from the signature.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_packet_from_a_known_id_signed_by_it_is_processed() {
    let mut talk = Talk::new().await;
    let dates = talk.dates();
    for dates in [dates, None] {
        talk.quiet().await;
        let before = talk.kept();
        let brought = talk.send(vec![custom(b"m")], dates, None, Signing::Valid).await;
        assert_eq!(brought, [b"m".to_vec()]);
        let after = talk.kept();
        assert_eq!((after.channels, after.date), (before.channels, before.date));
        assert_eq!(talk.answered().await, 6);
    }

    talk.quiet().await;
    let before = talk.kept();
    let newer = dates.map(|(own, _)| (own + 1, 0));
    talk.send(vec![new_channel(79)], newer, Some(1), Signing::Valid).await;
    let after = talk.kept();
    assert_eq!(after.date, before.date + 1);
    assert!(after.channels[1].is_some_and(|new| Some(new) != before.channels[0]));
}
