//! Peers that register over a TCP or WebSocket connection instead of UDP, as the client does with
//! "Use WebSocket" or "Disable UDP". The connection a peer registers on stays open: the server's
//! messages to that peer go down it, and heartbeats on it keep the peer online.

use super::*;
use std::sync::atomic::AtomicU64;

// The client echoes every empty frame, and each echo renews last_reg_time. Both REG_TIMEOUT and
// the read timeout of the connection loop are 30 s.
const HEARTBEAT: Duration = Duration::from_secs(10);
// The client reconnects after 1.5 × this without a frame from the server.
const KEEP_ALIVE_SECS: i32 = 30;

static NEXT_CONN: AtomicU64 = AtomicU64::new(1);
static PEERS: Lazy<Mutex<HashMap<String, PeerConn>>> = Lazy::new(Default::default);

#[derive(Clone)]
pub(super) struct PeerConn {
    conn: u64,
    id: String,
    tx: mpsc::UnboundedSender<Bytes>,
}

impl PeerConn {
    pub(super) fn send(&self, bytes: Bytes) {
        self.tx.send(bytes).ok();
    }

    /// Stops routing to this connection, unless a newer one has taken the id over.
    pub(super) async fn detach(&self) {
        let mut peers = PEERS.lock().await;
        if peers.get(&self.id).map(|p| p.conn) == Some(self.conn) {
            peers.remove(&self.id);
        }
    }
}

impl RendezvousServer {
    /// Returns whether to keep the connection open.
    pub(super) async fn handle_tcp_register_pk(
        &mut self,
        rk: RegisterPk,
        sink: &mut Option<Sink>,
        addr: SocketAddr,
    ) -> bool {
        let id = rk.id.clone();
        let Some(res) = self.register_pk(rk, addr).await else {
            return false;
        };
        let ok = res == register_pk_response::Result::OK;
        if ok {
            // register_pk only renews these when the key or IP changed; over UDP a RegisterPeer follows.
            if let Some(peer) = self.pm.get_in_memory(&id).await {
                let mut peer = peer.write().await;
                peer.socket_addr = addr;
                peer.last_reg_time = Instant::now();
            }
            attach(sink, id).await;
        }
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_register_pk_response(RegisterPkResponse {
            result: res.into(),
            keep_alive: if ok { KEEP_ALIVE_SECS } else { 0 },
            ..Default::default()
        });
        Self::send_to_sink(sink, msg_out).await;
        true
    }

    /// An empty frame is the client's echo of a heartbeat. Returns whether to keep the connection open.
    pub(super) async fn handle_tcp_heartbeat(&self, sink: &Option<Sink>) -> bool {
        let Some(Sink::Peer(conn)) = sink else {
            return false;
        };
        if let Some(peer) = self.pm.get_in_memory(&conn.id).await {
            peer.write().await.last_reg_time = Instant::now();
        }
        true
    }

    /// Sends to the peer's open connection if it registered on one, otherwise over UDP to `addr`.
    pub(super) async fn send_to_peer(
        &self,
        id: &str,
        msg: RendezvousMessage,
        addr: SocketAddr,
    ) -> ResultType<()> {
        {
            let mut peers = PEERS.lock().await;
            if let Some(conn) = peers.get(id) {
                if conn.tx.send(Bytes::from(msg.write_to_bytes()?)).is_ok() {
                    return Ok(());
                }
                peers.remove(id);
            }
        }
        self.tx.send(Data::Msg(msg.into(), addr))?;
        Ok(())
    }
}

/// Hands the connection's write half to a writer task and routes the peer's messages to it.
async fn attach(sink: &mut Option<Sink>, id: String) {
    let conn = match sink.take() {
        Some(Sink::Peer(mut conn)) => {
            // Re-registered under a new id, as the client does after UUID_MISMATCH.
            if conn.id != id {
                conn.detach().await;
                conn.id = id;
            }
            conn
        }
        Some(raw) => {
            let (tx, rx) = mpsc::unbounded_channel();
            tokio::spawn(write_loop(raw, rx));
            PeerConn {
                conn: NEXT_CONN.fetch_add(1, Ordering::Relaxed),
                id,
                tx,
            }
        }
        None => return,
    };
    PEERS.lock().await.insert(conn.id.clone(), conn.clone());
    *sink = Some(Sink::Peer(conn));
}

/// Ends when every sender is gone or a write fails.
async fn write_loop(mut sink: Sink, mut rx: mpsc::UnboundedReceiver<Bytes>) {
    let mut heartbeat = interval(HEARTBEAT);
    heartbeat.tick().await;
    loop {
        let bytes = tokio::select! {
            bytes = rx.recv() => match bytes {
                Some(bytes) => bytes,
                None => break,
            },
            _ = heartbeat.tick() => Bytes::new(),
        };
        let sent = match &mut sink {
            Sink::TcpStream(s) => s.send(bytes).await.is_ok(),
            Sink::Ws(s) => s.send(tungstenite::Message::Binary(bytes)).await.is_ok(),
            Sink::Peer(_) => false,
        };
        if !sent {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(conn: u64, id: &str) -> (PeerConn, mpsc::UnboundedReceiver<Bytes>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let id = id.to_owned();
        (PeerConn { conn, id, tx }, rx)
    }

    #[hbb_common::tokio::test]
    async fn detach_keeps_a_newer_connection_for_the_same_id() {
        let (old, _old_rx) = conn(u64::MAX - 1, "tcp-peer-test-a");
        let (new, _new_rx) = conn(u64::MAX, "tcp-peer-test-a");
        PEERS.lock().await.insert(new.id.clone(), new.clone());
        old.detach().await;
        assert_eq!(PEERS.lock().await.get("tcp-peer-test-a").map(|p| p.conn), Some(new.conn));
        new.detach().await;
        assert!(PEERS.lock().await.get("tcp-peer-test-a").is_none());
    }

    #[hbb_common::tokio::test]
    async fn attach_moves_the_route_when_the_id_changes() {
        let (first, mut rx) = conn(u64::MAX - 2, "tcp-peer-test-b");
        PEERS.lock().await.insert(first.id.clone(), first.clone());
        let mut sink = Some(Sink::Peer(first));
        attach(&mut sink, "tcp-peer-test-c".to_owned()).await;
        {
            let peers = PEERS.lock().await;
            assert!(peers.get("tcp-peer-test-b").is_none());
            peers["tcp-peer-test-c"].send(Bytes::from_static(b"x"));
        }
        assert_eq!(rx.recv().await.as_deref(), Some(&b"x"[..]));
        if let Some(Sink::Peer(conn)) = &sink {
            conn.detach().await;
        }
    }
}
