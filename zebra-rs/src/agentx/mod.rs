//! Read-only AgentX subagent for one subtree in a single SNMP context.
mod wire;
use rand::RngExt;
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncWriteExt,
    net::UnixStream,
    sync::{mpsc, watch},
    time::{sleep, timeout},
};
use wire::{CLOSE, Frame, NOTIFY, OPEN, REGISTER, RESPONSE, UNREGISTER};
pub use wire::{Mib, Oid, Value};

const TIMEOUT: Duration = Duration::from_secs(3);
const PRIORITY: u8 = 127;
const CAPACITY: usize = 256;

pub trait Snapshot: Send + Sync + 'static {
    fn root(&self) -> &[u32];
    const DESCRIPTION: &'static str;
    fn mib(&self) -> Mib;
    fn sampled(&self) -> Instant;
}

pub type Notification = Vec<(Oid, Value)>;

#[derive(Default, Debug)]
pub struct Stats {
    pub dropped: AtomicU64,
    pub failed: AtomicU64,
    pub acknowledged: AtomicU64,
}

#[derive(Debug, Clone)]
pub struct Notifications {
    active: watch::Receiver<Result<mpsc::Sender<Notification>, String>>,
    pub stats: Arc<Stats>,
}
impl Notifications {
    pub fn send(&self, event: Notification) {
        if !matches!(&*self.active.borrow(),Ok(tx) if tx.try_send(event).is_ok()) {
            self.stats.dropped.fetch_add(1, Relaxed);
        }
    }
    pub fn status(&self) -> (bool, usize, Option<String>) {
        match &*self.active.borrow() {
            Ok(tx) => (true, CAPACITY - tx.capacity(), None),
            Err(reason) => (false, 0, Some(reason.clone())),
        }
    }
}
pub fn start<S: Snapshot>(path: String, initial: S) -> (watch::Sender<Arc<S>>, Notifications) {
    start_in_context(path, initial, String::new())
}

pub fn start_in_context<S: Snapshot>(
    path: String,
    initial: S,
    context: String,
) -> (watch::Sender<Arc<S>>, Notifications) {
    let root = initial.root().to_vec();
    let (tx, mut samples) = watch::channel(Arc::new(initial));
    let (status, active) = watch::channel(Err("connecting".into()));
    let stats = Arc::new(Stats::default());
    let notifications = Notifications {
        active,
        stats: stats.clone(),
    };
    tokio::spawn(async move {
        let mut backoff = 1;
        loop {
            let connection = timeout(TIMEOUT, connect::<S>(&path, &context, &root));
            let result = tokio::select! {
                _ = status.closed() => return,
                result = connection => result.map_err(io::Error::from).and_then(|r| r),
            };
            let error = match result {
                Ok((mut socket, id)) => {
                    backoff = 1;
                    let (sender, mut events) = mpsc::channel(CAPACITY);
                    let _ = status.send_replace(Ok(sender));
                    let result = tokio::select! {
                        _ = status.closed() => None,
                        result = serve(&mut socket, id, &mut samples, &mut events, &stats, &context) => Some(result),
                    };
                    let Some(result) = result else {
                        let _ = timeout(TIMEOUT, shutdown(&mut socket, id, &context, &root)).await;
                        return;
                    };
                    events.close();
                    stats.dropped.fetch_add(events.len() as u64, Relaxed);
                    result
                        .err()
                        .unwrap_or_else(|| io::Error::other("master closed session"))
                }
                Err(error) => error,
            };
            let _ = status.send_replace(Err(error.to_string()));
            let delay = Duration::from_millis(rand::rng().random_range(500..=1000) * backoff);
            backoff = (2 * backoff).min(60);
            tokio::select! {
                _ = status.closed() => return,
                _ = sleep(delay) => {}
            }
        }
    });
    (tx, notifications)
}

async fn connect<S: Snapshot>(
    path: &str,
    context: &str,
    root: &[u32],
) -> io::Result<(UnixStream, u32)> {
    let mut socket = UnixStream::connect(path).await?;
    let mut open = Frame::new(OPEN, 0, 1);
    open.payload.extend([0; 4]);
    wire::oid(&mut open.payload, &[]);
    wire::octets(&mut open.payload, S::DESCRIPTION.as_bytes());
    socket.write_all(&open.encode()).await?;
    let response = Frame::read(&mut socket).await?;
    response.check(1)?;
    let id = response.session;
    let mut register = Frame::new(REGISTER, id, 2);
    register.set_context(context);
    register.payload.extend([0, PRIORITY, 0, 0]);
    wire::oid(&mut register.payload, root);
    socket.write_all(&register.encode()).await?;
    let response = Frame::read(&mut socket).await?;
    if id == 0 || response.session != id {
        return Err(io::ErrorKind::InvalidData.into());
    }
    response.check(2)?;
    Ok((socket, id))
}
async fn shutdown(socket: &mut UnixStream, id: u32, context: &str, root: &[u32]) -> io::Result<()> {
    let mut unregister = Frame::new(UNREGISTER, id, 3);
    unregister.set_context(context);
    unregister.payload.extend([PRIORITY, 0, 0, 0]);
    wire::oid(&mut unregister.payload, root);
    socket.write_all(&unregister.encode()).await?;
    let mut close = Frame::new(CLOSE, id, 4);
    close.payload.extend([5, 0, 0, 0]);
    socket.write_all(&close.encode()).await
}

async fn serve<S: Snapshot>(
    socket: &mut UnixStream,
    id: u32,
    samples: &mut watch::Receiver<Arc<S>>,
    events: &mut mpsc::Receiver<Notification>,
    stats: &Stats,
    context: &str,
) -> io::Result<()> {
    let (mut reader, mut writer) = socket.split();
    let mut packet = 4u32;
    let mut pending = None;
    let mut cached = None;
    loop {
        // Keep the same read future through notifications. Cancelling a partial
        // read_exact would lose the frame boundary.
        let read = Frame::read(&mut reader);
        tokio::pin!(read);
        let mut request = loop {
            tokio::select! {
                result = &mut read => {
                    if result.is_err() && pending.is_some() {
                        stats.failed.fetch_add(1, Relaxed);
                    }
                    break result?;
                },
                _ = tokio::time::sleep_until(pending.unwrap_or_else(tokio::time::Instant::now)), if pending.is_some() => {
                    stats.failed.fetch_add(1, Relaxed);
                    return Err(io::ErrorKind::TimedOut.into());
                }
                Some(event) = events.recv(), if pending.is_none() => {
                    packet = packet.wrapping_add(1);
                    let mut notify = Frame::new(NOTIFY, id, packet);
                    notify.set_context(context);
                    for (oid, value) in event {
                        wire::bind(&mut notify.payload, &oid, &value);
                    }
                    let result = timeout(TIMEOUT, writer.write_all(&notify.encode())).await;
                    if !matches!(result, Ok(Ok(()))) {
                        stats.failed.fetch_add(1, Relaxed);
                        result??;
                    }
                    pending = Some(tokio::time::Instant::now() + TIMEOUT);
                }
            }
        };
        if request.session != id {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if request.kind == RESPONSE {
            if pending.take().is_none() || request.packet != packet {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if request.check(packet).is_ok() {
                stats.acknowledged.fetch_add(1, Relaxed);
            } else {
                stats.failed.fetch_add(1, Relaxed);
            }
            continue;
        }
        request.check_context(context)?;
        // Build an ordered index only on demand, outside the routing task.
        let sample = samples.borrow_and_update().clone();
        let mib = if sample.sampled().elapsed() > Duration::from_secs(5) {
            None
        } else {
            if !matches!(&cached,Some((when,_)) if *when==sample.sampled()) {
                cached = Some((sample.sampled(), sample.mib()));
            }
            cached.as_ref().map(|(_, mib)| mib)
        };
        if let Some(response) = request.answer(mib)? {
            timeout(TIMEOUT, writer.write_all(&response.encode())).await??;
        }
        if request.kind == CLOSE {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    struct Empty;
    impl Snapshot for Empty {
        fn root(&self) -> &[u32] {
            &[1, 3, 6, 1, 2, 1, 15]
        }
        const DESCRIPTION: &'static str = "test";
        fn sampled(&self) -> Instant {
            Instant::now()
        }
        fn mib(&self) -> Mib {
            Mib::default()
        }
    }

    async fn accept(listener: &UnixListener) -> UnixStream {
        let (mut peer, _) = listener.accept().await.unwrap();
        for kind in [OPEN, REGISTER] {
            let request = Frame::read(&mut peer).await.unwrap();
            assert_eq!(request.kind, kind);
            let mut response = Frame::new(RESPONSE, 42, request.packet);
            response.payload.resize(8, 0);
            peer.write_all(&response.encode()).await.unwrap();
        }
        peer
    }

    #[tokio::test]
    async fn bounded_queue_reconnect_and_shutdown() {
        let path = std::env::temp_dir().join(format!(
            "agentx-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let listener = UnixListener::bind(&path).unwrap();
        let result = timeout(Duration::from_secs(6), async {
            let (_samples, mut events) = start(path.to_string_lossy().into_owned(), Empty);
            let mut master = accept(&listener).await;
            events.active.changed().await.unwrap();
            assert!(events.status().0);
            for _ in 0..=CAPACITY {
                events.send(vec![]);
            }
            assert_eq!(events.stats.dropped.load(Relaxed), 1);
            assert_eq!(Frame::read(&mut master).await.unwrap().kind, NOTIFY);
            // A pending Notify must not block a concurrent request.
            master
                .write_all(&Frame::new(13, 42, 77).encode())
                .await
                .unwrap();
            Frame::read(&mut master).await.unwrap().check(77).unwrap();
            drop(master);
            events.active.changed().await.unwrap();
            assert!(!events.status().0);
            assert_eq!(events.stats.dropped.load(Relaxed), CAPACITY as u64);
            assert_eq!(events.stats.failed.load(Relaxed), 1);
            let mut master = accept(&listener).await;
            events.active.changed().await.unwrap();
            assert!(events.status().0);
            drop(events);
            // No queued traps from the old session may precede Unregister.
            assert_eq!(Frame::read(&mut master).await.unwrap().kind, UNREGISTER);
            assert_eq!(Frame::read(&mut master).await.unwrap().kind, CLOSE);
        })
        .await;
        std::fs::remove_file(path).unwrap();
        result.unwrap();
    }
}
