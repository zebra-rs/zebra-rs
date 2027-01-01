//! The change of key on real connections, each end of which has its
//! [`Rollover`]. On a kernel without TCP-AO there is nothing to test.

use super::*;
use crate::bgp::auth::{ao_keys, set_tcp_ao_key};
use std::os::fd::AsRawFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

const LO: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

fn key(id: u8, material: &str) -> ResolvedAoKey {
    ResolvedAoKey {
        alg_name: "hmac(sha1)",
        key_material: material.as_bytes().to_vec(),
        send_id: id,
        recv_id: id,
        include_tcp_options: true,
    }
}

fn keys(key: ResolvedAoKey, accept: &[&ResolvedAoKey]) -> AoKeys {
    AoKeys {
        key,
        accept: accept.iter().map(|key| (*key).clone()).collect(),
    }
}

struct End {
    stream: TcpStream,
    rollover: Rollover,
}

impl End {
    fn new(stream: TcpStream, key: &ResolvedAoKey) -> Self {
        let rollover = Rollover::new("end".into(), LO, key.clone(), StillUnder::default());
        Self { stream, rollover }
    }

    fn want(&mut self, keys: AoKeys) -> Result<(), String> {
        self.rollover.want(self.stream.as_raw_fd(), keys)
    }

    fn poll(&mut self) -> Result<(), String> {
        self.rollover.poll(self.stream.as_raw_fd())
    }

    /// The SendIDs of the keys on it.
    fn has(&self) -> Vec<u8> {
        let mut ids: Vec<u8> = ao_keys(self.stream.as_raw_fd())
            .unwrap()
            .iter()
            .map(|key| key.sndid)
            .collect();
        ids.sort();
        ids
    }

    fn still_under(&self) -> Option<u8> {
        self.rollover.still_under.get().map(|(send, _)| send)
    }
}

/// Both ends of a connection under `key`.
async fn ends(key: &ResolvedAoKey) -> Option<(End, End)> {
    let put = |fd| {
        set_tcp_ao_key(
            fd,
            LO,
            key.alg_name,
            &key.key_material,
            key.send_id,
            key.recv_id,
            true,
        )
    };
    let listener = TcpListener::bind((LO, 0)).await.unwrap();
    if let Err(e) = put(listener.as_raw_fd()) {
        assert_eq!(e.raw_os_error(), Some(libc::ENOPROTOOPT), "{e}");
        return None;
    }
    let socket = TcpSocket::new_v4().unwrap();
    put(socket.as_raw_fd()).unwrap();
    let a = socket
        .connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let b = listener.accept().await.unwrap().0;
    Some((End::new(a, key), End::new(b, key)))
}

/// An octet each way, twice: what one end asks for the other has read by
/// then, and answered.
async fn talk(a: &mut End, b: &mut End) {
    for _ in 0..2 {
        say(a, b).await;
        say(b, a).await;
    }
}

async fn say(from: &mut End, to: &mut End) {
    from.stream.write_all(b"x").await.unwrap();
    let mut octet = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(5), to.stream.read_exact(&mut octet))
        .await
        .expect("it gets through")
        .unwrap();
}

#[tokio::test]
async fn one_end_after_the_other() {
    let (one, two) = (key(1, "one"), key(2, "two"));
    let Some((mut a, mut b)) = ends(&one).await else {
        return;
    };
    talk(&mut a, &mut b).await;
    a.want(keys(two.clone(), &[&two])).unwrap();
    assert_eq!(a.still_under(), Some(1));
    // The other end knows nothing of it yet.
    talk(&mut a, &mut b).await;
    a.poll().unwrap();
    assert_eq!((a.has(), b.has()), (vec![1, 2], vec![1]));
    assert_eq!(a.still_under(), Some(1));

    b.want(keys(two.clone(), &[&two])).unwrap();
    talk(&mut a, &mut b).await;
    for end in [&mut a, &mut b] {
        end.poll().unwrap();
        assert_eq!(end.has(), [2]);
        assert_eq!(end.still_under(), None);
        assert!(end.rollover.old.is_empty());
    }
    talk(&mut a, &mut b).await;

    // And once more, to a key with the IDs of the first one.
    let next = key(1, "next");
    for end in [&mut a, &mut b] {
        end.want(keys(next.clone(), &[&next])).unwrap();
    }
    talk(&mut a, &mut b).await;
    for end in [&mut a, &mut b] {
        end.poll().unwrap();
        assert_eq!(end.has(), [1]);
    }
    talk(&mut a, &mut b).await;
}

/// A connection on which nothing is said changes too, and has its own
/// keepalive back after that.
#[tokio::test]
async fn a_quiet_connection() {
    let (one, two) = (key(1, "one"), key(2, "two"));
    let Some((mut a, mut b)) = ends(&one).await else {
        return;
    };
    let keepalive = |end: &End| sock::Keepalive::of(end.stream.as_raw_fd()).unwrap();
    let was = keepalive(&a);
    a.want(keys(two.clone(), &[&two])).unwrap();
    b.want(keys(two.clone(), &[&two])).unwrap();
    assert_ne!(keepalive(&a), was);
    for _ in 0..200 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        a.poll().unwrap();
        b.poll().unwrap();
        if (a.has(), b.has()) == (vec![2], vec![2]) {
            break;
        }
    }
    assert_eq!((a.has(), b.has()), (vec![2], vec![2]));
    assert_eq!(keepalive(&a), was);
    assert_eq!(keepalive(&b), was);
}

/// The old key goes on for as long as it is accepted, and the grace after
/// that.
#[tokio::test]
async fn an_end_that_does_not_change() {
    let (one, two) = (key(1, "one"), key(2, "two"));
    let Some((mut a, mut b)) = ends(&one).await else {
        return;
    };
    a.rollover.grace = Duration::ZERO;
    a.want(keys(two.clone(), &[&one, &two])).unwrap();
    talk(&mut a, &mut b).await;
    a.poll().unwrap();
    assert_eq!(a.has(), [1, 2]);

    a.rollover.grace = Duration::from_secs(60);
    a.want(keys(two.clone(), &[&two])).unwrap();
    a.poll().unwrap();
    a.rollover.grace = Duration::ZERO;
    let why = a.poll().unwrap_err();
    assert!(
        why.contains("(send-id 1, recv-id 1) to (send-id 2"),
        "{why}"
    );
}

/// What is heard under the new key is not enough, nor is being asked for
/// it: with one of them the other end is half way.
#[tokio::test]
async fn an_end_that_is_half_way() {
    let (one, two) = (key(1, "one"), key(2, "two"));
    let Some((mut a, mut b)) = ends(&one).await else {
        return;
    };
    // `b` has the key and signs with it when asked, and does not ask.
    let fd = b.stream.as_raw_fd();
    set_tcp_ao_key(fd, LO, two.alg_name, &two.key_material, 2, 2, true).unwrap();
    a.want(keys(two.clone(), &[&two])).unwrap();
    talk(&mut a, &mut b).await;
    a.poll().unwrap();
    let heard = |id| {
        let keys = sock::keys(a.stream.as_raw_fd()).unwrap();
        keys.iter().find(|key| key.send_id == id).unwrap().heard
    };
    assert!(heard(2) > 0, "it signs with the new key");
    assert_eq!(a.has(), [1, 2]);
    assert_eq!(a.still_under(), Some(1));
    talk(&mut a, &mut b).await;
}

/// Nor is being asked for the new key, when nothing came in under it: what
/// the other end sent before is still under the old one.
#[tokio::test]
async fn an_end_not_heard_under_the_new_key() {
    let (one, two) = (key(1, "one"), key(2, "two"));
    let Some((mut a, mut b)) = ends(&one).await else {
        return;
    };
    a.want(keys(two.clone(), &[&two])).unwrap();
    b.want(keys(two.clone(), &[&two])).unwrap();
    say(&mut b, &mut a).await;
    a.poll().unwrap();
    assert_eq!(a.still_under(), None, "it signs with the new key");
    assert_eq!(a.has(), [1, 2]);
    talk(&mut a, &mut b).await;
    a.poll().unwrap();
    assert_eq!(a.has(), [2]);
}

/// Back to the old key with the change half done.
#[tokio::test]
async fn a_change_of_mind() {
    let (one, two) = (key(1, "one"), key(2, "two"));
    let Some((mut a, mut b)) = ends(&one).await else {
        return;
    };
    talk(&mut a, &mut b).await;
    a.want(keys(two.clone(), &[&one, &two])).unwrap();
    talk(&mut a, &mut b).await;
    a.want(keys(one.clone(), &[&one, &two])).unwrap();
    talk(&mut a, &mut b).await;
    a.poll().unwrap();
    assert_eq!(a.has(), [1]);
    assert_eq!(a.still_under(), None);
    talk(&mut a, &mut b).await;
}

/// The kernel has one key for an ID.
#[tokio::test]
async fn a_key_with_an_id_of_the_old_one() {
    let one = key(1, "one");
    let Some((mut a, _b)) = ends(&one).await else {
        return;
    };
    let again = key(1, "again");
    assert!(!can_follow(&one, &again));
    a.want(keys(again.clone(), &[&again])).unwrap_err();
}

/// [`Follow`] asks when it is told to, and finishes by itself.
#[tokio::test]
async fn it_follows_what_it_is_told() {
    let (one, two) = (key(1, "one"), key(2, "two"));
    let Some((a, mut b)) = ends(&one).await else {
        return;
    };
    let sender = watch::Sender::new(None);
    let still_under = a.rollover.still_under.clone();
    let mut follow = Follow {
        rollover: a.rollover,
        keys: sender.subscribe(),
    };
    let fd = a.stream.as_raw_fd();
    let following = tokio::spawn(async move { follow.run(fd).await });
    sender.send_replace(Some(keys(two.clone(), &[&two])));
    b.want(keys(two.clone(), &[&two])).unwrap();
    let mut a = End {
        rollover: Rollover::new("a".into(), LO, two.clone(), StillUnder::default()),
        stream: a.stream,
    };
    for _ in 0..50 {
        if a.has() == [2] {
            break;
        }
        talk(&mut a, &mut b).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(a.has(), [2]);
    assert_eq!(still_under.get(), None);

    // Another under the same ID: the connection is over.
    let again = key(2, "again");
    sender.send_replace(Some(keys(again.clone(), &[&again])));
    let why = tokio::time::timeout(Duration::from_secs(5), following).await;
    let why = why.expect("it ends").unwrap();
    assert!(why.contains("cannot be used"), "{why}");
}

#[test]
fn the_secret_is_not_in_a_debug_line() {
    let keys = keys(key(1, "secret"), &[]);
    assert_eq!(format!("{keys:?}"), "AoKeys(send-id 1, recv-id 1)");
}
