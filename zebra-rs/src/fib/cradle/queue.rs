//! The calls to the engine which nobody waits for.
//!
//! The RIB loop used to make every call of the tee itself and wait for the
//! answer: a route was a round trip, a hundred microseconds with the engine
//! idle and as long as the engine pleased otherwise, and a full table went
//! in at ten thousand routes a second with the RIB standing still. Nothing
//! needed the answer. What the tee wants the engine to hold is recorded in
//! its mirror before the call is made, a call which fails is logged and
//! nothing else, and an engine which comes back is sent the mirror again.
//!
//! So a call is put on a queue here and the caller goes on. One task takes
//! the calls in the order they were made and sends them over its own
//! connection. The order is all the calls need of each other: a nexthop is
//! set before the route which names it because it was queued before it.
//!
//! A table change is many calls of one kind, and those do not go one round
//! trip at a time: a run of IPv4 route installs is one `AddRoute4Batch`, and
//! a run of route deletes, or of IPv6 route installs, is made all at once
//! and waited for together ([`plan`]).
//!
//! The queue has no bound. It holds what the RIB changed and the engine was
//! not sent yet: a replay of the mirror, which is in memory already, or a
//! table which changes faster than the engine takes it, a million deletes
//! being queued in a third of a second and sent in twenty.
//!
//! Calls whose caller acts on the outcome do not come here: ports, the
//! watches, BFD. They dial the engine themselves (`CradleFib::direct`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use super::pb;
use super::pb::cradle_client::CradleClient;
use super::{CradleChannel, connect_cradle};

/// The most calls the task takes off the queue at once, and so the most
/// routes of one batch.
const WINDOW: usize = 1024;

/// How long the engine has for one call. The longest are the ones which
/// make it remove what it holds, a million routes in a second or so. An
/// engine which takes longer than this is not working, and the task must
/// not wait for it for ever with the queue growing behind.
const RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// A request with the deadline of [`RPC_TIMEOUT`].
fn timed<T>(message: T) -> tonic::Request<T> {
    let mut request = tonic::Request::new(message);
    request.set_timeout(RPC_TIMEOUT);
    request
}

/// What became of the calls. `queued` is every call made; each ends as one
/// of sent, dropped or failed.
#[derive(Default)]
pub(crate) struct TeeStats {
    pub(crate) queued: AtomicU64,
    /// Answered `OK`, routes of a batch included.
    pub(crate) sent: AtomicU64,
    /// Of `sent`, the routes which went as part of a batch.
    pub(crate) batched: AtomicU64,
    /// RPCs made, a batch being one.
    pub(crate) rpcs: AtomicU64,
    /// Not sent: the engine was not up, or could not be reached. Not a loss,
    /// the replay on its return covers them.
    pub(crate) dropped: AtomicU64,
    /// Answered with an error.
    pub(crate) failed: AtomicU64,
}

impl TeeStats {
    fn add(counter: &AtomicU64, n: usize) {
        counter.fetch_add(n as u64, Ordering::Relaxed);
    }

    /// Calls which are queued and not dealt with yet.
    pub(crate) fn pending(&self) -> u64 {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        get(&self.queued).saturating_sub(get(&self.sent) + get(&self.dropped) + get(&self.failed))
    }
}

/// One RPC per line: the method of the generated client and its request.
/// Makes [`Op`], which holds a call until it is sent, and for [`Queue`] a
/// method of the same name as the client's, so that a call site reads the
/// same whether its call waits for the engine or not.
macro_rules! queued_rpcs {
    ($( $method:ident($request:ty) ),* $(,)?) => {
        #[allow(non_camel_case_types)]
        pub(super) enum Op {
            $( $method($request), )*
        }

        impl Op {
            fn name(&self) -> &'static str {
                match self {
                    $( Op::$method(_) => stringify!($method), )*
                }
            }

            async fn send(
                self,
                client: &mut CradleClient<CradleChannel>,
            ) -> Result<(), tonic::Status> {
                match self {
                    $( Op::$method(request) => client.$method(timed(request)).await.map(|_| ()), )*
                }
            }
        }

        impl Queue {
            $(
                pub(super) async fn $method(
                    &mut self,
                    request: $request,
                ) -> Result<(), tonic::Status> {
                    self.push(Op::$method(request));
                    Ok(())
                }
            )*
        }
    };
}

queued_rpcs! {
    set_nexthop(pb::Nexthop),
    set_nexthop_group(pb::NexthopGroup),
    add_route4(pb::Route4),
    del_route4(pb::Route4Del),
    add_route6(pb::Route6),
    del_route6(pb::Route6Del),
    set_neighbor4(pb::Neighbor4),
    set_neighbor6(pb::Neighbor6),
    add_ilm(pb::Ilm),
    del_ilm(pb::IlmDel),
    add_local_sid(pb::LocalSid),
    del_local_sid(pb::LocalSidDel),
    set_srv6_encap_source(pb::Srv6EncapSource),
    add_gtp_pdr(pb::GtpPdr),
    del_gtp_pdr(pb::GtpPdrDel),
    set_vni(pb::Vni),
    del_vni(pb::VniDel),
    set_vtep_source(pb::VtepSource),
    add_fdb_remote(pb::FdbRemote),
    del_fdb_remote(pb::FdbRemoteDel),
    add_fdb_local(pb::FdbLocal),
    add_xconnect(pb::Xconnect),
    del_xconnect(pb::XconnectDel),
    add_repl_slot(pb::ReplSlot),
    del_repl_slot(pb::ReplSlot),
    set_repl_seg(pb::ReplSeg),
    del_repl_seg(pb::ReplSegDel),
    add_mirror_route(pb::MirrorRoute),
    del_mirror_route(pb::MirrorRouteDel),
    set_ethernet_segment(pb::EthernetSegment),
    del_ethernet_segment(pb::EthernetSegmentDel),
    set_es_role(pb::EsRole),
    set_es_peers(pb::EsPeers),
    set_es_nhg(pb::EsNhg),
    set_etree_leaf_label(pb::EtreeLeafLabel),
    set_etree_leaf_arg(pb::EtreeLeafArg),
    set_etree_remote(pb::EtreeRemote),
    set_etree_root_only(pb::EtreeRootOnly),
    resync_end(pb::ResyncEndRequest),
}

impl Op {
    /// Which object the call is about, for the log of one which failed.
    fn about(&self) -> String {
        match self {
            Op::add_route4(r) => format!(" {}", r.prefix),
            Op::del_route4(r) => format!(" {}", r.prefix),
            Op::add_route6(r) => format!(" {}", r.prefix),
            Op::del_route6(r) => format!(" {}", r.prefix),
            Op::set_nexthop(nh) => format!(" {}", nh.id),
            Op::set_nexthop_group(g) => format!(" {}", g.id),
            _ => String::new(),
        }
    }
}

/// How the task sends some of the calls it took off the queue.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Step {
    /// One call, one RPC, answered before the next step.
    One,
    /// A run of IPv4 route installs, which go as one `AddRoute4Batch`.
    Batch(usize),
    /// A run of calls none of which depends on another: all are made at
    /// once, and all are answered before the next step. The engine may
    /// execute them in any order.
    Together(usize),
}

impl Step {
    fn len(self) -> usize {
        match self {
            Step::One => 1,
            Step::Batch(n) | Step::Together(n) => n,
        }
    }
}

/// The most calls which are made at once.
const TOGETHER: usize = 256;

/// The steps in which the task sends what it took off the queue. They are
/// in the order of the calls, and a step ends where the next call is of
/// another kind: what a caller did first, the engine does first.
///
/// What goes together is what the contract has no batch for and a table
/// change is made of: route deletes, where any order gives the same table,
/// and IPv6 route installs up to one which names a prefix again, where it
/// does not.
fn plan(window: &[Op]) -> Vec<Step> {
    let mut steps = Vec::new();
    let mut i = 0;
    while i < window.len() {
        let rest = &window[i..];
        let run = |same: fn(&Op) -> bool| rest.iter().take_while(|op| same(op)).count();
        let together = |n: usize| match n.min(TOGETHER) {
            1 => Step::One,
            n => Step::Together(n),
        };
        let step = match &rest[0] {
            Op::add_route4(_) => match run(|op| matches!(op, Op::add_route4(_))) {
                1 => Step::One,
                n => Step::Batch(n),
            },
            Op::del_route4(_) => together(run(|op| matches!(op, Op::del_route4(_)))),
            Op::del_route6(_) => together(run(|op| matches!(op, Op::del_route6(_)))),
            Op::add_route6(_) => {
                let mut seen = std::collections::HashSet::new();
                together(
                    rest.iter()
                        .take_while(|op| match op {
                            Op::add_route6(r) => seen.insert((r.prefix.as_str(), r.vrf_table_id)),
                            _ => false,
                        })
                        .count(),
                )
            }
            _ => Step::One,
        };
        i += step.len();
        steps.push(step);
    }
    steps
}

/// The engine is not there, or did not answer in time, as opposed to: it
/// answered that it will not.
fn engine_gone(status: &tonic::Status) -> bool {
    matches!(
        status.code(),
        tonic::Code::Unavailable | tonic::Code::DeadlineExceeded | tonic::Code::Cancelled
    )
}

struct Shared {
    tx: UnboundedSender<Op>,
    /// The other end, until the first call starts the task which takes it.
    /// A tee is made where no runtime runs yet, so the task cannot be.
    rx: std::sync::Mutex<Option<UnboundedReceiver<Op>>>,
    endpoint: String,
    open: Arc<AtomicBool>,
    task: Task,
}

/// What the task and the sending end both hold.
#[derive(Clone, Default)]
struct Task {
    stats: Arc<TeeStats>,
    /// The ids of the nexthops the engine refused. The tee keeps the id of
    /// each nexthop it has set, and does not set it again: it has to forget
    /// these, or every later route by one of them fails as well.
    refused: Arc<std::sync::Mutex<Vec<u32>>>,
}

/// The sending end of the queue. Cloning shares the queue and its task,
/// which ends when the last clone is gone and the queue is empty.
#[derive(Clone)]
pub(super) struct Queue {
    shared: Arc<Shared>,
}

impl Queue {
    pub(super) fn new(endpoint: &str) -> Self {
        let (tx, rx) = unbounded_channel();
        Self {
            shared: Arc::new(Shared {
                tx,
                rx: std::sync::Mutex::new(Some(rx)),
                endpoint: endpoint.to_string(),
                open: Arc::new(AtomicBool::new(true)),
                task: Task::default(),
            }),
        }
    }

    /// Closed, the calls are dropped where they would be sent. A tee whose
    /// engine has a supervisor is closed until that says the engine is up:
    /// what was queued meanwhile is in the mirror and goes with the replay.
    /// The first call which changes an engine decides what becomes of the
    /// state it holds (`ResyncBegin` or not), so none may come before the
    /// supervisor has made its own.
    pub(super) fn set_open(&self, open: bool) {
        self.shared.open.store(open, Ordering::Relaxed);
    }

    pub(super) fn is_open(&self) -> bool {
        self.shared.open.load(Ordering::Relaxed)
    }

    pub(super) fn stats(&self) -> Arc<TeeStats> {
        self.shared.task.stats.clone()
    }

    /// The nexthops the engine refused since this was last asked.
    pub(super) fn take_refused_nexthops(&self) -> Vec<u32> {
        std::mem::take(&mut *self.shared.task.refused.lock().unwrap())
    }

    fn push(&self, op: Op) {
        let shared = &self.shared;
        if let Some(rx) = shared.rx.lock().unwrap().take() {
            tokio::spawn(run(
                shared.endpoint.clone(),
                rx,
                shared.open.clone(),
                shared.task.clone(),
            ));
        }
        TeeStats::add(&shared.task.stats.queued, 1);
        // The task holds the other end for as long as this one exists.
        let _ = shared.tx.send(op);
    }
}

async fn run(endpoint: String, mut rx: UnboundedReceiver<Op>, open: Arc<AtomicBool>, task: Task) {
    let stats = &task.stats;
    let mut client: Option<CradleClient<CradleChannel>> = None;
    let mut window: Vec<Op> = Vec::with_capacity(WINDOW);
    loop {
        let n = rx.recv_many(&mut window, WINDOW).await;
        if n == 0 {
            return;
        }
        if !open.load(Ordering::Relaxed) {
            TeeStats::add(&stats.dropped, n);
            window.clear();
            continue;
        }
        if client.is_none() {
            match connect_cradle(&endpoint).await {
                Ok(connected) => client = Some(connected),
                Err(e) => {
                    tracing::warn!(
                        "fib: cradle {endpoint} is not reachable, {n} calls dropped: {e}"
                    );
                    TeeStats::add(&stats.dropped, n);
                    window.clear();
                    continue;
                }
            }
        }
        let connected = client.as_mut().expect("connected above");
        send_window(connected, &mut window, &task).await;
    }
}

/// Sends what was taken off the queue. When the engine turns out to be gone
/// the rest is dropped: each call would fail the same way and say so.
async fn send_window(client: &mut CradleClient<CradleChannel>, window: &mut Vec<Op>, task: &Task) {
    let steps = plan(window);
    let mut ops = window.drain(..);
    for step in steps {
        let gone = match step {
            Step::One => send_one(client, ops.next().expect("planned"), task).await,
            Step::Batch(n) => {
                let routes = ops
                    .by_ref()
                    .take(n)
                    .filter_map(|op| match op {
                        Op::add_route4(route) => Some(route),
                        _ => None,
                    })
                    .collect();
                send_batch(client, routes, task).await
            }
            Step::Together(n) => send_together(client, ops.by_ref().take(n).collect(), task).await,
        };
        if gone {
            let left = ops.len();
            if left > 0 {
                tracing::warn!("fib: cradle is gone, {left} more calls dropped");
                TeeStats::add(&task.stats.dropped, left);
            }
            return;
        }
    }
}

/// A call which was made, and what the engine said.
struct Outcome {
    name: &'static str,
    about: String,
    /// The id, of a nexthop which was set.
    nexthop: Option<u32>,
    result: Result<(), tonic::Status>,
}

/// Makes one call and waits for its answer.
async fn call(client: &mut CradleClient<CradleChannel>, op: Op) -> Outcome {
    let name = op.name();
    let about = op.about();
    let nexthop = match &op {
        Op::set_nexthop(nexthop) => Some(nexthop.id),
        _ => None,
    };
    let result = match op {
        // The one call whose answer says something.
        Op::resync_end(request) => client.resync_end(timed(request)).await.map(|reply| {
            let removed = reply.into_inner();
            tracing::info!(
                "fib: cradle resync ended, the engine removed {} routes, {} nexthops and {} ports \
                 which were not sent again",
                removed.routes,
                removed.nexthops,
                removed.ports
            );
        }),
        op => op.send(client).await,
    };
    Outcome {
        name,
        about,
        nexthop,
        result,
    }
}

impl Task {
    /// Counts a call which was made, and logs one which failed unless
    /// `quiet`. `true` if the engine is gone.
    fn record(&self, outcome: Outcome, quiet: bool) -> bool {
        TeeStats::add(&self.stats.rpcs, 1);
        let Err(status) = outcome.result else {
            TeeStats::add(&self.stats.sent, 1);
            return false;
        };
        TeeStats::add(&self.stats.failed, 1);
        if !quiet {
            tracing::warn!(
                "fib: cradle {}{} failed: {:?}: {}",
                outcome.name,
                outcome.about,
                status.code(),
                status.message()
            );
        }
        if let Some(id) = outcome.nexthop {
            self.refused.lock().unwrap().push(id);
        }
        engine_gone(&status)
    }
}

/// `true` if the engine is gone.
async fn send_one(client: &mut CradleClient<CradleChannel>, op: Op, task: &Task) -> bool {
    task.record(call(client, op).await, false)
}

/// A run of calls which do not depend on each other, all in flight at once
/// over the one connection. `true` if the engine is gone.
async fn send_together(client: &CradleClient<CradleChannel>, ops: Vec<Op>, task: &Task) -> bool {
    /// The failures of one run which are logged one by one.
    const LOGGED: usize = 3;

    let calls = ops.into_iter().map(|op| {
        let mut client = client.clone();
        async move { call(&mut client, op).await }
    });
    let mut gone = false;
    let mut failed = 0;
    for outcome in futures::future::join_all(calls).await {
        failed += usize::from(outcome.result.is_err());
        gone |= task.record(outcome, failed > LOGGED);
    }
    if failed > LOGGED {
        tracing::warn!(
            "fib: cradle {} more calls of the run failed",
            failed - LOGGED
        );
    }
    gone
}

/// A run of route installs as one RPC. A batch which fails does not say
/// which of its routes did, and an engine may have stopped at the first: the
/// routes are then sent one by one, which installs the others and names the
/// ones at fault. `true` if the engine is gone.
async fn send_batch(
    client: &mut CradleClient<CradleChannel>,
    routes: Vec<pb::Route4>,
    task: &Task,
) -> bool {
    let stats = &task.stats;
    let n = routes.len();
    let batch = pb::Route4Batch {
        routes: routes.clone(),
    };
    match client.add_route4_batch(timed(batch)).await {
        Ok(_) => {
            TeeStats::add(&stats.rpcs, 1);
            TeeStats::add(&stats.sent, n);
            TeeStats::add(&stats.batched, n);
            false
        }
        Err(status) if engine_gone(&status) => {
            TeeStats::add(&stats.rpcs, 1);
            TeeStats::add(&stats.failed, n);
            tracing::warn!(
                "fib: cradle add_route4_batch of {n} routes failed: {:?}: {}",
                status.code(),
                status.message()
            );
            true
        }
        Err(_) => {
            TeeStats::add(&stats.rpcs, 1);
            for (i, route) in routes.into_iter().enumerate() {
                if send_one(client, Op::add_route4(route), task).await {
                    TeeStats::add(&stats.dropped, n - i - 1);
                    return true;
                }
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(prefix: &str) -> Op {
        Op::add_route4(pb::Route4 {
            prefix: prefix.to_string(),
            ..Default::default()
        })
    }

    fn nexthop(id: u32) -> Op {
        Op::set_nexthop(pb::Nexthop {
            id,
            ..Default::default()
        })
    }

    fn del(prefix: &str) -> Op {
        Op::del_route4(pb::Route4Del {
            prefix: prefix.to_string(),
            ..Default::default()
        })
    }

    #[test]
    fn a_run_of_route_installs_is_one_batch() {
        let window = [
            nexthop(1),
            route("10.0.0.0/24"),
            route("10.0.1.0/24"),
            route("10.0.2.0/24"),
        ];
        assert_eq!(plan(&window), vec![Step::One, Step::Batch(3)]);
    }

    /// The order of the calls is the order they were made in: a batch does
    /// not reach across a call of another kind.
    #[test]
    fn another_call_ends_the_run() {
        let window = [
            route("10.0.0.0/24"),
            route("10.0.1.0/24"),
            del("10.0.0.0/24"),
            route("10.0.0.0/24"),
            nexthop(2),
            route("10.0.3.0/24"),
            route("10.0.4.0/24"),
        ];
        assert_eq!(
            plan(&window),
            vec![
                Step::Batch(2),
                Step::One,
                Step::One,
                Step::One,
                Step::Batch(2)
            ]
        );
    }

    fn route6(prefix: &str, vrf_table_id: u32) -> Op {
        Op::add_route6(pb::Route6 {
            prefix: prefix.to_string(),
            vrf_table_id,
            ..Default::default()
        })
    }

    /// Deletes go together: whatever order the engine takes them in, the
    /// table is the same. Not across the install between them.
    #[test]
    fn a_run_of_deletes_goes_together() {
        let window = [
            del("10.0.0.0/24"),
            del("10.0.1.0/24"),
            del("10.0.0.0/24"),
            route("10.0.0.0/24"),
            del("10.0.0.0/24"),
        ];
        assert_eq!(plan(&window), vec![Step::Together(3), Step::One, Step::One]);
    }

    /// IPv6 installs go together as long as each is of another prefix: of
    /// two installs of one prefix the second has to be the one which stays.
    #[test]
    fn ipv6_installs_go_together_until_a_prefix_comes_again() {
        let window = [
            route6("2001:db8:1::/64", 0),
            route6("2001:db8:2::/64", 0),
            route6("2001:db8:1::/64", 7),
            route6("2001:db8:1::/64", 0),
            route6("2001:db8:3::/64", 0),
        ];
        assert_eq!(plan(&window), vec![Step::Together(3), Step::Together(2)]);
    }

    /// No more than `TOGETHER` calls are in flight.
    #[test]
    fn a_long_run_is_cut() {
        let window: Vec<Op> = (0..TOGETHER + 10).map(|_| del("10.0.0.0/24")).collect();
        assert_eq!(
            plan(&window),
            vec![Step::Together(TOGETHER), Step::Together(10)]
        );
    }

    #[test]
    fn nothing_to_send_is_no_step() {
        assert_eq!(plan(&[]), Vec::<Step>::new());
    }

    /// A closed queue drops what it is given, and counts it.
    #[tokio::test]
    async fn a_closed_queue_drops_its_calls() {
        let mut queue = Queue::new("unix:/nonexistent/cradle.sock");
        queue.set_open(false);
        let stats = queue.stats();
        queue
            .add_route4(pb::Route4::default())
            .await
            .expect("queued");
        queue
            .set_nexthop(pb::Nexthop::default())
            .await
            .expect("queued");
        for _ in 0..100 {
            if stats.pending() == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(stats.queued.load(Ordering::Relaxed), 2);
        assert_eq!(stats.dropped.load(Ordering::Relaxed), 2);
        assert_eq!(stats.rpcs.load(Ordering::Relaxed), 0);
    }

    /// An open queue whose engine is not there drops them too, after it
    /// tried to connect: the caller is never held up.
    #[tokio::test]
    async fn an_engine_which_is_not_there_costs_the_caller_nothing() {
        let mut queue = Queue::new("unix:/nonexistent/cradle.sock");
        let stats = queue.stats();
        for _ in 0..10 {
            queue
                .del_route4(pb::Route4Del::default())
                .await
                .expect("queued");
        }
        for _ in 0..200 {
            if stats.pending() == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(stats.pending(), 0);
        assert_eq!(stats.sent.load(Ordering::Relaxed), 0);
        assert_eq!(
            stats.dropped.load(Ordering::Relaxed) + stats.failed.load(Ordering::Relaxed),
            10
        );
    }
}
