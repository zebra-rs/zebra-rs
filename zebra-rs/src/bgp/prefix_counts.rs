//! Prefix counts for the CLI and SNMP. Dispatch while the instance owns
//! the peer map. Only counts, stable peer ids and reply channels escape.
use super::{
    Bgp, peer::Peer, peer_egress::EgressDeltaV4, shard::BgpShard, update_group::UpdateGroupId,
};
use bgp_packet::{Afi, AfiSafi, Safi};
use std::collections::BTreeMap;
use tokio::{
    sync::oneshot,
    time::{Instant, timeout_at},
};

pub(super) const V4: AfiSafi = AfiSafi {
    afi: Afi::Ip,
    safi: Safi::Unicast,
};

// Missing replies must be distinguishable from an empty RIB.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct Counts {
    pub received: Option<u64>,
    pub sent: Option<u64>,
}

impl Counts {
    pub fn local(shard: &BgpShard, peer: &Peer, family: AfiSafi) -> Self {
        let AfiSafi { afi, safi } = family;
        Self {
            received: Some(
                (shard.adj_in_count(peer.ident, afi, safi) + peer.adj_in.count(afi, safi)) as u64,
            ),
            sent: Some(peer.adj_out.count(afi, safi) as u64),
        }
    }
    pub fn summary(self) -> (u64, u64) {
        (
            self.received.unwrap_or_default(),
            self.sent.unwrap_or_default(),
        )
    }
}

type PerPeer = BTreeMap<usize, usize>;
struct Group {
    members: Vec<usize>,
    reply: oneshot::Receiver<(usize, PerPeer)>,
}

#[derive(Default)]
pub(super) struct V4Request {
    counts: BTreeMap<usize, Counts>,
    shards: Vec<oneshot::Receiver<PerPeer>>,
    groups: BTreeMap<UpdateGroupId, Group>,
    peers: Vec<(usize, oneshot::Receiver<usize>)>,
}

// Share a single deadline across the batch. Even if one owner stalls,
// collect already available replies from the others.
async fn reply<T>(mut rx: oneshot::Receiver<T>, deadline: Option<Instant>) -> Option<T> {
    match deadline {
        None => rx.await.ok(),
        Some(end) if end <= Instant::now() => rx.try_recv().ok(),
        Some(end) => timeout_at(end, rx).await.ok()?.ok(),
    }
}

impl V4Request {
    pub fn start(bgp: &Bgp) -> Self {
        let mut req = Self::default();
        let group_on = super::group_egress::egress_group_task_enabled();
        for (_, peer) in bgp.peers.iter_all() {
            if !peer.state.is_established()
                || !(peer.config.mp.has(&V4) || peer.is_afi_safi(V4.afi, V4.safi))
            {
                continue;
            }
            let mut counts = Counts::local(&bgp.shard, peer, V4);
            if bgp.shards.is_some() {
                counts.received = None;
            }
            if group_on {
                counts.sent = None;
                if let Some(gid) = peer.update_group_id.get(&V4)
                    && let Some(task) = bgp
                        .update_groups
                        .get(&V4)
                        .and_then(|af| af.group_by_id(gid))
                        .and_then(|g| g.task.as_ref())
                {
                    req.groups
                        .entry(gid.clone())
                        .or_insert_with(|| Group {
                            members: vec![],
                            reply: task.request_count(),
                        })
                        .members
                        .push(peer.ident);
                }
            } else if let Some(pet) = &peer.pet {
                counts.sent = None;
                let (reply, rx) = oneshot::channel();
                let _ = pet.delta_tx.send(EgressDeltaV4::CountAdjOut { reply });
                req.peers.push((peer.ident, rx));
            }
            req.counts.insert(peer.ident, counts);
        }
        if !req.counts.is_empty()
            && let Some(pool) = &bgp.shards
        {
            for idx in 0..pool.n() {
                let (reply, rx) = oneshot::channel();
                pool.dispatch(idx, super::shard::ShardMsg::CountAdjInV4All { reply });
                req.shards.push(rx);
            }
        }
        req
    }

    // All requests are in flight before the first await. A cancelled
    // round can still use completed counts, never a partial shard sum.
    pub async fn collect(&mut self, deadline: Option<Instant>) {
        if !self.shards.is_empty() {
            let mut totals = BTreeMap::<usize, u64>::new();
            let mut complete = true;
            for rx in self.shards.drain(..) {
                match reply(rx, deadline).await {
                    Some(map) => {
                        for (id, n) in map {
                            *totals.entry(id).or_default() += n as u64;
                        }
                    }
                    None => complete = false,
                }
            }
            if complete {
                for (id, c) in &mut self.counts {
                    c.received = Some(totals.get(id).copied().unwrap_or(0));
                }
            }
        }
        for (_, group) in std::mem::take(&mut self.groups) {
            if let Some((total, sole)) = reply(group.reply, deadline).await {
                for id in group.members {
                    // Split horizon excludes prefixes sourced solely by this member.
                    let sent = total.saturating_sub(sole.get(&id).copied().unwrap_or(0));
                    self.counts.get_mut(&id).unwrap().sent = Some(sent as u64);
                }
            }
        }
        for (id, rx) in self.peers.drain(..) {
            self.counts.get_mut(&id).unwrap().sent = reply(rx, deadline).await.map(|n| n as u64);
        }
    }

    pub fn get(&self, id: usize) -> Counts {
        self.counts.get(&id).copied().unwrap_or_default()
    }

    pub async fn summary(mut self) -> BTreeMap<usize, (u64, u64)> {
        self.collect(None).await;
        self.counts
            .into_iter()
            .map(|(id, c)| (id, c.summary()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready<T>(value: T) -> oneshot::Receiver<T> {
        let (tx, rx) = oneshot::channel();
        assert!(tx.send(value).is_ok());
        rx
    }

    #[tokio::test]
    async fn shard_totals_and_group_split_horizon() {
        let mut request = V4Request::default();
        for id in [1, 2, 3] {
            request.counts.insert(id, Counts::default());
        }
        request.shards.push(ready(BTreeMap::from([(1, 2), (2, 5)])));
        request.shards.push(ready(BTreeMap::from([(1, 4)])));
        request.groups.insert(
            UpdateGroupId {
                afi: V4.afi,
                safi: V4.safi,
                seq: 1,
            },
            Group {
                members: vec![1, 2],
                reply: ready((7, BTreeMap::from([(1, 3)]))),
            },
        );
        request.peers.push((3, ready(12)));
        request.collect(None).await;
        assert_eq!(request.get(1).summary(), (6, 4));
        assert_eq!(request.get(2).summary(), (5, 7));
        assert_eq!(request.get(3).received, Some(0));
        assert_eq!(request.get(3).sent, Some(12));
    }

    #[tokio::test]
    async fn missing_replies_never_publish_partial_sums_or_hide_ready_peers() {
        let mut request = V4Request::default();
        for id in [1, 2] {
            request.counts.insert(id, Counts::default());
        }
        let (_stalled, rx) = oneshot::channel();
        request.shards.push(ready(BTreeMap::from([(1, 2)])));
        request.shards.push(rx);
        let (closed, rx) = oneshot::channel();
        drop(closed);
        request.peers.push((1, rx));
        request.peers.push((2, ready(0)));
        request.collect(Some(Instant::now())).await;
        assert_eq!(request.get(1).received, None);
        assert_eq!(request.get(1).sent, None);
        assert_eq!(request.get(2).sent, Some(0));
    }
}
