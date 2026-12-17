use super::*;
use crate::bgp::{
    inst::Message,
    inst::local_withdraw_noop_tests::{V4U, V6U, add_peer, fresh_bgp},
    peer::Event,
};
use std::time::Duration;

const ADDR: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 9);

#[test]
fn traps_follow_mib_state_numbers_and_formats() {
    use State::*;
    let mut traps = Traps::default();
    assert!(
        traps
            .event(ADDR, OpenConfirm, Established, [0, 0])
            .is_none()
    );
    traps.established = true;
    traps.backward = true;
    for (idx, state) in [Idle, Connect, Active, OpenSent, OpenConfirm, Established]
        .into_iter()
        .enumerate()
    {
        assert_eq!(number(state), idx as i32 + 1);
        assert!(traps.event(ADDR, state, state, [0, 0]).is_none());
    }
    for legacy in [false, true] {
        traps.format = if legacy {
            TrapFormat::Rfc1657
        } else {
            TrapFormat::Rfc4273
        };
        traps.only_established = false;
        let up = traps.event(ADDR, OpenConfirm, Established, [0, 0]).unwrap();
        let branch = if legacy { 7 } else { 0 };
        assert_eq!(up[0].1, Value::Object(name(&[branch, 1])));
        assert_eq!(up.len(), if legacy { 3 } else { 4 });
        if !legacy {
            assert_eq!(up[1], (cell(7, ADDR), Value::Address(ADDR.octets())));
        }
        assert!(traps.event(ADDR, Active, Idle, [0, 0]).is_some());
        traps.only_established = true;
        assert!(traps.event(ADDR, Active, Idle, [0, 0]).is_none());
        let down = traps.event(ADDR, Established, Idle, [6, 2]).unwrap();
        assert_eq!(down[0].1, Value::Object(name(&[branch, 2])));
        assert_eq!(
            down[down.len() - 2],
            (cell(14, ADDR), Value::Octets(vec![6, 2]))
        );
        assert_eq!(down.last().unwrap(), &(cell(2, ADDR), Value::Integer(1)));
    }
}

#[tokio::test]
async fn snapshot_and_session_reset() {
    let (mut bgp, _) = fresh_bgp();
    bgp.asn = 70000;
    let id = add_peer(&mut bgp, "192.0.2.9", V4U);
    add_peer(&mut bgp, "2001:db8::1", V6U);
    let peer = bgp.peers.get_mut_by_idx(id).unwrap();
    peer.snmp.transition(State::OpenConfirm, State::Established);
    peer.snmp.connection.remote_as = Some(23456);
    let mut update = [0; 19];
    update[18] = 2;
    let c = &peer.snmp.connection;
    c.incoming.record(&update, Some(1234));
    c.outgoing.updates.store(u32::MAX, Relaxed);
    c.outgoing.record(&update, None);
    peer.count_clear();
    let snapshot = Sample::capture(&bgp);
    assert_eq!(snapshot.rows.len(), 1);
    let mib = snapshot.mib();
    assert!(!mib.entries.contains_key(&name(&[2, 0])));
    assert_eq!(mib.entries[&cell(9, ADDR)], Value::Integer(23456));
    assert_eq!(mib.entries[&cell(10, ADDR)], Value::Counter(1));
    assert_eq!(mib.entries[&cell(11, ADDR)], Value::Counter(0));
    assert_eq!(mib.entries[&cell(13, ADDR)], Value::Counter(1));
    bgp.process_msg(Message::Event(id, Event::Stop));
    let peer = bgp.peers.get_mut_by_idx(id).unwrap();
    assert_eq!(peer.state, State::Idle);
    let down = peer.snmp.changed.unwrap();
    peer.snmp.transition(State::Active, State::Idle);
    let row = Row::capture(ADDR, peer, down + Duration::from_secs(8), 9970);
    assert_eq!(row.elapsed, 8);
    assert_eq!(row.update_elapsed, 8);
    assert_eq!(row.transitions, 1);
    bgp.peers.remove(&ADDR.into());
    assert!(Sample::capture(&bgp).rows.is_empty());
}

#[tokio::test]
async fn configuration_staged_and_disconnected_events_dropped() {
    use crate::config::ConfigOp;
    let (mut bgp, _) = fresh_bgp();
    let id = add_peer(&mut bgp, "192.0.2.9", V4U);
    let socket = bgp.callbacks["/router/bgp/snmp/agentx/socket"];
    socket(
        &mut bgp,
        Args(["/tmp/zebra-nonexistent-agentx".into()].into()),
        ConfigOp::Set,
    )
    .unwrap();
    bgp.callbacks["/router/bgp/snmp/agentx/traps/backward-transition"](
        &mut bgp,
        Args(["true".into()].into()),
        ConfigOp::Set,
    )
    .unwrap();
    assert!(bgp.snmp.active.is_none());
    bgp.snmp_commit();
    bgp.process_msg(Message::Event(id, Event::Stop));
    let sink = bgp.peers.snmp.as_ref().unwrap();
    assert_eq!(sink.notifications.stats.dropped.load(Relaxed), 1);
    socket(&mut bgp, Args(Default::default()), ConfigOp::Delete).unwrap();
    bgp.snmp_commit();
    assert!(bgp.snmp.active.is_none() && bgp.peers.snmp.is_none());
}

// Run via tests/bgp-snmp/net-snmp.sh against a private master and trap receiver.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a private Net-SNMP master"]
async fn net_snmp_interop() {
    let (mut bgp, _) = fresh_bgp();
    let id = add_peer(&mut bgp, "192.0.2.9", V4U);
    add_peer(&mut bgp, "192.0.2.10", V4U);
    let v6 = add_peer(&mut bgp, "2001:db8::1", V6U);
    let rib = crate::bgp::inst::local_withdraw_noop_tests::source_rib(
        "2001:db8::1".parse().unwrap(),
        false,
    );
    bgp.shard
        .adj_in_add_v6(v6, "2001:db8:1::/48".parse().unwrap(), &rib);
    let c = &mut bgp.peers.get_mut_by_idx(v6).unwrap().snmp.connection;
    c.remote_as = Some(23456);
    c.resolved_as = Some(4_200_000_001);
    c.local_as = Some(4_200_000_002);
    bgp.snmp.path = Some(std::env::var("TEST_AGENTX_SOCKET").unwrap());
    bgp.snmp.traps.established = true;
    bgp.snmp.traps.backward = true;
    bgp.snmp_commit();
    let status = || bgp.peers.snmp.as_ref().unwrap().notifications.status();
    for _ in 0..100 {
        if status().0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(status().0, "{:?}", status());
    let query_context = |tool: &str, oid: &str, context: &str| {
        let output = std::process::Command::new(tool)
            .args([
                "-On",
                "-n",
                context,
                "-v3",
                &std::env::var("TEST_SNMP_TARGET").unwrap(),
                oid,
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .filter(|line| !line.contains("No more variables"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let query = |tool: &str, oid: &str| query_context(tool, oid, "");
    let state = ".1.3.6.1.2.1.15.3.1.2.192.0.2.9";
    assert!(query("snmpget", state).contains("INTEGER: 6"));
    let walk = query("snmpwalk", ".1.3.6.1.2.1.15");
    assert!(walk.contains("IpAddress: 192.0.2.9"), "{walk}");
    assert_eq!(walk.lines().count(), 47, "{walk}");
    assert_eq!(walk, query("snmpbulkwalk", ".1.3.6.1.2.1.15"));
    for legacy in [false, true] {
        bgp.snmp.traps.format = if legacy {
            TrapFormat::Rfc1657
        } else {
            TrapFormat::Rfc4273
        };
        bgp.snmp_commit();
        bgp.peers.notify_transition(id, State::OpenConfirm);
        bgp.peers.get_mut_by_idx(id).unwrap().state = State::Idle;
        bgp.peers.notify_transition(id, State::Established);
        bgp.peers.get_mut_by_idx(id).unwrap().state = State::Established;
    }
    let stats = &bgp.peers.snmp.as_ref().unwrap().notifications.stats;
    for _ in 0..100 {
        if stats.acknowledged.load(Relaxed) == 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(stats.acknowledged.load(Relaxed), 4, "{stats:?}");
    use crate::config::ConfigOp;
    let pen = bgp.callbacks["/router/bgp/snmp/agentx/enterprise-number"];
    pen(&mut bgp, Args(["32473".into()].into()), ConfigOp::Set).unwrap();
    bgp.callbacks["/router/bgp/snmp/agentx/traps/format"](
        &mut bgp,
        Args(["bgp-m2".into()].into()),
        ConfigOp::Set,
    )
    .unwrap();
    bgp.snmp_commit();
    let (mut blue, _) = fresh_bgp();
    let blue_id = add_peer(&mut blue, "2001:db8::1", V6U);
    blue.peers
        .get_mut_by_idx(blue_id)
        .unwrap()
        .snmp
        .connection
        .resolved_as = Some(65003);
    let blue_session = m2::Session::start(
        bgp.snmp.path.as_ref().unwrap(),
        "blue",
        32473,
        m2::Source::Vrf(&blue.peers, &blue.shard, 65003),
    );
    let status = |b: &Bgp| {
        b.peers
            .snmp
            .as_ref()
            .unwrap()
            .extension
            .as_ref()
            .unwrap()
            .status()
    };
    for _ in 0..100 {
        if status(&bgp)["registered"] == true && blue_session.status()["registered"] == true {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(status(&bgp)["registered"], true);
    let table = ".1.3.6.1.4.1.32473.1.2";
    let remote = format!("{table}.1.6.2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1");
    assert!(query("snmpget", &remote).contains("4200000001"));
    assert!(query_context("snmpget", &remote, "blue").contains("65003"));
    let af = ".1.3.6.1.4.1.32473.1.4";
    let v6_rcvd = format!("{af}.1.3.2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1.2.1");
    assert!(query("snmpget", &v6_rcvd).contains("Gauge32: 1"));
    assert!(query_context("snmpget", &v6_rcvd, "blue").contains("Gauge32: 0"));
    let families = query("snmpwalk", af);
    assert_eq!(families, query("snmpbulkwalk", af));
    assert_eq!(families.lines().count(), 6);
    let walk = query("snmpwalk", table);
    assert_eq!(walk, query("snmpbulkwalk", table));
    assert!(walk.contains("4200000002"));
    assert!(walk.contains(".1.3.1.4.192.0.2.9 = INTEGER: 6"));
    bgp.peers.notify_transition(v6, State::OpenConfirm);
    bgp.peers.get_mut_by_idx(v6).unwrap().state = State::Idle;
    bgp.peers.notify_transition(v6, State::Established);
    for _ in 0..100 {
        if status(&bgp)["acknowledged"] == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(status(&bgp)["acknowledged"], 2);
    pen(&mut bgp, Args(Default::default()), ConfigOp::Delete).unwrap();
    bgp.snmp_commit();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(query("snmpget", &remote).contains("No Such"));
    assert!(query_context("snmpget", &remote, "blue").contains("65003"));
    drop(blue_session);

    // The FRR profile works without a PEN. The index starts with
    // instance 1, address type, then the address without a length.
    let base = ".1.3.6.1.3.5.1";
    assert!(query("snmpget", &format!("{base}.1.2.1.13.1.1.192.0.2.9")).contains("No Such"));
    let enable = bgp.callbacks["/router/bgp/snmp/agentx/bgp4v2"];
    enable(&mut bgp, Args(["true".into()].into()), ConfigOp::Set).unwrap();
    bgp.callbacks["/router/bgp/snmp/agentx/traps/format"](
        &mut bgp,
        Args(["bgp4v2".into()].into()),
        ConfigOp::Set,
    )
    .unwrap();
    let peer = bgp.peers.get_mut_by_idx(v6).unwrap();
    peer.state = State::Established;
    peer.param.remote_addr = Some("[2001:db8::1]:30000".parse().unwrap());
    peer.config.description = Some("edge-v6".into());
    bgp.snmp_commit();
    let frr_status = |b: &Bgp| {
        b.peers
            .snmp
            .as_ref()
            .unwrap()
            .frr
            .as_ref()
            .unwrap()
            .status()
    };
    for _ in 0..100 {
        if frr_status(&bgp)["registered"] == true {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(frr_status(&bgp)["registered"], true);
    let suffix = "1.2.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1";
    let walk = query("snmpwalk", base);
    assert_eq!(walk, query("snmpbulkwalk", base));
    assert!(walk.contains(&format!("{base}.1.2.1.13.1.1.192.0.2.9 = INTEGER: 6")));
    assert!(walk.contains(&format!("{base}.1.2.1.10.{suffix} = Gauge32: 4200000001")));
    assert!(walk.contains(&format!("{base}.1.2.1.7.{suffix} = Gauge32: 4200000002")));
    let frr_state = format!("{base}.1.2.1.13.{suffix}");
    assert!(query("snmpget", &frr_state).contains("INTEGER: 6"));
    if let Ok(script) = std::env::var("TEST_FRR_NMS") {
        // External collectors can take several intervals to complete
        // discovery. Keep sampling while they poll the private master.
        let mut child = tokio::process::Command::new("bash")
            .arg(script)
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tokio::time::timeout(Duration::from_secs(90), async {
            loop {
                tokio::select! {
                    result = child.wait() => { assert!(result.unwrap().success()); break; }
                    _ = tick.tick() => bgp.snmp_tick(),
                }
            }
        })
        .await
        .unwrap();
    }
    bgp.peers.notify_transition(v6, State::OpenConfirm);
    let peer = bgp.peers.get_mut_by_idx(v6).unwrap();
    peer.snmp.connection.notification(
        &bgp_packet::NotificationPacket::new(
            bgp_packet::NotifyCode::Cease,
            2,
            vec![3, b'b', b'y', b'e'],
        ),
        true,
    );
    peer.state = State::Idle;
    bgp.peers.notify_transition(v6, State::Established);
    bgp.snmp_tick();
    assert!(query("snmpget", &format!("{base}.1.3.1.4.{suffix}")).contains("bye"));
    for _ in 0..100 {
        if frr_status(&bgp)["acknowledged"] == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(frr_status(&bgp)["acknowledged"], 2);
    enable(&mut bgp, Args(Default::default()), ConfigOp::Delete).unwrap();
    bgp.snmp_commit();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(query("snmpget", &frr_state).contains("No Such"));
    assert!(query("snmpget", state).contains("INTEGER: 6"));
    bgp.snmp.path = None;
    bgp.snmp_commit();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(query("snmpget", state).contains("No Such"));
}

#[tokio::test]
async fn all_peer_columns_and_sparse_timers() {
    let (mut bgp, _) = fresh_bgp();
    let id = add_peer(&mut bgp, "192.0.2.9", V4U);
    let p = bgp.peers.get_mut_by_idx(id).unwrap();
    p.state = State::OpenConfirm;
    p.snmp.connection.version = 4;
    p.snmp.connection.remote_as = Some(65002);
    p.param.local_addr = Some("192.0.2.1:34567".parse().unwrap());
    p.param.remote_addr = Some("192.0.2.9:179".parse().unwrap());
    p.config.timer.orig_interval = Some(15);
    p.config.timer.hold_time = Some(0);
    let mib = Sample::capture(&bgp).mib();
    for column in 1..=24 {
        assert!(
            mib.entries.contains_key(&cell(column, ADDR)),
            "missing column {column}"
        );
    }
    for (col, n) in [
        (4, 4),
        (6, 34567),
        (8, 179),
        (17, 30),
        (18, 0),
        (19, 0),
        (20, 0),
        (21, 0),
        (22, 15),
        (23, 30),
    ] {
        assert_eq!(mib.entries[&cell(col, ADDR)], Value::Integer(n));
    }
    assert_eq!(mib.entries[&cell(24, ADDR)], Value::Gauge(0));
    let p = bgp.peers.get_mut_by_idx(id).unwrap();
    p.config.timer.orig_interval = None;
    p.config.timer.min_adv_interval = Some(0);
    let mib = Sample::capture(&bgp).mib();
    for col in [22, 23] {
        assert!(mib.objects.contains(&name(&[3, 1, col])));
        assert!(!mib.entries.contains_key(&cell(col, ADDR)));
    }
}

// The real SNMPv3 client and master walk a synthetic peer population.
// Keep the timing diagnostic out of the ordinary test suite.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run tests/bgp-snmp/net-snmp.sh --scale"]
async fn net_snmp_scale() {
    let (mut bgp, _) = fresh_bgp();
    for i in 1..=4096 {
        let ip = IpAddr::V4(Ipv4Addr::from(0x0a000000u32 + i));
        let mut p = Peer::new(
            0,
            bgp.asn,
            bgp.router_id,
            65001,
            ip,
            None,
            bgp.tx.clone(),
            bgp.ctx.clone(),
        );
        p.state = State::Established;
        p.snmp.connection.version = 4;
        p.snmp.connection.remote_as = Some(65001);
        p.config.timer.orig_interval = Some(15);
        bgp.peers.insert(ip, p);
    }
    let start = Instant::now();
    let sample = Sample::capture(&bgp);
    let capture = start.elapsed();
    let start = Instant::now();
    let mib = sample.mib();
    let build = start.elapsed();
    assert_eq!(mib.entries.len(), 4096 * 24 + 3);
    drop(mib);
    eprintln!("4096 peers, sample {capture:?}, index {build:?}");
    bgp.snmp.path = Some(std::env::var("TEST_AGENTX_SOCKET").unwrap());
    bgp.snmp_commit();
    for _ in 0..100 {
        if bgp.peers.snmp.as_ref().unwrap().notifications.status().0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    for _ in 0..3 {
        let start = Instant::now();
        let mut command = tokio::process::Command::new("snmpbulkwalk");
        command.args([
            "-Cr25",
            "-Oqv",
            "-v3",
            &std::env::var("TEST_SNMP_TARGET").unwrap(),
            ".1.3.6.1.2.1.15.3.1.2",
        ]);
        let walk = command.output();
        tokio::pin!(walk);
        let output = loop {
            tokio::select! {
                result = &mut walk => break result.unwrap(),
                _ = tick.tick() => bgp.snmp_tick(),
            }
        };
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let values = String::from_utf8(output.stdout).unwrap();
        assert_eq!(values.lines().filter(|v| *v == "6").count(), 4096);
        eprintln!("state walk {:?}", start.elapsed());
    }
}
