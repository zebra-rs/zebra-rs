//! One private AgentX socket and SNMPv3 profile per scenario. Only the
//! zebra-rs processes enter network namespaces. The master runs as the tester.
use super::{World, apply_config_command, netns};
use cucumber::{then, when};
use std::{fs, process::Stdio, time::Duration};
use tempfile::TempDir;
use tokio::{
    process::{Child, Command},
    time::sleep,
};

const ROOT: &str = ".1.3.6.1.2.1.15";
const PEER: &str = "192.0.2.2";

#[derive(Debug)]
pub(super) struct Lab {
    master: Child,
    _receiver: Child,
    dir: TempDir,
    target: String,
}

fn tool(dir: &TempDir, name: &str) -> Command {
    let mut cmd = Command::new(name);
    cmd.env("SNMPCONFPATH", dir.path())
        .env("SNMP_PERSISTENT_DIR", dir.path().join("persistent"))
        .env("MIBS", "")
        .kill_on_drop(true);
    cmd
}

fn master(dir: &TempDir) -> Child {
    tool(dir, "snmpd")
        .args(["-f", "-Lo", "-C", "-c"])
        .arg(dir.path().join("master.conf"))
        .arg("-p")
        .arg(dir.path().join("master.pid"))
        .stdout(Stdio::null())
        .spawn()
        .expect("start snmpd")
}

impl Lab {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("persistent")).unwrap();
        let setup = Command::new("bash")
            .arg("../tests/bgp-snmp/configure.sh")
            .arg(dir.path())
            .output()
            .await
            .unwrap();
        assert!(
            setup.status.success(),
            "{}",
            String::from_utf8_lossy(&setup.stderr)
        );
        let addresses = String::from_utf8(setup.stdout).unwrap();
        let (target, receiver) = addresses.trim().split_once(' ').unwrap();
        let receiver = tool(&dir, "snmptrapd")
            .args(["-f", "-Lo", "-On", "-C", "-c"])
            .arg(dir.path().join("receiver.conf"))
            .arg(receiver)
            .stdout(fs::File::create(dir.path().join("traps.log")).unwrap())
            .spawn()
            .expect("start snmptrapd");
        Self {
            master: master(&dir),
            _receiver: receiver,
            dir,
            target: target.to_owned(),
        }
    }

    async fn expect(&self, oid: &str, want: &str) {
        self.expect_context("", oid, want).await;
    }

    async fn expect_context(&self, context: &str, oid: &str, want: &str) {
        let mut last = String::new();
        for _ in 0..60 {
            let output = tool(&self.dir, "snmpget")
                .args([
                    "-Oqv",
                    "-v3",
                    "-n",
                    context,
                    "-r",
                    "0",
                    "-t",
                    "0.5",
                    &self.target,
                    oid,
                ])
                .output()
                .await
                .unwrap();
            if output.status.success() {
                last = String::from_utf8_lossy(&output.stdout).trim().to_owned();
                if last == want || (want == "absent" && last.contains("No Such")) {
                    return;
                }
            } else {
                last = String::from_utf8_lossy(&output.stderr).into_owned();
            }
            sleep(Duration::from_millis(500)).await;
        }
        panic!("{oid} expected {want}, got {last}");
    }
    async fn column(&self, col: u32, want: &str) {
        self.expect(&format!("{ROOT}.3.1.{col}.{PEER}"), want).await;
    }
}

#[when(expr = "I start SNMP monitoring in {string}")]
async fn start(world: &mut World, ns: String) {
    let lab = Lab::start().await;
    let socket = lab.dir.path().join("master");
    world.snmp = Some(lab);
    apply_config_command(
        world,
        format!("set router bgp snmp agentx socket {}", socket.display()),
        ns,
    )
    .await;
}

#[when("I restart the SNMP master")]
async fn restart(world: &mut World) {
    let lab = world.snmp.as_mut().unwrap();
    lab.master.kill().await.unwrap();
    lab.master = master(&lab.dir);
}

#[then(expr = "SNMP peer column {int} should become {string}")]
async fn column(world: &mut World, col: u32, want: String) {
    world.snmp.as_ref().unwrap().column(col, &want).await;
}

#[then("SNMP still exposes the router ID")]
async fn router_id(world: &mut World) {
    world
        .snmp
        .as_ref()
        .unwrap()
        .expect(&format!("{ROOT}.4.0"), "192.0.2.1")
        .await;
}

#[then("the SNMP subtree should disappear")]
async fn disabled(world: &mut World) {
    world
        .snmp
        .as_ref()
        .unwrap()
        .expect(&format!("{ROOT}.4.0"), "absent")
        .await;
}

async fn neighbor(world: &World, ns: &str) -> serde_json::Value {
    let output = netns::exec_in_netns(
        &world.ns(ns),
        "vtyctl",
        &["show", "-j", "show bgp neighbor"],
    )
    .await
    .unwrap();
    let mut peers: Vec<serde_json::Value> = serde_json::from_str(&output).unwrap();
    assert_eq!(peers.len(), 1);
    peers.pop().unwrap()
}

#[then(expr = "SNMP outbound UPDATEs match the received count in {string}")]
async fn outbound(world: &mut World, ns: String) {
    let peer = neighbor(world, &ns).await;
    let count = peer["count"]["update"]["rcvd"].as_u64().unwrap();
    assert!(count > 0);
    world
        .snmp
        .as_ref()
        .unwrap()
        .column(11, &count.to_string())
        .await;
}

#[then(expr = "SNMP agrees with the live peer in {string}")]
async fn live(world: &mut World, ns: String) {
    let lab = world.snmp.as_ref().unwrap();
    let peer = neighbor(world, &ns).await;
    assert_eq!(peer["address"], PEER);
    assert_eq!(peer["state"], "Established");
    let update_count = peer["count"]["update"]["rcvd"].as_u64().unwrap();
    assert!(update_count > 0, "z2 must advertise a network");
    let timer = &peer["timer"];
    lab.column(2, "6").await;
    lab.column(10, &update_count.to_string()).await;
    for (column, key) in [(5, "local_addr"), (7, "remote_addr")] {
        let addr: std::net::SocketAddr = timer[key].as_str().unwrap().parse().unwrap();
        lab.column(column, &addr.ip().to_string()).await;
        lab.column(column + 1, &addr.port().to_string()).await;
    }
    for (column, key) in [(18, "hold_time"), (19, "keepalive")] {
        lab.column(column, &timer[key].to_string()).await;
    }
}

#[then(expr = "the SNMP receiver has {int} notification for {string}")]
async fn notification(world: &mut World, count: usize, suffix: String) {
    let lab = world.snmp.as_ref().unwrap();
    let mut log = String::new();
    let trap = format!("OID: {ROOT}.{suffix}\t");
    for _ in 0..50 {
        log = fs::read_to_string(lab.dir.path().join("traps.log")).unwrap();
        let found: Vec<_> = log.lines().filter(|line| line.contains(&trap)).collect();
        if found.len() >= count {
            assert_eq!(found.len(), count, "{log}");
            let line = found[0];
            assert_eq!(
                line.contains(&format!("{ROOT}.3.1.7.{PEER} = IpAddress: {PEER}")),
                suffix.starts_with('0'),
                "{line}"
            );
            assert!(line.contains(&format!("{ROOT}.3.1.14.{PEER} = ")), "{line}");
            let state = if suffix.ends_with('1') { 6 } else { 1 };
            assert!(
                line.contains(&format!("{ROOT}.3.1.2.{PEER} = INTEGER: {state}")),
                "{line}"
            );
            return;
        }
        sleep(Duration::from_millis(200)).await;
    }
    panic!("missing {trap} in {log}");
}

#[then(expr = "SNMP context {string} should expose router ID {string}")]
async fn context_id(world: &mut World, context: String, want: String) {
    world
        .snmp
        .as_ref()
        .unwrap()
        .expect_context(&context, &format!("{ROOT}.4.0"), &want)
        .await;
}

#[then("SNMP keeps overlapping peers separate")]
async fn overlap(world: &mut World) {
    let lab = world.snmp.as_ref().unwrap();
    lab.expect_context("blue", &format!("{ROOT}.3.1.15.{PEER}"), "0")
        .await;
    lab.column(15, "1").await;
    // Identical FRR indexes for independent sessions in each context.
    let oid = format!(".1.3.6.1.3.5.1.1.2.1.10.1.1.{PEER}");
    lab.expect(&oid, "65002").await;
    lab.expect_context("blue", &oid, "65003").await;
}

const AF_ENTRY: &str = ".1.3.6.1.4.1.32473.1.4.1";

#[then(expr = "SNMP IPv4 prefix counts should become {int} received and {int} advertised")]
async fn prefix_counts(world: &mut World, received: u32, advertised: u32) {
    let lab = world.snmp.as_ref().unwrap();
    for (col, n) in [(3, received), (4, advertised)] {
        lab.expect(&format!("{AF_ENTRY}.{col}.1.4.{PEER}.1.1"), &n.to_string())
            .await;
    }
}

#[then("the SNMP IPv4 prefix row should disappear")]
async fn prefix_row_down(world: &mut World) {
    let lab = world.snmp.as_ref().unwrap();
    for col in [3, 4] {
        lab.expect(&format!("{AF_ENTRY}.{col}.1.4.{PEER}.1.1"), "absent")
            .await;
    }
}
