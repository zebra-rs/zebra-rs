//! The key-chains the IS-IS instance of a VRF authenticates with. They were
//! asked for in the name of the default instance, which got the answer.

use std::collections::VecDeque;

use tokio::sync::mpsc::unbounded_channel;

use super::*;
use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
use crate::isis::link::{IsisLink, LinkConfig, LinkState, LinkTimer, config_hello_auth_key_chain};
use crate::policy::{KeyChainScope, Message as PolicyMsg, PolicyType};

type Handler = fn(&mut Isis, Args, ConfigOp) -> Option<()>;

/// Each of the three key-chains is asked for, and given back, under the
/// name the instance has with the policy actor.
#[tokio::test]
async fn an_instance_asks_for_key_chains_in_its_own_name() {
    let vrf = crate::isis::vrf::vrf_proto_label("red");
    for label in ["isis", vrf.as_str()] {
        let mut isis = fresh_isis();
        let (tx, mut policy) = unbounded_channel();
        isis.policy_tx = tx;
        isis.proto_label = label.to_string();
        let (ptx, _prx) = unbounded_channel();
        let mut link = IsisLink {
            ifindex: 7,
            ptx,
            _read_task: crate::context::Task::spawn(async {}),
            flags: netlink_packet_route::link::LinkFlags::empty(),
            circuit_id: 1,
            config: LinkConfig::default(),
            state: LinkState::default(),
            timer: LinkTimer::default(),
        };
        link.state.name = "eth0".to_string();
        isis.links.insert(7, link);

        let leaves: [(Handler, &[&str], usize, KeyChainScope); 3] = [
            (
                config_hello_auth_key_chain,
                &["eth0", "KC"],
                7,
                KeyChainScope::IsisIih,
            ),
            (
                config_area_password_key_chain,
                &["KC"],
                0,
                KeyChainScope::IsisAreaPw,
            ),
            (
                config_domain_password_key_chain,
                &["KC"],
                0,
                KeyChainScope::IsisDomainPw,
            ),
        ];
        for (handler, words, ident, scope) in leaves {
            let args = || Args(words.iter().map(|w| w.to_string()).collect::<VecDeque<_>>());
            handler(&mut isis, args(), ConfigOp::Set).unwrap();
            let Ok(PolicyMsg::Register {
                proto,
                name,
                ident: of,
                policy_type,
            }) = policy.try_recv()
            else {
                panic!("{label}: no Register for {scope:?}");
            };
            assert_eq!(
                (proto.as_str(), name.as_str(), of, policy_type),
                (label, "KC", ident, PolicyType::KeyChain(scope))
            );
            handler(&mut isis, args(), ConfigOp::Delete).unwrap();
            let Ok(PolicyMsg::Unregister {
                proto,
                name,
                ident: of,
                policy_type,
            }) = policy.try_recv()
            else {
                panic!("{label}: no Unregister for {scope:?}");
            };
            assert_eq!(
                (proto.as_str(), name.as_str(), of, policy_type),
                (label, "KC", ident, PolicyType::KeyChain(scope))
            );
        }
    }
}
