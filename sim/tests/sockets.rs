//! The answers of the stack to echo requests, and what sockets take at the memory limit.

use tcpip::wire::{icmpv4, icmpv6, protocol};
use tcpip::{DropReason, Interface, Local, Stack, UdpOptions};
use tcpip_sim::Script;
use tcpip_sim::packet::{self, Ip, Transport, echo_request, udp};

fn drops(script: &Script, reason: DropReason) -> u64 {
    script.stack.stats().dropped(reason)
}

#[test]
fn an_echo_request_that_arrives_in_fragments_is_answered_in_fragments() {
    for (peer, local) in [(Script::peer_v4(), Script::local_v4()), (Script::peer_v6(), Script::local_v6())] {
        let mut script = Script::new();
        let data: Vec<u8> = (0..3000u32).map(|index| (index * 7) as u8).collect();
        for piece in packet::fragments(&echo_request(peer, local, 3, 4, &data), 1024, 6) {
            script.inject(&piece);
        }
        // Three packets, which make the reply with the data of the request.
        let mut answer = Vec::new();
        let mut count = 0;
        while let Some((_, sent)) = script.next_sent() {
            assert!(sent.bytes.len() <= 1500);
            let headers = if peer.is_ipv4() { 20 } else { 48 };
            answer.extend_from_slice(&sent.bytes[headers..]);
            count += 1;
        }
        assert_eq!(count, 3);
        let whole = Ip::new(local, peer, if peer.is_ipv4() { protocol::ICMP } else { protocol::ICMPV6 }).build(&answer);
        match packet::parse(&whole).transport {
            Transport::Icmpv4(message, echoed) => assert!(message == icmpv4::Message::EchoReply { id: 3, seq: 4 } && echoed == data),
            Transport::Icmpv6(message, echoed) => assert!(message == icmpv6::Message::EchoReply { id: 3, seq: 4 } && echoed == data),
            other => panic!("{other:?}"),
        }
        assert_eq!((script.stack.memory_used(), script.stack.stats().dropped_total()), (0, 0));
    }
}

#[test]
fn at_the_memory_limit_sockets_take_nothing_more() {
    const LIMIT: u64 = 20_000;
    let mut script = Script::with_stack(Stack::builder().memory_limit(LIMIT), Interface::ip());
    // Datagrams that nobody reads fill the memory of the stack.
    let datagrams = script.stack.udp_bind(Local::Port(53), UdpOptions::default()).unwrap();
    let datagram = udp("10.0.0.2:4000".parse().unwrap(), "10.0.0.1:53".parse().unwrap(), &[1u8; 1000]);
    while script.stack.memory_used() < LIMIT {
        script.inject(&datagram);
    }
    let used = script.stack.memory_used();
    assert!(used < LIMIT + 1200, "one datagram at most goes past the limit: {used}");
    // At the limit the next one is dropped.
    script.inject(&datagram);
    script.expect_nothing();
    assert_eq!((drops(&script, DropReason::MemoryLimit), script.stack.memory_used()), (1, used));
    // Below it they are taken again.
    while datagrams.try_recv().is_ok() {}
    script.inject(&datagram);
    assert_eq!(&datagrams.try_recv().unwrap().payload[..], &[1u8; 1000][..]);
    assert_eq!(drops(&script, DropReason::MemoryLimit), 1);
}
