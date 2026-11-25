//! Listeners: which SYNs they take, and what an application learns of a connection on its
//! way in.

use tcpip::wire::tcp::Flags;
use tcpip::{DropReason, Error, Interface, ListenOptions, Local};
use tcpip_sim::{Peer, Script, now};

const ACK: Flags = Flags::ACK;
const SYN: Flags = Flags::SYN;

#[test]
fn a_listener_hands_over_finished_handshakes() {
    let mut script = Script::new();
    let listener = script.stack.tcp_listen(Local::Port(80), ListenOptions::default()).unwrap();
    let mut peer = Peer::v4(80);
    peer.wscale = Some(4);
    peer.sack = true;
    peer.send(&mut script, SYN, b"");
    assert_eq!(peer.expect(&mut script).flags, SYN | ACK);
    assert_eq!(listener.try_accept().err(), Some(Error::WouldBlock), "the handshake is not done");
    peer.send(&mut script, ACK, b"");
    // The application gets the connection with what its SYN said.
    let incoming = listener.try_accept().unwrap();
    assert_eq!((incoming.peer_addr(), incoming.local_addr()), (peer.addr, peer.stack));
    assert_eq!((incoming.mss(), incoming.window_scale(), incoming.sack_permitted(), incoming.timestamps()), (Some(1460), Some(4), true, false));
    assert_eq!(incoming.interface(), script.interface.id());
    let stream = now(incoming.accept()).unwrap();
    peer.send(&mut script, ACK | Flags::PSH, b"hello");
    assert_eq!(script.read(&stream), b"hello");
}

#[test]
fn a_listener_drops_syns_it_has_no_room_for() {
    let mut script = Script::new();
    let _listener = script.stack.tcp_listen(Local::Port(80), ListenOptions { backlog: 2, ..ListenOptions::default() }).unwrap();
    for port in [50_001, 50_002] {
        let mut peer = Peer::new(&format!("10.0.0.2:{port}"), "10.0.0.1:80");
        peer.send(&mut script, SYN, b"");
        assert_eq!(peer.expect(&mut script).flags, SYN | ACK);
    }
    Peer::v4(80).send(&mut script, SYN, b"");
    script.expect_nothing();
    assert_eq!((script.stack.connection_count(), script.stack.stats().dropped(DropReason::Backlog)), (2, 1));
}

#[test]
fn a_listener_for_everything_learns_what_was_dialed() {
    let mut script = Script::with(Interface::ip().any_address(true));
    let listener = script.stack.tcp_listen(Local::Any, ListenOptions::default()).unwrap();
    let mut peer = Peer::new("10.0.0.2:40000", "93.184.216.34:443");
    peer.send(&mut script, SYN, b"");
    // The answer comes from the address that was dialed.
    let answer = peer.expect(&mut script);
    assert_eq!(answer.flags, SYN | ACK);
    peer.send(&mut script, ACK, b"");
    let incoming = listener.try_accept().unwrap();
    assert_eq!(incoming.local_addr(), "93.184.216.34:443".parse().unwrap());
    let stream = now(incoming.accept()).unwrap();
    assert_eq!(stream.local_addr(), Ok("93.184.216.34:443".parse().unwrap()));
}
