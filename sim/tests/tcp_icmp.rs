//! The size of the packets a path takes: what the interface takes.

use tcpip::wire::tcp::Flags;
use tcpip_sim::packet::Segment;
use tcpip_sim::{Peer, Script};

const ACK: Flags = Flags::ACK;

/// The segments with data that the stack has sent since the script last looked.
fn data(script: &mut Script, peer: &mut Peer) -> Vec<Segment> {
    let mut segments = Vec::new();
    while script.next_sent_pending() {
        let segment = peer.expect(script);
        if !segment.data.is_empty() {
            segments.push(segment);
        }
    }
    segments
}

#[test]
fn the_segments_follow_the_mtu_of_the_interface() {
    let (mut script, mut peer, stream) = Script::established();
    script.write(&stream, &[5u8; 1460]);
    assert_eq!(data(&mut script, &mut peer)[0].data.len(), 1460);
    peer.send(&mut script, ACK, b"");
    script.interface.set_mtu(1300).unwrap();
    script.write(&stream, &[5u8; 2000]);
    let sent = data(&mut script, &mut peer);
    assert_eq!(sent[0].data.len(), 1260);
    assert_eq!((stream.info().mss, stream.info().path_mtu), (1260, 1300));
    // And back up again.
    peer.send(&mut script, ACK, b"");
    data(&mut script, &mut peer);
    script.interface.set_mtu(1500).unwrap();
    peer.send(&mut script, ACK, b"");
    script.write(&stream, &[5u8; 3000]);
    assert_eq!(data(&mut script, &mut peer)[0].data.len(), 1460);
}
