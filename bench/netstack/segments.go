package main

import (
	"context"
	"encoding/binary"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// The virtio-net header that the kernel puts before every packet of a TUN interface with
// IFF_VNET_HDR, in the byte order of the host (include/uapi/linux/virtio_net.h).
const (
	vnetHeaderSize = 10
	vnetNeedsCsum  = 1
	vnetGSOTCPv4   = 1
	vnetGSOTCPv6   = 4
)

const (
	// The largest segment that goes either way.
	segmentMaxSize = 65536
	// How many packets netstack may queue for the interface before it drops them.
	queueLength = 1024
)

// segments is netstack's link on a TUN interface with a virtio-net header before every
// packet: it hands segments of 64 KiB to the kernel and takes them from it, and leaves the
// checksums to the kernel as the kernel leaves them to it. Netstack's fdbased endpoint does
// that only on sockets.
type segments struct {
	*channel.Endpoint
}

// newSegments starts the link on the descriptor of the interface.
func newSegments(fd int) *segments {
	endpoint := channel.New(queueLength, mtu, "")
	endpoint.SupportedGSOKind = stack.HostGSOSupported
	endpoint.LinkEPCapabilities = stack.CapabilityRXChecksumOffload
	link := &segments{endpoint}
	go link.receive(fd)
	go link.send(fd)
	return link
}

// GSOMaxSize implements stack.GSOEndpoint.
func (*segments) GSOMaxSize() uint32 {
	return segmentMaxSize
}

// receive hands netstack every IPv4 packet the kernel writes to the interface.
func (link *segments) receive(fd int) {
	frame := make([]byte, vnetHeaderSize+segmentMaxSize)
	for {
		read, err := unix.Read(fd, frame)
		must("reading from the interface", err)
		packet := frame[vnetHeaderSize:read]
		if len(packet) == 0 || packet[0]>>4 != 4 {
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
		link.InjectInbound(ipv4.ProtocolNumber, pkt)
		pkt.DecRef()
	}
}

// send writes what netstack sends to the interface, each packet behind a header that tells
// the kernel how to cut it and where its checksum goes.
func (link *segments) send(fd int) {
	var vnet [vnetHeaderSize]byte
	for {
		pkt := link.ReadContext(context.Background())
		clear(vnet[:])
		if gso := pkt.GSOOptions; gso.Type != stack.GSONone {
			binary.NativeEndian.PutUint16(vnet[2:], uint16(pkt.HeaderSize()))
			if gso.NeedsCsum {
				vnet[0] = vnetNeedsCsum
				binary.NativeEndian.PutUint16(vnet[6:], gso.L3HdrLen)
				binary.NativeEndian.PutUint16(vnet[8:], gso.CsumOffset)
			}
			if pkt.Data().Size() > int(gso.MSS) {
				switch gso.Type {
				case stack.GSOTCPv4:
					vnet[1] = vnetGSOTCPv4
				case stack.GSOTCPv6:
					vnet[1] = vnetGSOTCPv6
				}
				binary.NativeEndian.PutUint16(vnet[4:], gso.MSS)
			}
		}
		_, err := unix.Writev(fd, append([][]byte{vnet[:]}, pkt.AsSlices()...))
		pkt.DecRef()
		must("writing to the interface", err)
	}
}
