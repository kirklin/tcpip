// The servers of `serve` on gVisor's netstack, for measuring both the same way.
//
//	netstack [--offload on|off]
//
// The interface `bench0` has 10.80.0.1/24 for the kernel; netstack has 10.80.0.2. On it:
//
//	5300  a sink: reads what comes
//	5301  a source: once the client has sent a byte, writes for as long as the connection lasts
//	5302  an echo: what comes goes back
//	5303  a sink for datagrams (UDP): counts what comes, and answers a datagram of four zero
//	      bytes with the count
//
// With `--offload off` the interface is driven through netstack's fdbased endpoint, one packet
// of the MTU at a time. With `--offload on` it is driven through the link of segments.go,
// which hands segments of 64 KiB to the kernel and takes them from it, and leaves the
// checksums to the kernel as the kernel leaves them to it. Prints `ready` once it listens.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	name   = "bench0"
	mtu    = 1500
	nic    = 1
	sink   = 5300
	source = 5301
	echo   = 5302
	// The port of the sink for datagrams, and how much memory the datagrams that wait for it
	// may hold.
	datagrams      = 5303
	datagramBuffer = 4 << 20
)

// must ends the program when a step that has to work does not.
func must(what string, err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", what, err)
		os.Exit(1)
	}
}

// openTun creates the interface and returns the descriptor of its one queue. With offload,
// every packet carries a virtio-net header, and the kernel may hand over segments larger
// than the MTU with their checksums left to be finished.
func openTun(offload bool) int {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR, 0)
	must("opening /dev/net/tun", err)
	request, err := unix.NewIfreq(name)
	must("naming the interface", err)
	flags := uint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if offload {
		flags |= unix.IFF_VNET_HDR
	}
	request.SetUint16(flags)
	must("creating the interface", unix.IoctlIfreq(fd, unix.TUNSETIFF, request))
	if offload {
		const features = unix.TUN_F_CSUM | unix.TUN_F_TSO4 | unix.TUN_F_TSO6
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETOFFLOAD, features)
		if errno != 0 {
			must("asking for segments", errno)
		}
	}
	return fd
}

// configure gives the kernel its address on the interface and brings the interface up.
func configure() {
	for _, args := range [][]string{
		{"addr", "add", "10.80.0.1/24", "dev", name},
		{"link", "set", name, "mtu", fmt.Sprint(mtu), "up"},
	} {
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			must(fmt.Sprintf("ip %v: %s", args, out), err)
		}
	}
}

// listen opens a listener of netstack's on a port and hands every connection to serve, with
// the endpoint under it for what the Go adapter does not reach.
func listen(s *stack.Stack, port uint16, serve func(conn net.Conn, endpoint tcpip.Endpoint)) {
	var queue waiter.Queue
	endpoint, problem := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &queue)
	if problem != nil {
		must("a TCP endpoint", fmt.Errorf("%v", problem))
	}
	if problem := endpoint.Bind(tcpip.FullAddress{NIC: nic, Port: port}); problem != nil {
		must("binding", fmt.Errorf("%v", problem))
	}
	if problem := endpoint.Listen(4096); problem != nil {
		must("listening", fmt.Errorf("%v", problem))
	}
	go func() {
		entry, notified := waiter.NewChannelEntry(waiter.ReadableEvents)
		queue.EventRegister(&entry)
		defer queue.EventUnregister(&entry)
		for {
			accepted, accepteds, problem := endpoint.Accept(nil)
			if _, waits := problem.(*tcpip.ErrWouldBlock); waits {
				<-notified
				continue
			}
			if problem != nil {
				continue
			}
			go serve(gonet.NewTCPConn(accepteds, accepted), accepted)
		}
	}()
}

// sinkDatagrams counts the datagrams that arrive on a port. One of four zero bytes asks for
// the count, which goes back to its sender as eight bytes.
func sinkDatagrams(s *stack.Stack, port uint16) {
	var queue waiter.Queue
	endpoint, problem := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &queue)
	if problem != nil {
		must("a UDP endpoint", fmt.Errorf("%v", problem))
	}
	if problem := endpoint.Bind(tcpip.FullAddress{NIC: nic, Port: port}); problem != nil {
		must("binding", fmt.Errorf("%v", problem))
	}
	endpoint.SocketOptions().SetReceiveBufferSize(datagramBuffer, false)
	conn := gonet.NewUDPConn(&queue, endpoint)
	go func() {
		buffer := make([]byte, 65536)
		var count uint64
		for {
			read, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			if read == 4 && buffer[0]|buffer[1]|buffer[2]|buffer[3] == 0 {
				var answer [8]byte
				binary.BigEndian.PutUint64(answer[:], count)
				_, _ = conn.WriteTo(answer[:], from)
			} else {
				count++
			}
		}
	}()
}

func main() {
	offload := flag.String("offload", "on", "on or off: segments of 64 KiB to and from the kernel")
	flag.Parse()
	segments := *offload == "on"
	fd := openTun(segments)
	configure()

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	// What deployments of netstack turn on: selective acknowledgments, CUBIC, and receive
	// buffers that grow with the connection.
	sack := tcpip.TCPSACKEnabled(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	cubic := tcpip.CongestionControlOption("cubic")
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &cubic)
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &moderate)

	var link stack.LinkEndpoint
	if segments {
		link = newSegments(fd)
	} else {
		must("a descriptor that does not wait", unix.SetNonblock(fd, true))
		endpoint, err := fdbased.New(&fdbased.Options{FDs: []int{fd}, MTU: mtu})
		must("the endpoint of the interface", err)
		link = endpoint
	}
	if problem := s.CreateNIC(nic, link); problem != nil {
		must("the interface of netstack", fmt.Errorf("%v", problem))
	}
	address := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4([4]byte{10, 80, 0, 2}).WithPrefix(),
	}
	if problem := s.AddProtocolAddress(nic, address, stack.AddressProperties{}); problem != nil {
		must("the address of netstack", fmt.Errorf("%v", problem))
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}})

	listen(s, sink, func(conn net.Conn, _ tcpip.Endpoint) {
		defer conn.Close()
		_, _ = io.CopyBuffer(io.Discard, conn, make([]byte, 256<<10))
	})
	listen(s, source, func(conn net.Conn, _ tcpip.Endpoint) {
		defer conn.Close()
		// The client says when to start: with many clients, all are connected first.
		if _, err := conn.Read(make([]byte, 1)); err != nil {
			return
		}
		block := make([]byte, 256<<10)
		for index := range block {
			block[index] = 0x5a
		}
		for {
			if _, err := conn.Write(block); err != nil {
				return
			}
		}
	})
	listen(s, echo, func(conn net.Conn, endpoint tcpip.Endpoint) {
		defer conn.Close()
		// What is written leaves at once, as on the echo of `serve`.
		endpoint.SocketOptions().SetDelayOption(false)
		buffer := make([]byte, 64<<10)
		for {
			read, err := conn.Read(buffer)
			if err != nil {
				return
			}
			if _, err := conn.Write(buffer[:read]); err != nil {
				return
			}
		}
	})
	sinkDatagrams(s, datagrams)
	fmt.Println("ready")

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	<-stop
	stats := s.Stats()
	fmt.Printf(
		"dropped %d packets at the interface, %d segments sent again, %d datagrams received and %d of them turned away by a full buffer\n",
		stats.DroppedPackets.Value(), stats.TCP.Retransmits.Value(), stats.UDP.PacketsReceived.Value(), stats.UDP.ReceiveBufferErrors.Value(),
	)
}
