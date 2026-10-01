//go:build tamago || armorytest

package main

import (
	"fmt"
	"net"
	"net/netip"

	"go.uber.org/zap"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	logDeviceAddress = "10.0.0.1/24"
	logDeviceMAC     = "1a:55:89:a2:69:41"
	logHTTPPort      = 443
	logNICID         = 1
	logNetworkMTU    = 1500
)

// logNetwork connects ECM Ethernet frames to the same pure-Go TCP/IP stack
// used by usbarmory's example. gonet supplies an ordinary net.Listener to HTTP.
type logNetwork struct {
	stack *stack.Stack
	link  *channel.Endpoint
	ip    tcpip.Address
}

func newLogNetwork(logger *zap.SugaredLogger) (*ethernetAdapter, net.Listener, error) {
	mac, err := net.ParseMAC(logDeviceMAC)
	if err != nil {
		return nil, nil, err
	}
	network, err := newLogStack(netip.MustParsePrefix(logDeviceAddress), mac)
	if err != nil {
		return nil, nil, err
	}
	listener, err := network.listen(logHTTPPort)
	if err != nil {
		network.stack.Close()
		return nil, nil, err
	}
	return newEthernetAdapter(network, logger), listener, nil
}

func newLogStack(address netip.Prefix, mac net.HardwareAddr) (*logNetwork, error) {
	if !address.IsValid() || !address.Addr().Is4() || len(mac) != 6 {
		return nil, fmt.Errorf("USB logs require an IPv4 prefix and a six-byte MAC")
	}
	network := &logNetwork{
		stack: stack.New(stack.Options{
			NetworkProtocols: []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{
				tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4,
			},
		}),
		link: channel.New(64, logNetworkMTU, tcpip.LinkAddress(mac)),
		ip:   tcpip.AddrFrom4(address.Addr().As4()),
	}
	network.link.LinkEPCapabilities |= stack.CapabilityResolutionRequired
	if err := network.stack.CreateNIC(logNICID, network.link); err != nil {
		network.stack.Close()
		return nil, fmt.Errorf("create USB log NIC: %s", err)
	}
	addr := tcpip.AddressWithPrefix{Address: network.ip, PrefixLen: address.Bits()}
	if err := network.stack.AddProtocolAddress(logNICID, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber, AddressWithPrefix: addr,
	}, stack.AddressProperties{}); err != nil {
		network.stack.Close()
		return nil, fmt.Errorf("configure USB log IP: %s", err)
	}
	// This USB link needs only the directly connected host, without a gateway.
	network.stack.SetRouteTable([]tcpip.Route{{Destination: addr.Subnet(), NIC: logNICID}})
	return network, nil
}

func (n *logNetwork) listen(port uint16) (net.Listener, error) {
	return gonet.ListenTCP(n.stack, tcpip.FullAddress{
		NIC: logNICID, Addr: n.ip, Port: port,
	}, ipv4.ProtocolNumber)
}

func (n *logNetwork) WriteOutboundPacket(out []byte) (int, error) {
	packet := n.link.Read()
	if packet == nil {
		return 0, nil
	}
	defer packet.DecRef()
	if size := header.EthernetMinimumSize + packet.Size(); size > len(out) {
		return 0, fmt.Errorf("ethernet frame needs %d bytes, buffer has %d", size, len(out))
	}
	header.Ethernet(out).Encode(&header.EthernetFields{
		SrcAddr: n.link.LinkAddress(), DstAddr: packet.EgressRoute.RemoteLinkAddress,
		Type: packet.NetworkProtocolNumber,
	})
	size := header.EthernetMinimumSize
	for _, part := range packet.AsSlices() {
		size += copy(out[size:], part)
	}
	return size, nil
}

func (n *logNetwork) RecvInboundPacket(in []byte) error {
	if len(in) < header.EthernetMinimumSize {
		return fmt.Errorf("ethernet frame has only %d bytes", len(in))
	}
	ethernet := header.Ethernet(in)
	// MakeWithData copies the frame before the USB driver reuses its DMA buffer.
	packet := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.EthernetMinimumSize,
		Payload:            buffer.MakeWithData(in[header.EthernetMinimumSize:]),
	})
	defer packet.DecRef()
	copy(packet.LinkHeader().Push(header.EthernetMinimumSize), ethernet)
	n.link.InjectInbound(ethernet.Type(), packet)
	return nil
}
