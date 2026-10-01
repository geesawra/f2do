//go:build tamago || armorytest

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"

	"go.uber.org/zap"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	deviceHostname = armoryHostname + "."
	mdnsPort       = 5353
)

var mdnsAddress = tcpip.AddrFrom4([4]byte{224, 0, 0, 251})

type mdnsService struct {
	cancel  context.CancelFunc
	mdns    net.PacketConn
	network *logNetwork
	wg      sync.WaitGroup
	once    sync.Once
}

// startMDNS resolves the device hostname on its statically configured USB link.
func startMDNS(ethernet *ethernetAdapter, logger *zap.SugaredLogger) (io.Closer, error) {
	network, ok := ethernet.stack.(*logNetwork)
	if !ok {
		return nil, fmt.Errorf("USB mDNS requires the device TCP/IP stack")
	}
	if logger == nil {
		logger = zap.NewNop().Sugar()
	}
	routes := network.stack.GetRouteTable()
	routes = append(routes, tcpip.Route{Destination: mdnsAddress.WithPrefix().Subnet(), NIC: logNICID})
	network.stack.SetRouteTable(routes)
	if err := network.stack.JoinGroup(ipv4.ProtocolNumber, logNICID, mdnsAddress); err != nil {
		return nil, fmt.Errorf("join USB mDNS group: %s", err)
	}
	mdns, err := serviceUDP(network)
	if err != nil {
		network.stack.LeaveGroup(ipv4.ProtocolNumber, logNICID, mdnsAddress)
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	services := &mdnsService{cancel: cancel, mdns: mdns, network: network}
	services.wg.Add(2)
	responder := &mdnsResponder{network: network, ethernet: ethernet, conn: mdns, logger: logger}
	go func() {
		defer services.wg.Done()
		responder.serve(ctx)
	}()
	go func() {
		defer services.wg.Done()
		responder.announce(ctx)
	}()
	return services, nil
}

func serviceUDP(network *logNetwork) (net.PacketConn, error) {
	queue := &waiter.Queue{}
	endpoint, err := network.stack.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, queue)
	if err != nil {
		return nil, fmt.Errorf("open USB mDNS socket: %s", err)
	}
	endpoint.SocketOptions().SetMulticastLoop(false)
	for _, option := range []tcpip.SockOptInt{tcpip.MulticastTTLOption, tcpip.IPv4TTLOption} {
		if err := endpoint.SetSockOptInt(option, 255); err != nil {
			endpoint.Close()
			return nil, fmt.Errorf("set mDNS IP TTL: %s", err)
		}
	}
	if err := endpoint.SetSockOpt(&tcpip.MulticastInterfaceOption{NIC: logNICID}); err != nil {
		endpoint.Close()
		return nil, fmt.Errorf("set mDNS interface: %s", err)
	}
	// Bind all local destinations to accept both multicast and unicast queries.
	if err := endpoint.Bind(tcpip.FullAddress{NIC: logNICID, Port: mdnsPort}); err != nil {
		endpoint.Close()
		return nil, fmt.Errorf("bind USB mDNS socket: %s", err)
	}
	return gonet.NewUDPConn(queue, endpoint), nil
}

func (services *mdnsService) Close() error {
	services.once.Do(func() {
		services.cancel()
		_ = services.mdns.Close()
		services.wg.Wait()
		services.network.stack.LeaveGroup(ipv4.ProtocolNumber, logNICID, mdnsAddress)
	})
	return nil
}
