//go:build armorytest && !tamago

package main

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

func mdnsQuery(t *testing.T, hostname string, kind dnsmessage.Type, class dnsmessage.Class) dnsmessage.Message {
	t.Helper()
	name, err := dnsmessage.NewName(hostname)
	if err != nil {
		t.Fatal(err)
	}
	return dnsmessage.Message{Header: dnsmessage.Header{ID: 1234}, Questions: []dnsmessage.Question{{Name: name, Type: kind, Class: class}}}
}

func unpackMDNS(t *testing.T, packet []byte) dnsmessage.Message {
	t.Helper()
	var message dnsmessage.Message
	if err := message.Unpack(packet); err != nil {
		t.Fatal(err)
	}
	return message
}

func TestMDNSReplies(t *testing.T) {
	address := [4]byte{10, 0, 0, 1}
	for _, test := range []struct {
		name    string
		class   dnsmessage.Class
		legacy  bool
		unicast bool
	}{
		{name: "multicast", class: dnsmessage.ClassINET},
		{name: "QU", class: dnsmessage.ClassINET | 0x8000, unicast: true},
		{name: "legacy", class: dnsmessage.ClassINET, legacy: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			query := mdnsQuery(t, "F2DO.local.", dnsmessage.TypeA, test.class)
			packet, unicast, err := mdnsReply(query, address, test.legacy)
			if err != nil || unicast != test.unicast {
				t.Fatalf("reply: unicast=%v err=%v", unicast, err)
			}
			response := unpackMDNS(t, packet)
			if !response.Response || !response.Authoritative || len(response.Answers) != 1 {
				t.Fatalf("response header/answers: %+v", response)
			}
			answer := response.Answers[0]
			body, ok := answer.Body.(*dnsmessage.AResource)
			if !ok || body.A != address || answer.Header.Name.String() != deviceHostname {
				t.Fatalf("hostname answer: %+v", answer)
			}
			if test.legacy {
				if response.ID != query.ID || len(response.Questions) != 1 || answer.Header.TTL != 10 || answer.Header.Class != dnsmessage.ClassINET {
					t.Fatalf("legacy response rules: %+v", response)
				}
			} else if response.ID != 0 || len(response.Questions) != 0 || answer.Header.TTL != mdnsRecordTTL || answer.Header.Class != dnsmessage.ClassINET|0x8000 {
				t.Fatalf("mDNS response rules: %+v", response)
			}
		})
	}
}

func TestMDNSQuestionMatchingAndKnownAnswers(t *testing.T) {
	address := [4]byte{10, 0, 0, 1}
	for _, query := range []dnsmessage.Message{
		mdnsQuery(t, "another.local.", dnsmessage.TypeA, dnsmessage.ClassINET),
		mdnsQuery(t, deviceHostname, dnsmessage.TypeAAAA, dnsmessage.ClassINET),
		mdnsQuery(t, deviceHostname, dnsmessage.TypeA, dnsmessage.ClassCHAOS),
	} {
		if packet, _, err := mdnsReply(query, address, false); err != nil || packet != nil {
			t.Fatalf("answered unrelated question: %x err=%v", packet, err)
		}
	}
	query := mdnsQuery(t, deviceHostname, dnsmessage.TypeALL, dnsmessage.ClassANY)
	query.Answers = []dnsmessage.Resource{mdnsRecord(address, mdnsRecordTTL/2, false)}
	if packet, _, err := mdnsReply(query, address, false); err != nil || packet != nil {
		t.Fatalf("known-answer suppression: %x err=%v", packet, err)
	}
	query.Answers[0].Header.TTL--
	if packet, _, err := mdnsReply(query, address, false); err != nil || packet == nil {
		t.Fatalf("did not refresh expired known answer: %x err=%v", packet, err)
	}
}

func TestMDNSProbingAndConflicts(t *testing.T) {
	address := [4]byte{10, 0, 0, 1}
	packet, err := mdnsProbe(address)
	if err != nil {
		t.Fatal(err)
	}
	probe := unpackMDNS(t, packet)
	if probe.Response || len(probe.Questions) != 1 || probe.Questions[0].Type != dnsmessage.TypeALL || probe.Questions[0].Class != dnsmessage.ClassINET|0x8000 || len(probe.Authorities) != 1 || probe.Authorities[0].Header.Class != dnsmessage.ClassINET {
		t.Fatalf("probe does not propose the unique hostname: %+v", probe)
	}
	if mdnsConflict(probe, address, true) {
		t.Fatal("identical probe was treated as a conflict")
	}
	probe.Authorities[0] = mdnsRecord([4]byte{10, 0, 0, 2}, mdnsRecordTTL, false)
	if !mdnsConflict(probe, address, true) || mdnsConflict(probe, address, false) {
		t.Fatal("simultaneous probe did not lose to the later address, or established name was not defended")
	}
	probe.Authorities[0] = mdnsRecord([4]byte{10, 0, 0, 0}, mdnsRecordTTL, false)
	if mdnsConflict(probe, address, true) {
		t.Fatal("simultaneous probe lost to an earlier address")
	}
	response := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Answers: []dnsmessage.Resource{mdnsRecord([4]byte{10, 0, 0, 2}, mdnsRecordTTL, true)}}
	if !mdnsConflict(response, address, true) || !mdnsConflict(response, address, false) {
		t.Fatal("conflicting established hostname was accepted")
	}
}

// Verify discovery through Ethernet, IPv4 multicast, and UDP rather than a
// loopback socket, including the RFC 6762 IP TTL on every device mDNS packet.
func TestMDNSOverEthernet(t *testing.T) {
	ethernet, listener, err := newLogNetwork(nil)
	if err != nil {
		t.Fatal(err)
	}
	device := ethernet.stack.(*logNetwork)
	mac, _ := net.ParseMAC(ethernetHostMAC)
	peer, err := newLogStack(netip.MustParsePrefix("10.0.0.2/24"), mac)
	if err != nil {
		t.Fatal(err)
	}
	peer.stack.SetRouteTable(append(peer.stack.GetRouteTable(), tcpip.Route{Destination: mdnsAddress.WithPrefix().Subnet(), NIC: logNICID}))
	if err := peer.stack.JoinGroup(ipv4.ProtocolNumber, logNICID, mdnsAddress); err != nil {
		t.Fatal(err)
	}
	client, err := serviceUDP(peer)
	if err != nil {
		t.Fatal(err)
	}
	services, err := startMDNS(ethernet, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		var frame [ethernetMaxFrameSize + 4]byte
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			for {
				n, err := peer.WriteOutboundPacket(frame[:])
				if err != nil {
					t.Error(err)
					return
				}
				if n == 0 {
					break
				}
				_, _ = ethernet.receive(frame[:n], nil)
			}
			for {
				out, err := ethernet.transmit(nil, nil)
				if err != nil {
					t.Error(err)
					return
				}
				if len(out) == 0 {
					break
				}
				if header.Ethernet(out).Type() == ipv4.ProtocolNumber {
					ip := header.IPv4(out[header.EthernetMinimumSize:])
					if ip.Protocol() == uint8(header.UDPProtocolNumber) && header.UDP(ip.Payload()).SourcePort() == mdnsPort {
						if ip.TTL() != 255 || ip.DestinationAddress() != mdnsAddress || !bytes.Equal([]byte(header.Ethernet(out).DestinationAddress()), []byte{1, 0, 0x5e, 0, 0, 0xfb}) {
							t.Errorf("mDNS multicast envelope: TTL=%d destination=%s MAC=%x", ip.TTL(), ip.DestinationAddress(), header.Ethernet(out).DestinationAddress())
							return
						}
					}
				}
				if err := peer.RecvInboundPacket(out); err != nil {
					t.Error(err)
					return
				}
			}
		}
	}()
	defer func() {
		cancel()
		<-pumpDone
		_ = services.Close()
		_ = client.Close()
		_ = listener.Close()
		device.stack.Close()
		device.stack.Wait()
		peer.stack.Close()
		peer.stack.Wait()
	}()
	if err := ethernet.setAlternate(ethernetDataInterface, 1); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(7 * time.Second)); err != nil {
		t.Fatal(err)
	}
	readAnswer := func() {
		t.Helper()
		var buffer [logNetworkMTU]byte
		for {
			size, source, err := client.ReadFrom(buffer[:])
			if err != nil {
				t.Fatal(err)
			}
			message := unpackMDNS(t, buffer[:size])
			if !message.Response {
				continue
			}
			if len(message.Answers) != 1 || message.Answers[0].Header.Name.String() != deviceHostname || message.Answers[0].Body.(*dnsmessage.AResource).A != device.ip.As4() || source.(*net.UDPAddr).Port != mdnsPort {
				t.Fatalf("unexpected mDNS response: %+v from %v", message, source)
			}
			return
		}
	}
	readAnswer() // First unsolicited announcement after successful probing.
	readAnswer() // Second announcement one second later.
	query := mdnsQuery(t, deviceHostname, dnsmessage.TypeA, dnsmessage.ClassINET)
	query.ID = 0
	packet, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.WriteTo(packet, &net.UDPAddr{IP: net.IP(mdnsAddress.AsSlice()), Port: mdnsPort}); err != nil {
		t.Fatal(err)
	}
	readAnswer() // Multicast answer to the actual host query.
}
