//go:build tamago || armorytest

package main

import (
	"bytes"
	"context"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
	"golang.org/x/net/dns/dnsmessage"
)

const mdnsRecordTTL = 120

type mdnsResponder struct {
	network  *logNetwork
	ethernet *ethernetAdapter
	conn     net.PacketConn
	logger   *zap.SugaredLogger

	mu            sync.Mutex
	probing       bool
	ready         bool
	conflict      bool
	lastMulticast time.Time
}

func (r *mdnsResponder) serve(ctx context.Context) {
	var buffer [logNetworkMTU]byte
	prefix := netip.MustParsePrefix(logDeviceAddress)
	for {
		size, source, err := r.conn.ReadFrom(buffer[:])
		if err != nil {
			if ctx.Err() == nil {
				r.logger.Warnw("USB mDNS responder stopped", "error", err)
			}
			return
		}
		peer, ok := source.(*net.UDPAddr)
		if !ok || !r.ethernet.active.Load() {
			continue
		}
		address, ok := netip.AddrFromSlice(peer.IP)
		if !ok || !prefix.Contains(address.Unmap()) {
			continue
		}
		var query dnsmessage.Message
		if err := query.Unpack(buffer[:size]); err != nil || query.OpCode != 0 || query.RCode != dnsmessage.RCodeSuccess {
			continue
		}
		r.mu.Lock()
		if (r.probing || r.ready) && mdnsConflict(query, r.network.ip.As4(), r.probing) {
			r.conflict, r.ready = true, false
		}
		ready, recent := r.ready, time.Since(r.lastMulticast) < mdnsRecordTTL*time.Second/4
		r.mu.Unlock()
		if !ready || query.Response {
			continue
		}
		reply, unicast, err := mdnsReply(query, r.network.ip.As4(), peer.Port != mdnsPort)
		if err != nil || reply == nil {
			continue
		}
		destination := &net.UDPAddr{IP: net.IP(mdnsAddress.AsSlice()), Port: mdnsPort}
		if peer.Port != mdnsPort || unicast && (recent || len(query.Authorities) != 0) {
			destination = peer
		}
		r.send(ctx, reply, destination)
	}
}

// announce follows RFC 6762 section 8: probe a unique name three times before
// announcing it. A conflict disables this fixed hostname until the next USB
// activation; changing it would also change the certificate and WebAuthn RP.
func (r *mdnsResponder) announce(ctx context.Context) {
	for ctx.Err() == nil {
		for !r.ethernet.active.Load() {
			if !serviceDelay(ctx, 100*time.Millisecond) {
				return
			}
		}
		r.mu.Lock()
		r.ready, r.probing, r.conflict = false, false, false
		r.mu.Unlock()
		if !serviceDelay(ctx, time.Duration(rand.IntN(251))*time.Millisecond) {
			return
		}
		probe, _ := mdnsProbe(r.network.ip.As4())
		r.mu.Lock()
		r.probing = true
		r.mu.Unlock()
		for range 3 {
			if !r.ethernet.active.Load() || r.hasConflict() {
				break
			}
			r.send(ctx, probe, &net.UDPAddr{IP: net.IP(mdnsAddress.AsSlice()), Port: mdnsPort})
			if !serviceDelay(ctx, 250*time.Millisecond) {
				return
			}
		}
		r.mu.Lock()
		r.probing = false
		r.ready = r.ethernet.active.Load() && !r.conflict
		ready := r.ready
		r.mu.Unlock()
		if ready {
			announcement, _ := mdnsAnnouncement(r.network.ip.As4(), mdnsRecordTTL)
			for range 2 {
				if !r.ethernet.active.Load() || r.hasConflict() {
					break
				}
				r.send(ctx, announcement, &net.UDPAddr{IP: net.IP(mdnsAddress.AsSlice()), Port: mdnsPort})
				if !serviceDelay(ctx, time.Second) {
					return
				}
			}
		}
		for r.ethernet.active.Load() && !r.hasConflict() {
			if !serviceDelay(ctx, 100*time.Millisecond) {
				return
			}
		}
		r.mu.Lock()
		r.ready, r.probing = false, false
		conflict := r.conflict
		r.mu.Unlock()
		if conflict {
			r.logger.Warn("f2do.local is already in use on the USB link; mDNS disabled until reconnect")
			for r.ethernet.active.Load() {
				if !serviceDelay(ctx, 100*time.Millisecond) {
					return
				}
			}
		}
	}
}

func (r *mdnsResponder) hasConflict() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.conflict
}

func (r *mdnsResponder) send(ctx context.Context, payload []byte, destination *net.UDPAddr) {
	if _, err := r.conn.WriteTo(payload, destination); err != nil {
		if ctx.Err() == nil {
			r.logger.Warnw("send USB mDNS message", "error", err)
		}
		return
	}
	if destination.IP.Equal(net.IP(mdnsAddress.AsSlice())) {
		r.mu.Lock()
		r.lastMulticast = time.Now()
		r.mu.Unlock()
	}
}

func serviceDelay(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func mdnsRecord(address [4]byte, ttl uint32, cacheFlush bool) dnsmessage.Resource {
	name, _ := dnsmessage.NewName(deviceHostname)
	class := dnsmessage.ClassINET
	if cacheFlush {
		class |= 0x8000
	}
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: class, TTL: ttl},
		Body:   &dnsmessage.AResource{A: address},
	}
}

func mdnsProbe(address [4]byte) ([]byte, error) {
	name, _ := dnsmessage.NewName(deviceHostname)
	message := dnsmessage.Message{
		Questions:   []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeALL, Class: dnsmessage.ClassINET | 0x8000}},
		Authorities: []dnsmessage.Resource{mdnsRecord(address, mdnsRecordTTL, false)},
	}
	return message.Pack()
}

func mdnsAnnouncement(address [4]byte, ttl uint32) ([]byte, error) {
	message := dnsmessage.Message{
		Header:  dnsmessage.Header{Response: true, Authoritative: true},
		Answers: []dnsmessage.Resource{mdnsRecord(address, ttl, true)},
	}
	return message.Pack()
}

func mdnsReply(query dnsmessage.Message, address [4]byte, legacy bool) ([]byte, bool, error) {
	if query.Response || query.OpCode != 0 || query.RCode != dnsmessage.RCodeSuccess {
		return nil, false, nil
	}
	matched, unicast := false, true
	for _, question := range query.Questions {
		class := question.Class &^ 0x8000
		if !strings.EqualFold(question.Name.String(), deviceHostname) || (question.Type != dnsmessage.TypeA && question.Type != dnsmessage.TypeALL) || (class != dnsmessage.ClassINET && class != dnsmessage.ClassANY) {
			continue
		}
		matched = true
		unicast = unicast && question.Class&0x8000 != 0
	}
	if !matched {
		return nil, false, nil
	}
	if !legacy {
		for _, answer := range query.Answers {
			body, ok := answer.Body.(*dnsmessage.AResource)
			if ok && strings.EqualFold(answer.Header.Name.String(), deviceHostname) && answer.Header.Class&^0x8000 == dnsmessage.ClassINET && body.A == address && answer.Header.TTL >= mdnsRecordTTL/2 {
				return nil, false, nil
			}
		}
	}
	response := dnsmessage.Message{Header: dnsmessage.Header{Response: true, Authoritative: true}}
	ttl := uint32(mdnsRecordTTL)
	if legacy {
		response.ID = query.ID
		response.Questions = query.Questions
		ttl = 10
	}
	response.Answers = []dnsmessage.Resource{mdnsRecord(address, ttl, !legacy)}
	packet, err := response.Pack()
	return packet, unicast, err
}

func mdnsConflict(message dnsmessage.Message, address [4]byte, probing bool) bool {
	if !message.Response && !probing {
		return false
	}
	records := message.Answers
	if message.Response {
		records = append(append([]dnsmessage.Resource(nil), records...), message.Additionals...)
	} else {
		records = message.Authorities
	}
	for _, record := range records {
		if !strings.EqualFold(record.Header.Name.String(), deviceHostname) || record.Header.Class&^0x8000 != dnsmessage.ClassINET || record.Header.TTL == 0 {
			continue
		}
		body, ok := record.Body.(*dnsmessage.AResource)
		if ok && body.A == address {
			continue
		}
		// RFC 6762 section 8.2 breaks simultaneous probes by the proposed
		// RDATA, with the lexicographically later proposal winning.
		if !message.Response && ok && bytes.Compare(address[:], body.A[:]) > 0 {
			continue
		}
		return true
	}
	return false
}
