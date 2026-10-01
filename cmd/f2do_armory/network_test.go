//go:build armorytest && !tamago

package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/geesawra/f2do/ctaphid"
	"github.com/geesawra/f2do/internal/demo"
	"github.com/geesawra/f2do/lib/weblog"
	"go.uber.org/zap"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// Exercise HTTP and SSE through ARP, IPv4, TCP, and the ECM frame callbacks,
// without replacing the TCP/IP path with an operating-system loopback socket.
func TestEthernetWeblogAndCTAPHID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	mux := http.NewServeMux()
	logger, err := weblog.Setup(zap.DebugLevel, mux, "/logs", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := mountDemo(mux, demo.Options{}); err != nil {
		t.Fatal(err)
	}
	ethernet, listener, err := newLogNetwork(logger)
	if err != nil {
		t.Fatal(err)
	}
	device := ethernet.stack.(*logNetwork)
	defer func() { device.stack.Close(); device.stack.Wait() }()
	mac, err := net.ParseMAC(ethernetHostMAC)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := newLogStack(netip.MustParsePrefix("10.0.0.2/24"), mac)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { peer.stack.Close(); peer.stack.Wait() }()
	if err := ethernet.setAlternate(ethernetDataInterface, 1); err != nil {
		t.Fatal(err)
	}
	if err := ethernet.setPacketFilter(ethernetControlInterface, 0x1f); err != nil {
		t.Fatal(err)
	}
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
				if _, err := ethernet.receive(frame[:n], nil); err != nil {
					t.Error(err)
					return
				}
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
				if err := peer.RecvInboundPacket(out); err != nil {
					t.Error(err)
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-pumpDone }()
	serverTLS, clientTLS := testWebTLS(t)
	server := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second, TLSConfig: serverTLS}
	go func() { _ = server.ServeTLS(listener, "", "") }()
	defer func() { _ = server.Close() }()
	transport := &http.Transport{TLSClientConfig: clientTLS, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return gonet.DialContextTCP(ctx, peer.stack, tcpip.FullAddress{
			NIC: logNICID, Addr: device.ip, Port: logHTTPPort,
		}, ipv4.ProtocolNumber)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, armoryOrigin+"/", nil)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || !strings.Contains(string(body), "f2do passkey demo") {
		t.Fatalf("demo over TLS and ECM: status %d, error %v", response.StatusCode, err)
	}
	for _, path := range []string{"/assets/bootstrap.min.css", "/fonts/atkinson-hyperlegible-next.ttf", "/logs"} {
		request, _ = http.NewRequestWithContext(ctx, http.MethodGet, armoryOrigin+path, nil)
		response, err = client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, err = io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil || response.StatusCode != http.StatusOK || len(body) == 0 {
			t.Fatalf("%s over TLS and ECM: status %d, error %v", path, response.StatusCode, err)
		}
		if path == "/logs" && !strings.Contains(string(body), "EventSource") {
			t.Fatal("/logs does not serve the log viewer")
		}
	}
	request, _ = http.NewRequestWithContext(ctx, http.MethodPost, armoryOrigin+"/api/register/options", strings.NewReader("demo@example.com"))
	request.Header.Set("Origin", armoryOrigin)
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	var options struct {
		RP struct {
			ID string `json:"id"`
		} `json:"rp"`
	}
	err = json.NewDecoder(response.Body).Decode(&options)
	_ = response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || options.RP.ID != armoryHostname {
		t.Fatalf("registration RP over ECM: %+v, status %d, error %v", options, response.StatusCode, err)
	}
	logger.Info("boot log replay")
	request, _ = http.NewRequestWithContext(ctx, http.MethodGet, armoryOrigin+"/logs/events", nil)
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("SSE response: %d %v", response.StatusCode, response.Header)
	}
	stream := bufio.NewReader(response.Body)
	readUntil := func(message string) {
		t.Helper()
		for {
			line, err := stream.ReadString('\n')
			if err != nil {
				t.Fatalf("read %q over Ethernet: %v", message, err)
			}
			if strings.HasPrefix(line, "data:") && strings.Contains(line, message) {
				return
			}
		}
	}
	readUntil("boot log replay")
	arbitrator, err := ctaphid.NewArbitrator(func([]byte) ([]byte, error) { return nil, nil }, logger)
	if err != nil {
		t.Fatal(err)
	}
	packets, err := ctaphid.EncodeMessage([4]byte{1, 2, 3, 4}, ctaphid.CommandCBOR, []byte{0x04})
	if err != nil {
		t.Fatal(err)
	}
	reports, err := arbitrator.Process(packets[0])
	if err != nil || len(reports) != 1 {
		t.Fatalf("CTAPHID with streaming logs: %x %v", reports, err)
	}
	transaction, err := ctaphid.NewTransaction(reports[0])
	if err != nil || !transaction.Closed() || len(transaction.Data()) != 1 || transaction.Data()[0] != 0x00 {
		t.Fatalf("CTAPHID success response: %v %v", transaction, err)
	}
	readUntil("new transaction")
}

func testWebTLS(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{armoryHostname},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:        true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
		&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
}

func TestHTTPRedirect(t *testing.T) {
	recorder := httptest.NewRecorder()
	redirectToHTTPS(recorder, httptest.NewRequest(http.MethodGet, "http://10.0.0.1/logs?follow=1", nil))
	if recorder.Code != http.StatusMovedPermanently || recorder.Header().Get("Location") != armoryOrigin+"/logs?follow=1" {
		t.Fatalf("redirect: %d, %q", recorder.Code, recorder.Header().Get("Location"))
	}
}
