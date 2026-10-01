package authenticator

import (
	"bytes"
	"errors"
	"testing"

	"github.com/geesawra/f2do/ctaphid"
	"github.com/geesawra/f2do/safe"
)

func TestSelectionThroughCTAPHID(t *testing.T) {
	for _, test := range []struct {
		name    string
		request []byte
		status  byte
		waits   int
	}{
		{"select", []byte{0x0b}, 0x00, 1},
		{"unexpected payload", []byte{0x0b, 0xa0}, 0x03, 0},
		{"unknown command", []byte{0xfe}, 0x01, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			presence := &recordingUserPresence{}
			a, err := New(safe.NewMemory(), nil, WithUserPresence(presence))
			if err != nil {
				t.Fatal(err)
			}
			arbitrator, err := ctaphid.NewArbitrator(a.Process)
			if err != nil {
				t.Fatal(err)
			}
			cid := [4]byte{1, 2, 3, 4}
			packets, err := ctaphid.EncodeMessage(cid, ctaphid.CommandCBOR, test.request)
			if err != nil {
				t.Fatal(err)
			}
			response, err := arbitrator.Process(packets[0])
			if err != nil || len(response) != 1 {
				t.Fatalf("selection response = (%x, %v), want one HID report", response, err)
			}
			if !bytes.Equal(response[0][:4], cid[:]) {
				t.Fatal("selection response channel mismatch")
			}
			transaction, err := ctaphid.NewTransaction(response[0])
			if err != nil {
				t.Fatal(err)
			}
			if transaction.Command != ctaphid.CommandCBOR || !transaction.Closed() || !bytes.Equal(transaction.Data(), []byte{test.status}) {
				t.Fatalf("selection response = %v, data %x, want CBOR status 0x%02x only", transaction, transaction.Data(), test.status)
			}
			if presence.calls != test.waits {
				t.Fatalf("presence waits = %d, want %d", presence.calls, test.waits)
			}
		})
	}
}

func TestUnknownCommandReportsNumericByte(t *testing.T) {
	a := newTestAuthenticator(t, safe.NewMemory())
	_, err := a.Process([]byte{0xfe})
	var protocolError ctaphid.Error
	if !errors.As(err, &protocolError) || protocolError.Byte != statusInvalidCommand {
		t.Fatalf("unknown command error = %v, want CTAP invalid command", err)
	}
	if protocolError.Err.Error() != "unknown command 0xfe" {
		t.Fatalf("unknown command diagnostic = %q", protocolError.Err)
	}
}
