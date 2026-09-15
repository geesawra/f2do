package authenticator

import (
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/geesawra/f2do/safe"
)

func TestGetInfoAdvertisesTargetProfile(t *testing.T) {
	store := safe.NewMemory()
	a, err := New(store, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := a.getInfo()
	if err != nil {
		t.Fatal(err)
	}

	var response getInfoResp
	if err := cbor.Unmarshal(data, &response); err != nil {
		t.Fatal(err)
	}
	if len(response.AAGUID) != 16 {
		t.Fatalf("AAGUID length = %d, want 16", len(response.AAGUID))
	}
	if len(response.Versions) != 1 || response.Versions[0] != "FIDO_2_1" {
		t.Fatalf("versions = %q, want [FIDO_2_1]", response.Versions)
	}
	if len(response.Extensions) != 0 {
		t.Fatalf("extensions = %q, want none", response.Extensions)
	}
	if len(response.PinUvAuthProtocols) != 1 || response.PinUvAuthProtocols[0] != 2 {
		t.Fatalf("PIN/UV auth protocols = %v, want [2]", response.PinUvAuthProtocols)
	}
	if len(response.Algorithms) != 1 || response.Algorithms[0].Type != publicKeyCredentialType ||
		response.Algorithms[0].Algorithm != -7 {
		t.Fatalf("algorithms = %+v, want public-key ES256 only", response.Algorithms)
	}
	if !response.Options["rk"] || !response.Options["up"] || response.Options["clientPin"] || !response.Options["pinUvAuthToken"] {
		t.Fatalf("options = %v, want rk, up, and pinUvAuthToken true and clientPin false", response.Options)
	}
	if response.MinPINLength != minimumPINLength {
		t.Fatalf("minimum PIN length = %d, want %d", response.MinPINLength, minimumPINLength)
	}
	var wire map[uint64]cbor.RawMessage
	if err := cbor.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	if _, ok := wire[6]; !ok {
		t.Fatal("GetInfo omitted pinUvAuthProtocols wire key 6")
	}
	var protocolsWire any
	if err := cbor.Unmarshal(wire[6], &protocolsWire); err != nil {
		t.Fatal(err)
	}
	if _, ok := protocolsWire.([]any); !ok {
		t.Fatalf("pinUvAuthProtocols wire value = %T, want CBOR array", protocolsWire)
	}
	if _, ok := wire[13]; !ok {
		t.Fatal("GetInfo omitted minPINLength wire key 13")
	}
	if _, ok := wire[10]; !ok {
		t.Fatal("GetInfo omitted algorithms wire key 10")
	}

	if err := store.SetPIN([]byte("1234")); err != nil {
		t.Fatal(err)
	}
	data, err = a.getInfo()
	if err != nil {
		t.Fatal(err)
	}
	if err := cbor.Unmarshal(data, &response); err != nil {
		t.Fatal(err)
	}
	if !response.Options["clientPin"] {
		t.Fatal("clientPin did not become true after PIN setup")
	}
}

func TestProcessRejectsEmptyCommand(t *testing.T) {
	a, err := New(safe.NewMemory(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			t.Fatalf("Process panicked: %v", recovered)
		}
	}()

	response, err := a.Process(nil)
	if response != nil {
		t.Fatalf("response = %x, want nil", response)
	}
	if err == nil {
		t.Fatal("empty command was accepted")
	}
}

func TestNewRequiresSafe(t *testing.T) {
	if authenticator, err := New(nil, nil); err == nil || authenticator != nil {
		t.Fatalf("New(nil, nil) = (%v, %v), want (nil, error)", authenticator, err)
	}

	store := safe.NewMemory()
	authenticator, err := New(store, nil)
	if err != nil {
		t.Fatal(err)
	}
	if authenticator.store != store {
		t.Fatal("New did not retain the provided Safe")
	}
}
