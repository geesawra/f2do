package authenticator

import (
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/geesawra/f2do/safe"
)

func TestGetInfoAdvertisesTargetProfile(t *testing.T) {
	data, err := getInfo()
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
	if !response.Options["rk"] || response.Options["clientPin"] {
		t.Fatalf("options = %v, want rk=true and clientPin=false", response.Options)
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
