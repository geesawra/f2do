package authenticator

import (
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestGetInfoAdvertisesOnlyTheImplementedProfile(t *testing.T) {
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
	if response.Options["rk"] != true || response.Options["clientPin"] {
		t.Fatalf("options = %v", response.Options)
	}
}

func TestProcessRejectsEmptyCommand(t *testing.T) {
	a := New(nil, nil)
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
