package ctaphid

import (
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestArbitratorUsesProvidedLogger(t *testing.T) {
	core, logs := observer.New(zap.DebugLevel)
	a, err := NewArbitrator(func(data []byte) ([]byte, error) { return data, nil }, zap.New(core).Sugar())
	if err != nil {
		t.Fatal(err)
	}
	packets, err := EncodeMessage([4]byte{1, 2, 3, 4}, CommandCBOR, []byte{0x04})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Process(packets[0]); err != nil {
		t.Fatal(err)
	}
	entries := logs.FilterMessage("new transaction").All()
	if len(entries) != 1 || entries[0].ContextMap()["component"] != "arbitrator" {
		t.Fatalf("provided logger missed transaction: %v", entries)
	}
}
