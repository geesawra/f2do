package authenticator

import (
	"errors"
	"testing"
	"time"

	"github.com/geesawra/f2do/safe"
)

type recordingUserPresence struct {
	calls int
}

func (p *recordingUserPresence) Wait() {
	p.calls++
}

func TestNewDefaultsToOneSecondAutomaticUserPresence(t *testing.T) {
	a, err := New(safe.NewMemory(), nil)
	if err != nil {
		t.Fatal(err)
	}
	presence, ok := a.userPresence.(TimedUserPresence)
	if !ok {
		t.Fatalf("user presence = %T, want TimedUserPresence", a.userPresence)
	}
	if presence.Delay != time.Second {
		t.Fatalf("user presence delay = %s, want 1s", presence.Delay)
	}
}

func TestWithUserPresence(t *testing.T) {
	presence := &recordingUserPresence{}
	a, err := New(safe.NewMemory(), nil, WithUserPresence(presence))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Process([]byte{byte(CommandReset)}); err != nil {
		t.Fatal(err)
	}
	if presence.calls != 1 {
		t.Fatalf("user presence calls = %d, want 1", presence.calls)
	}
}

func TestWithUserPresenceRejectsNil(t *testing.T) {
	var presence UserPresence
	a, err := New(safe.NewMemory(), nil, WithUserPresence(presence))
	if a != nil || !errors.Is(err, errNilUserPresence) {
		t.Fatalf("New with nil user presence = (%v, %v), want nil and %v", a, err, errNilUserPresence)
	}
}
