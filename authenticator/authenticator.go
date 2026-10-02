package authenticator

import (
	"errors"
	"fmt"
	"sync"

	"github.com/geesawra/f2do/ctaphid"
	"github.com/geesawra/f2do/safe"
	"go.uber.org/zap"
)

var errNilUserPresence = errors.New("user presence is nil")

type Authenticator struct {
	l            *zap.SugaredLogger
	store        safe.Safe
	processMu    sync.Mutex
	clientPINMu  sync.Mutex
	assertionMu  sync.Mutex
	assertion    *getNextAssertionState
	protocol2    *pinUvAuthProtocol2
	userPresence UserPresence
	pinFailures  uint8
	pinBlocked   bool
}

// New returns an authenticator using store for PIN, credential, signing, and
// reset state. User presence is granted automatically after one second unless
// an option replaces the presence source.
func New(store safe.Safe, l *zap.SugaredLogger, options ...Option) (*Authenticator, error) {
	if store == nil {
		return nil, fmt.Errorf("safe is nil")
	}
	if l == nil {
		l = zap.NewNop().Sugar()
	}
	protocol2, err := newPINUVAuthProtocol2()
	if err != nil {
		return nil, fmt.Errorf("initialize PIN/UV auth protocol 2: %w", err)
	}
	a := &Authenticator{
		l:            l,
		store:        store,
		protocol2:    protocol2,
		userPresence: TimedUserPresence{Delay: defaultUserPresenceDelay},
	}
	for _, option := range options {
		if option == nil {
			return nil, fmt.Errorf("configure authenticator: nil option")
		}
		if err := option(a); err != nil {
			return nil, fmt.Errorf("configure authenticator: %w", err)
		}
	}
	if err := store.InvalidatePINToken(); err != nil {
		return nil, fmt.Errorf("initialize PIN/UV token state: %w", err)
	}
	return a, nil
}

// Process processes an authenticator command and returns a slice of bytes
// containing a response.
func (a *Authenticator) Process(data []byte) (resp []byte, err error) {
	if len(data) == 0 {
		return nil, ctaphid.Error{Err: fmt.Errorf("missing CTAP command byte"), Byte: ctaphid.ErrInvalidLen}
	}
	a.processMu.Lock()
	defer a.processMu.Unlock()

	c := Command(data[0])

	data = data[1:]
	if c != CommandGetAssertion && c != CommandGetNextAssertion {
		a.clearGetNextAssertion()
	}

	a.l.Debugln("command:", c)

	switch c {
	case CommandMakeCredential:
		return a.makeCredential(data)
	case CommandGetAssertion:
		return a.getAssertion(data)
	case CommandGetNextAssertion:
		return a.getNextAssertion(data)
	case CommandGetInfo:
		return a.getInfo()
	case CommandClientPIN:
		return a.clientPIN(data)
	case CommandReset:
		return a.reset(data)
	case CommandSelection:
		return a.selection(data)
	default:
		return nil, ctapError(statusInvalidCommand, fmt.Errorf("unknown command 0x%02x", byte(c)))
	}
}
