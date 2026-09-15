package authenticator

import "fmt"

// reset implements authenticatorReset from CTAP 2.1 section 6.6:
// https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-errata-20220621.html#authenticatorReset
func (a *Authenticator) reset(data []byte) ([]byte, error) {
	a.clientPINMu.Lock()
	defer a.clientPINMu.Unlock()

	if len(data) != 0 {
		return nil, ctapError(statusInvalidLength, fmt.Errorf("reset request contains %d unexpected bytes", len(data)))
	}

	// User presence succeeds automatically under the MVP exception. Prepare the
	// replacement agreement key before destructively clearing persistent state.
	a.userPresence.Wait()
	protocol2, err := newPINUVAuthProtocol2()
	if err != nil {
		return nil, fmt.Errorf("reset PIN/UV auth protocol 2: %w", err)
	}
	if err := a.store.Reset(); err != nil {
		return nil, fmt.Errorf("reset safe: %w", err)
	}

	a.protocol2 = protocol2
	a.pinFailures = 0
	a.pinBlocked = false
	return nil, nil
}
