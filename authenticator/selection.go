package authenticator

import "fmt"

// selection implements authenticatorSelection from CTAP 2.1 section 6.9:
// https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html#authenticatorSelection
func (a *Authenticator) selection(data []byte) ([]byte, error) {
	if len(data) != 0 {
		return nil, ctapError(statusInvalidLength, fmt.Errorf("selection request contains %d unexpected bytes", len(data)))
	}

	a.userPresence.Wait()
	return nil, nil
}
