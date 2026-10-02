package authenticator

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/geesawra/f2do/safe"
)

type getAssertionOptions struct {
	UserPresence     bool
	UserVerification bool
}

type getAssertionCredential struct {
	Type string `cbor:"type"`
	ID   []byte `cbor:"id"`
}

type getAssertionUser struct {
	ID          cbor.ByteString `cbor:"id"`
	Name        string          `cbor:"name,omitempty"`
	DisplayName string          `cbor:"displayName,omitempty"`
}

type getAssertionResponse struct {
	Credential          getAssertionCredential `cbor:"1,keyasint"`
	AuthData            []byte                 `cbor:"2,keyasint"`
	Signature           []byte                 `cbor:"3,keyasint"`
	User                *getAssertionUser      `cbor:"4,keyasint,omitempty"`
	NumberOfCredentials uint64                 `cbor:"5,keyasint,omitempty"`
}

type getNextAssertionState struct {
	rpID           string
	clientDataHash []byte
	credentials    []safe.Credential
	next           int
	flags          byte
	userVerified   bool
	expiresAt      time.Time
}

const getNextAssertionTimeout = 30 * time.Second

// getAssertion implements the CTAP 2.1 authenticatorGetAssertion algorithm
// in section 6.2.2:
// https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-errata-20220621.html#sctn-getAssertion-authnr-alg
//
// The implementation follows the specification's phases in order: PIN/UV
// negotiation and options, credential discovery, implicit MVP user presence,
// extension processing, and construction of the signed assertion.
func (a *Authenticator) getAssertion(data []byte) ([]byte, error) {
	a.assertionMu.Lock()
	defer a.assertionMu.Unlock()
	a.discardGetNextAssertion()

	// Section 8 message-shape checks precede the command algorithm.
	request, err := decodeCTAPRequest(data, "GetAssertion")
	if err != nil {
		return nil, err
	}
	if err := requireParameters(request, 1, 2); err != nil {
		return nil, err
	}

	rpID, err := makeCredentialString(request[1], "rpId")
	if err != nil {
		return nil, err
	}
	clientDataHash, err := makeCredentialBytes(request[2], "clientDataHash")
	if err != nil {
		return nil, err
	}
	pinUvAuthParam, pinUvAuthPresent, err := optionalMakeCredentialBytes(request, 6, "pinUvAuthParam")
	if err != nil {
		return nil, err
	}

	// Steps 1-2: a zero-length parameter probes PIN state; any real parameter
	// must identify the only PIN/UV protocol advertised by this authenticator.
	if pinUvAuthPresent && len(pinUvAuthParam) == 0 {
		a.userPresence.Wait()
		status, err := a.store.PINState()
		if err != nil {
			return nil, fmt.Errorf("read PIN state: %w", err)
		}
		if status.Set {
			return nil, getAssertionError(statusPINInvalid, errors.New("zero-length PIN/UV authentication parameter"))
		}
		return nil, getAssertionError(statusPINNotSet, errors.New("zero-length PIN/UV authentication parameter"))
	}
	if pinUvAuthPresent {
		protocol, err := makeCredentialRequiredUint(request, 7, "pinUvAuthProtocol")
		if err != nil {
			return nil, err
		}
		if protocol != pinUVAuthProtocol2 {
			return nil, getAssertionError(statusInvalidParameter, fmt.Errorf("unsupported PIN/UV auth protocol %d", protocol))
		}
	}
	if rpID == "" {
		return nil, getAssertionError(statusInvalidParameter, errors.New("rpId is empty"))
	}
	if len(clientDataHash) != sha256.Size {
		return nil, getAssertionError(statusInvalidParameter, fmt.Errorf("clientDataHash is %d bytes", len(clientDataHash)))
	}

	// Steps 3-6: PIN authorization establishes UV before any credential state
	// is revealed. UP remains independent so pre-flight requests can set it off.
	options, err := decodeGetAssertionOptions(request[5], request[5] != nil, pinUvAuthPresent)
	if err != nil {
		return nil, err
	}
	userVerified := false
	if pinUvAuthPresent {
		if err := a.authorizeGetAssertion(clientDataHash, pinUvAuthParam, rpID, false); err != nil {
			return nil, err
		}
		userVerified = true
	}

	// Step 7: an allow list restricts lookup by both credential ID and RP. Its
	// absence selects all discoverable credentials for the RP, newest first.
	allowList, allowListPresent, err := decodeGetAssertionAllowList(request)
	if err != nil {
		return nil, err
	}
	credentials, err := a.selectAssertionCredentials(rpID, allowList, allowListPresent)
	if err != nil {
		return nil, err
	}

	// Steps 8-9: user presence is granted automatically after a short delay.
	// Consuming it also clears the current token's permissions, while up=false
	// leaves them usable.
	flags := byte(0)
	if userVerified {
		flags |= authDataFlagUserVerified
	}
	if options.UserPresence {
		a.userPresence.Wait()
		if pinUvAuthPresent {
			if err := a.authorizeGetAssertion(clientDataHash, pinUvAuthParam, rpID, true); err != nil {
				return nil, err
			}
		}
		flags |= authDataFlagUserPresent
	}

	// Step 10: this profile has no assertion extensions, but the input must
	// still have the required map shape before unsupported entries are ignored.
	if err := validateIgnoredExtensions(request[4], request[4] != nil); err != nil {
		return nil, err
	}

	// Steps 11-13: without an allow list, a displayless authenticator reports
	// all matching credentials so the platform can offer account selection.
	var numberOfCredentials uint64
	if !allowListPresent && len(credentials) > 1 {
		numberOfCredentials = uint64(len(credentials))
	}
	encoded, err := a.makeAssertionResponse(
		credentials[0], rpID, clientDataHash, flags, !allowListPresent, userVerified, numberOfCredentials,
	)
	if err != nil {
		return nil, err
	}
	if numberOfCredentials > 1 {
		a.assertion = &getNextAssertionState{
			rpID:           rpID,
			clientDataHash: append([]byte(nil), clientDataHash...),
			credentials:    credentials,
			next:           1,
			flags:          flags,
			userVerified:   userVerified,
			expiresAt:      time.Now().Add(getNextAssertionTimeout),
		}
	}
	return encoded, nil
}

// getNextAssertion implements CTAP 2.1 section 6.3 using the state saved by
// the preceding multi-credential authenticatorGetAssertion response.
func (a *Authenticator) getNextAssertion(data []byte) ([]byte, error) {
	a.assertionMu.Lock()
	defer a.assertionMu.Unlock()

	if len(data) != 0 {
		return nil, getAssertionError(statusInvalidLength, fmt.Errorf("GetNextAssertion request contains %d unexpected bytes", len(data)))
	}
	state := a.assertion
	if state == nil {
		return nil, getAssertionError(statusNotAllowed, errors.New("GetNextAssertion has no active GetAssertion state"))
	}
	if !time.Now().Before(state.expiresAt) || state.next >= len(state.credentials) {
		a.discardGetNextAssertion()
		return nil, getAssertionError(statusNotAllowed, errors.New("GetNextAssertion state expired or exhausted"))
	}

	encoded, err := a.makeAssertionResponse(
		state.credentials[state.next], state.rpID, state.clientDataHash,
		state.flags, true, state.userVerified, 0,
	)
	if err != nil {
		a.discardGetNextAssertion()
		return nil, err
	}
	state.next++
	if state.next == len(state.credentials) {
		a.discardGetNextAssertion()
	} else {
		state.expiresAt = time.Now().Add(getNextAssertionTimeout)
	}
	return encoded, nil
}

func (a *Authenticator) clearGetNextAssertion() {
	a.assertionMu.Lock()
	defer a.assertionMu.Unlock()
	a.discardGetNextAssertion()
}

func (a *Authenticator) discardGetNextAssertion() {
	if a.assertion != nil {
		for i := range a.assertion.clientDataHash {
			a.assertion.clientDataHash[i] = 0
		}
		a.assertion = nil
	}
}

func (a *Authenticator) makeAssertionResponse(
	credential safe.Credential,
	rpID string,
	clientDataHash []byte,
	flags byte,
	includeUser bool,
	userVerified bool,
	numberOfCredentials uint64,
) ([]byte, error) {
	counter, err := a.store.IncrementSignatureCounter(credential.ID)
	if err != nil {
		return nil, fmt.Errorf("increment signature counter: %w", err)
	}
	authData := makeAssertionAuthData(rpID, flags, counter)
	signed := make([]byte, 0, len(authData)+len(clientDataHash))
	signed = append(signed, authData...)
	signed = append(signed, clientDataHash...)
	digest := sha256.Sum256(signed)
	signature, err := a.store.Sign(credential.ID, digest[:])
	if err != nil {
		return nil, fmt.Errorf("sign assertion: %w", err)
	}

	response := getAssertionResponse{
		Credential:          getAssertionCredential{Type: publicKeyCredentialType, ID: credential.ID},
		AuthData:            authData,
		Signature:           signature,
		NumberOfCredentials: numberOfCredentials,
	}
	if includeUser {
		response.User = &getAssertionUser{ID: cbor.ByteString(string(credential.UserID))}
		if userVerified {
			response.User.Name = credential.UserName
			response.User.DisplayName = credential.UserDisplayName
		}
	}
	return encodeGetAssertionResponse(response)
}

func (a *Authenticator) authorizeGetAssertion(clientDataHash, pinUvAuthParam []byte, rpID string, userPresence bool) error {
	if err := a.store.AuthorizePINToken(
		clientDataHash,
		pinUvAuthParam,
		safe.PermissionGetAssertion,
		rpID,
		userPresence,
	); err != nil {
		return getAssertionError(statusPINAuthInvalid, fmt.Errorf("authorize PIN/UV token: %w", err))
	}
	return nil
}

func decodeGetAssertionOptions(raw cbor.RawMessage, present, pinUvAuthPresent bool) (getAssertionOptions, error) {
	options := getAssertionOptions{UserPresence: true}
	if !present {
		return options, nil
	}
	fields, err := makeCredentialStringMap(raw, "options")
	if err != nil {
		return getAssertionOptions{}, err
	}
	if valueRaw, ok := fields["uv"]; ok {
		value, err := makeCredentialBool(valueRaw, "options.uv")
		if err != nil {
			return getAssertionOptions{}, err
		}
		options.UserVerification = value
	}
	if pinUvAuthPresent {
		options.UserVerification = false
	} else if options.UserVerification {
		return getAssertionOptions{}, getAssertionError(statusInvalidOption, errors.New("built-in user verification is not supported"))
	}
	if valueRaw, ok := fields["rk"]; ok {
		if _, err := makeCredentialBool(valueRaw, "options.rk"); err != nil {
			return getAssertionOptions{}, err
		}
		return getAssertionOptions{}, getAssertionError(statusUnsupportedOption, errors.New("options.rk is not valid for GetAssertion"))
	}
	if valueRaw, ok := fields["up"]; ok {
		value, err := makeCredentialBool(valueRaw, "options.up")
		if err != nil {
			return getAssertionOptions{}, err
		}
		options.UserPresence = value
	}
	return options, nil
}

func decodeGetAssertionAllowList(request map[uint64]cbor.RawMessage) ([]credentialDescriptor, bool, error) {
	raw, present := request[3]
	values, err := decodeCredentialDescriptorsForField(raw, present, "allowList")
	return values, present, err
}

func (a *Authenticator) selectAssertionCredentials(
	rpID string,
	allowList []credentialDescriptor,
	allowListPresent bool,
) ([]safe.Credential, error) {
	if !allowListPresent {
		credentials, err := a.store.FindDiscoverableCredentials(rpID)
		if errors.Is(err, safe.ErrCredentialNotFound) {
			return nil, getAssertionError(statusNoCredentials, err)
		}
		if err != nil {
			return nil, fmt.Errorf("find discoverable credentials: %w", err)
		}
		if len(credentials) == 0 {
			return nil, getAssertionError(statusNoCredentials, safe.ErrCredentialNotFound)
		}
		return credentials, nil
	}

	for _, descriptor := range allowList {
		if descriptor.Type != publicKeyCredentialType {
			continue
		}
		credential, err := a.store.FindCredential(descriptor.ID)
		switch {
		case err == nil && credential.RPID == rpID:
			return []safe.Credential{credential}, nil
		case err == nil:
			continue
		case errors.Is(err, safe.ErrCredentialNotFound):
			continue
		default:
			return nil, fmt.Errorf("find allow-list credential: %w", err)
		}
	}
	return nil, getAssertionError(statusNoCredentials, safe.ErrCredentialNotFound)
}

func makeAssertionAuthData(rpID string, flags byte, counter uint32) []byte {
	rpIDHash := sha256.Sum256([]byte(rpID))
	authData := make([]byte, sha256.Size+1+4)
	copy(authData, rpIDHash[:])
	authData[sha256.Size] = flags
	binary.BigEndian.PutUint32(authData[sha256.Size+1:], counter)
	return authData
}

func encodeGetAssertionResponse(response getAssertionResponse) ([]byte, error) {
	encoder, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		panic(fmt.Errorf("create CTAP2 encoder: %w", err))
	}
	encoded, err := encoder.Marshal(response)
	if err != nil {
		return nil, fmt.Errorf("encode GetAssertion response: %w", err)
	}
	return encoded, nil
}

func getAssertionError(status byte, err error) error {
	return ctapError(status, err)
}
