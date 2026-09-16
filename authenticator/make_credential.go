package authenticator

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
	"github.com/geesawra/f2do/safe"
	"github.com/veraison/go-cose"
)

const (
	authDataFlagUserPresent  byte = 1 << 0
	authDataFlagUserVerified byte = 1 << 2
	authDataFlagAttestedData byte = 1 << 6
	publicKeyCredentialType       = "public-key"
)

type relyingParty struct {
	ID   string
	Name string
}

type userEntity struct {
	ID          []byte
	DisplayName string
	Name        string
}

type pubKeyCredentialParameter struct {
	Type      string         `cbor:"type"`
	Algorithm cose.Algorithm `cbor:"alg"`
}

type credentialDescriptor struct {
	Type string
	ID   []byte
}

type makeCredentialOptions struct {
	ResidentKey      bool
	UserPresence     bool
	UserVerification bool
}

type makeCredentialResponse struct {
	Format   string         `cbor:"1,keyasint"`
	AuthData []byte         `cbor:"2,keyasint"`
	AttStmt  map[string]any `cbor:"3,keyasint"`
}

// makeCredential implements the CTAP 2.1 authenticatorMakeCredential
// algorithm in section 6.1.2:
// https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html#sctn-makeCred-authnr-alg
//
// The implementation follows the specification's numbered phases in order.
// Steps 1-3 handle PIN/UV compatibility, protocol selection, and algorithm
// selection; steps 4-10 establish response and option policy; steps 11-14
// authenticate the token, check exclusions, and collect implicit MVP user
// presence; and steps 15-19 process extensions, persist the credential, and
// construct none attestation. Message-shape checks below precede those phases
// as required by the section 8 CBOR rules.
func (a *Authenticator) makeCredential(data []byte) ([]byte, error) {
	// Section 8: reject non-canonical CBOR and validate the required external
	// structures before applying the command algorithm.
	request, err := decodeCTAPRequest(data, "MakeCredential")
	if err != nil {
		return nil, err
	}
	if err := requireParameters(request, 1, 2, 3, 4); err != nil {
		return nil, err
	}

	clientDataHash, err := makeCredentialBytes(request[1], "clientDataHash")
	if err != nil {
		return nil, err
	}
	relyingParty, err := decodeRelyingParty(request[2])
	if err != nil {
		return nil, err
	}
	user, err := decodeUserEntity(request[3])
	if err != nil {
		return nil, err
	}

	pinUvAuthParam, pinUvAuthPresent, err := optionalMakeCredentialBytes(request, 8, "pinUvAuthParam")
	if err != nil {
		return nil, err
	}
	if pinUvAuthPresent && len(pinUvAuthParam) == 0 {
		// Step 1: a zero-length parameter probes whether a PIN is configured.
		// Automatic user presence keeps browser selection visible for one beat.
		a.userPresence.Wait()
		status, err := a.store.PINState()
		if err != nil {
			return nil, fmt.Errorf("read PIN state: %w", err)
		}
		if status.Set {
			return nil, makeCredentialError(statusPINInvalid, errors.New("zero-length PIN/UV authentication parameter"))
		}
		return nil, makeCredentialError(statusPINNotSet, errors.New("zero-length PIN/UV authentication parameter"))
	}

	if pinUvAuthPresent {
		// Step 2: pinUvAuthProtocol is mandatory with pinUvAuthParam, and this
		// authenticator advertises only protocol 2.
		protocol, err := makeCredentialRequiredUint(request, 9, "pinUvAuthProtocol")
		if err != nil {
			return nil, err
		}
		if protocol != pinUVAuthProtocol2 {
			return nil, makeCredentialError(statusInvalidParameter, fmt.Errorf("unsupported PIN/UV auth protocol %d", protocol))
		}
	}

	// Steps 1 and 2 intentionally precede the remaining parameter semantics.
	if len(clientDataHash) != sha256.Size {
		return nil, makeCredentialError(statusInvalidParameter, fmt.Errorf("clientDataHash is %d bytes", len(clientDataHash)))
	}
	if relyingParty.ID == "" {
		return nil, makeCredentialError(statusInvalidParameter, errors.New("rp.id is empty"))
	}

	// Step 3: validate every offered entry while selecting the first supported
	// algorithm. ES256 is the only algorithm in the frozen profile.
	if err := validateMakeCredentialAlgorithms(request[4]); err != nil {
		return nil, err
	}
	// Step 4: response UP and UV state begins false. UP is added after the
	// implicit presence ceremony in step 14; UV is set only by step 11.
	userVerified := false

	// Step 5: process all defined options and ignore unknown future options.
	options, err := decodeMakeCredentialOptions(request[7], request[7] != nil, pinUvAuthPresent)
	if err != nil {
		return nil, err
	}
	if !options.ResidentKey {
		// Steps 10 and 18 describe non-discoverable credentials. The documented
		// MVP profile intentionally supports only the step-17 rk=true branch.
		return nil, makeCredentialError(statusInvalidOption, errors.New("non-discoverable credentials are not supported"))
	}

	// Steps 6-8: alwaysUv and makeCredUvNotRqd are not advertised. In the
	// applicable step-8 branch, a configured PIN requires a PIN/UV token.
	pinStatus, err := a.store.PINState()
	if err != nil {
		return nil, fmt.Errorf("read PIN state: %w", err)
	}
	if pinStatus.Set && !pinUvAuthPresent {
		return nil, makeCredentialError(statusPUATRequired, errors.New("PIN/UV authentication is required"))
	}
	// Step 9: this authenticator is not enterprise-attestation capable.
	if _, present := request[10]; present {
		return nil, makeCredentialError(statusInvalidParameter, errors.New("enterprise attestation is not supported"))
	}

	// Step 11: authenticate clientDataHash, require mc permission, and enforce
	// the token's RP binding before revealing exclusion state.
	if pinUvAuthPresent {
		if err := a.authorizeMakeCredential(clientDataHash, pinUvAuthParam, relyingParty.ID, false); err != nil {
			return nil, err
		}
		userVerified = true
	}

	// Step 12: only credentials created for this rp.id can exclude creation.
	excludeList, err := decodeCredentialDescriptors(request[5], request[5] != nil)
	if err != nil {
		return nil, err
	}
	for _, excluded := range excludeList {
		if excluded.Type != publicKeyCredentialType {
			continue
		}
		credential, err := a.store.FindCredential(excluded.ID)
		switch {
		case err == nil && credential.RPID == relyingParty.ID:
			// Exclusion is checked after PIN authorization and before token
			// consumption, but its result is still gated on user presence.
			a.userPresence.Wait()
			return nil, makeCredentialError(statusCredentialExcluded, errors.New("credential is present in excludeList"))
		case err == nil:
			continue
		case errors.Is(err, safe.ErrCredentialNotFound):
			continue
		default:
			return nil, fmt.Errorf("look up excluded credential: %w", err)
		}
	}

	// Steps 13-14: built-in UV is unsupported. The MVP grants user presence
	// automatically after a short delay. Reauthorizing here atomically consumes
	// all token permissions after excludeList has been checked.
	a.userPresence.Wait()
	if pinUvAuthPresent {
		if err := a.authorizeMakeCredential(clientDataHash, pinUvAuthParam, relyingParty.ID, true); err != nil {
			return nil, err
		}
	}
	// Step 15: validate the extension-input map and ignore all unsupported
	// extension identifiers.
	if err := validateIgnoredExtensions(request[6], request[6] != nil); err != nil {
		return nil, err
	}

	// Steps 16-17: the Safe generates the ES256 key pair and atomically stores
	// or replaces the discoverable credential for this RP and account ID.
	credential, err := a.store.CreateCredential(safe.CredentialParams{
		RPID:            relyingParty.ID,
		UserID:          user.ID,
		UserName:        user.Name,
		UserDisplayName: user.DisplayName,
	})
	if err != nil {
		if errors.Is(err, safe.ErrCredentialExists) || errors.Is(err, safe.ErrStorageFull) {
			return nil, makeCredentialError(statusKeyStoreFull, err)
		}
		if errors.Is(err, safe.ErrInvalidCredential) {
			return nil, makeCredentialError(statusInvalidParameter, err)
		}
		return nil, fmt.Errorf("create credential: %w", err)
	}

	// Step 19: construct the authenticator data and none attestation statement.
	authData, err := makeAttestedCredentialData(relyingParty.ID, credential, userVerified)
	if err != nil {
		return nil, err
	}
	return encodeMakeCredentialResponse(makeCredentialResponse{
		Format:   "none",
		AuthData: authData,
		AttStmt:  map[string]any{},
	})
}

func (a *Authenticator) authorizeMakeCredential(clientDataHash, pinUvAuthParam []byte, rpID string, userPresence bool) error {
	if err := a.store.AuthorizePINToken(
		clientDataHash,
		pinUvAuthParam,
		safe.PermissionMakeCredential,
		rpID,
		userPresence,
	); err != nil {
		return makeCredentialError(statusPINAuthInvalid, fmt.Errorf("authorize PIN/UV token: %w", err))
	}
	return nil
}

func decodeRelyingParty(raw cbor.RawMessage) (relyingParty, error) {
	fields, err := makeCredentialStringMap(raw, "rp")
	if err != nil {
		return relyingParty{}, err
	}
	idRaw, ok := fields["id"]
	if !ok {
		return relyingParty{}, makeCredentialError(statusCBORUnexpectedType, errors.New("rp is missing id"))
	}
	id, err := makeCredentialString(idRaw, "rp.id")
	if err != nil {
		return relyingParty{}, err
	}
	var name string
	if nameRaw, ok := fields["name"]; ok {
		name, err = makeCredentialString(nameRaw, "rp.name")
		if err != nil {
			return relyingParty{}, err
		}
	}
	return relyingParty{ID: id, Name: name}, nil
}

func decodeUserEntity(raw cbor.RawMessage) (userEntity, error) {
	fields, err := makeCredentialStringMap(raw, "user")
	if err != nil {
		return userEntity{}, err
	}
	idRaw, ok := fields["id"]
	if !ok {
		return userEntity{}, makeCredentialError(statusCBORUnexpectedType, errors.New("user is missing id"))
	}
	id, err := makeCredentialBytes(idRaw, "user.id")
	if err != nil {
		return userEntity{}, err
	}

	var name, displayName string
	if nameRaw, ok := fields["name"]; ok {
		name, err = makeCredentialString(nameRaw, "user.name")
		if err != nil {
			return userEntity{}, err
		}
	}
	if displayNameRaw, ok := fields["displayName"]; ok {
		displayName, err = makeCredentialString(displayNameRaw, "user.displayName")
		if err != nil {
			return userEntity{}, err
		}
	}
	return userEntity{ID: id, Name: name, DisplayName: displayName}, nil
}

func validateMakeCredentialAlgorithms(raw cbor.RawMessage) error {
	if !hasCBORMajorType(raw, 4) {
		return makeCredentialUnexpectedType("pubKeyCredParams", raw)
	}
	var values []cbor.RawMessage
	if err := cbor.Unmarshal(raw, &values); err != nil {
		return makeCredentialUnexpectedType("pubKeyCredParams", raw)
	}

	supported := false
	for index, value := range values {
		fields, err := makeCredentialStringMap(value, fmt.Sprintf("pubKeyCredParams[%d]", index))
		if err != nil {
			return err
		}
		typeRaw, typeOK := fields["type"]
		algorithmRaw, algorithmOK := fields["alg"]
		if !typeOK || !algorithmOK {
			return makeCredentialError(statusCBORUnexpectedType, fmt.Errorf("pubKeyCredParams[%d] is missing type or alg", index))
		}
		credentialType, err := makeCredentialString(typeRaw, fmt.Sprintf("pubKeyCredParams[%d].type", index))
		if err != nil {
			return err
		}
		algorithm, err := makeCredentialInt(algorithmRaw, fmt.Sprintf("pubKeyCredParams[%d].alg", index))
		if err != nil {
			return err
		}
		if !supported && credentialType == publicKeyCredentialType && cose.Algorithm(algorithm) == cose.AlgorithmES256 {
			supported = true
		}
	}
	if !supported {
		return makeCredentialError(statusUnsupportedAlgorithm, errors.New("no supported credential algorithm"))
	}
	return nil
}

func decodeMakeCredentialOptions(raw cbor.RawMessage, present, pinUvAuthPresent bool) (makeCredentialOptions, error) {
	options := makeCredentialOptions{UserPresence: true}
	if !present {
		return options, nil
	}
	fields, err := makeCredentialStringMap(raw, "options")
	if err != nil {
		return makeCredentialOptions{}, err
	}
	for name, valueRaw := range fields {
		if name != "rk" && name != "up" && name != "uv" {
			continue
		}
		value, err := makeCredentialBool(valueRaw, "options."+name)
		if err != nil {
			return makeCredentialOptions{}, err
		}
		switch name {
		case "rk":
			options.ResidentKey = value
		case "up":
			options.UserPresence = value
		case "uv":
			options.UserVerification = value
		}
	}
	if !options.UserPresence {
		return makeCredentialOptions{}, makeCredentialError(statusInvalidOption, errors.New("options.up is false"))
	}
	if options.UserVerification && !pinUvAuthPresent {
		return makeCredentialOptions{}, makeCredentialError(statusInvalidOption, errors.New("built-in user verification is not supported"))
	}
	return options, nil
}

func decodeCredentialDescriptors(raw cbor.RawMessage, present bool) ([]credentialDescriptor, error) {
	return decodeCredentialDescriptorsForField(raw, present, "excludeList")
}

func decodeCredentialDescriptorsForField(raw cbor.RawMessage, present bool, field string) ([]credentialDescriptor, error) {
	if !present {
		return nil, nil
	}
	if !hasCBORMajorType(raw, 4) {
		return nil, makeCredentialUnexpectedType(field, raw)
	}
	var values []cbor.RawMessage
	if err := cbor.Unmarshal(raw, &values); err != nil {
		return nil, makeCredentialUnexpectedType(field, raw)
	}
	descriptors := make([]credentialDescriptor, 0, len(values))
	for index, value := range values {
		descriptorField := fmt.Sprintf("%s[%d]", field, index)
		fields, err := makeCredentialStringMap(value, descriptorField)
		if err != nil {
			return nil, err
		}
		typeRaw, typeOK := fields["type"]
		idRaw, idOK := fields["id"]
		if !typeOK || !idOK {
			return nil, makeCredentialError(statusCBORUnexpectedType, fmt.Errorf("%s is missing type or id", descriptorField))
		}
		credentialType, err := makeCredentialString(typeRaw, descriptorField+".type")
		if err != nil {
			return nil, err
		}
		id, err := makeCredentialBytes(idRaw, descriptorField+".id")
		if err != nil {
			return nil, err
		}
		if transportsRaw, ok := fields["transports"]; ok {
			if err := validateTransports(transportsRaw, descriptorField); err != nil {
				return nil, err
			}
		}
		descriptors = append(descriptors, credentialDescriptor{Type: credentialType, ID: id})
	}
	return descriptors, nil
}

func validateTransports(raw cbor.RawMessage, descriptorField string) error {
	if !hasCBORMajorType(raw, 4) {
		return makeCredentialUnexpectedType(descriptorField+".transports", raw)
	}
	var transports []cbor.RawMessage
	if err := cbor.Unmarshal(raw, &transports); err != nil {
		return makeCredentialUnexpectedType(descriptorField+".transports", raw)
	}
	for index, transport := range transports {
		if _, err := makeCredentialString(transport, fmt.Sprintf("%s.transports[%d]", descriptorField, index)); err != nil {
			return err
		}
	}
	return nil
}

func validateIgnoredExtensions(raw cbor.RawMessage, present bool) error {
	if !present {
		return nil
	}
	_, err := makeCredentialStringMap(raw, "extensions")
	return err
}

func makeAttestedCredentialData(rpID string, credential safe.Credential, userVerified bool) ([]byte, error) {
	if len(credential.ID) > int(^uint16(0)) {
		return nil, fmt.Errorf("credential ID is too long: %d bytes", len(credential.ID))
	}
	key, err := cose.NewKeyFromPublic(&credential.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("create COSE credential key: %w", err)
	}
	encodedKey, err := key.MarshalCBOR()
	if err != nil {
		return nil, fmt.Errorf("encode COSE credential key: %w", err)
	}

	rpIDHash := sha256.Sum256([]byte(rpID))
	flags := authDataFlagUserPresent | authDataFlagAttestedData
	if userVerified {
		flags |= authDataFlagUserVerified
	}
	authData := make([]byte, 0, sha256.Size+1+4+len(aaguid)+2+len(credential.ID)+len(encodedKey))
	authData = append(authData, rpIDHash[:]...)
	authData = append(authData, flags)
	authData = append(authData, 0, 0, 0, 0)
	authData = append(authData, []byte(aaguid)...)
	var credentialLength [2]byte
	binary.BigEndian.PutUint16(credentialLength[:], uint16(len(credential.ID)))
	authData = append(authData, credentialLength[:]...)
	authData = append(authData, credential.ID...)
	authData = append(authData, encodedKey...)
	return authData, nil
}

func encodeMakeCredentialResponse(response makeCredentialResponse) ([]byte, error) {
	encoder, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		panic(fmt.Errorf("create CTAP2 encoder: %w", err))
	}
	encoded, err := encoder.Marshal(response)
	if err != nil {
		return nil, fmt.Errorf("encode MakeCredential response: %w", err)
	}
	return encoded, nil
}

func makeCredentialStringMap(raw cbor.RawMessage, field string) (map[string]cbor.RawMessage, error) {
	if !hasCBORMajorType(raw, 5) {
		return nil, makeCredentialUnexpectedType(field, raw)
	}
	var value map[string]cbor.RawMessage
	if err := cbor.Unmarshal(raw, &value); err != nil || value == nil {
		return nil, makeCredentialUnexpectedType(field, raw)
	}
	return value, nil
}

func optionalMakeCredentialBytes(request map[uint64]cbor.RawMessage, key uint64, field string) ([]byte, bool, error) {
	raw, ok := request[key]
	if !ok {
		return nil, false, nil
	}
	value, err := makeCredentialBytes(raw, field)
	return value, true, err
}

func makeCredentialRequiredUint(request map[uint64]cbor.RawMessage, key uint64, field string) (uint64, error) {
	raw, ok := request[key]
	if !ok {
		return 0, makeCredentialError(statusMissingParameter, fmt.Errorf("missing parameter %d", key))
	}
	if !hasCBORMajorType(raw, 0) {
		return 0, makeCredentialUnexpectedType(field, raw)
	}
	var value uint64
	if err := cbor.Unmarshal(raw, &value); err != nil {
		return 0, makeCredentialUnexpectedType(field, raw)
	}
	return value, nil
}

func makeCredentialBytes(raw cbor.RawMessage, field string) ([]byte, error) {
	if !hasCBORMajorType(raw, 2) {
		return nil, makeCredentialUnexpectedType(field, raw)
	}
	var value cbor.ByteString
	if err := cbor.Unmarshal(raw, &value); err != nil {
		return nil, makeCredentialUnexpectedType(field, raw)
	}
	return value.Bytes(), nil
}

func makeCredentialString(raw cbor.RawMessage, field string) (string, error) {
	if !hasCBORMajorType(raw, 3) {
		return "", makeCredentialUnexpectedType(field, raw)
	}
	var value string
	if err := cbor.Unmarshal(raw, &value); err != nil {
		return "", makeCredentialUnexpectedType(field, raw)
	}
	return value, nil
}

func makeCredentialInt(raw cbor.RawMessage, field string) (int64, error) {
	if !hasCBORMajorType(raw, 0) && !hasCBORMajorType(raw, 1) {
		return 0, makeCredentialUnexpectedType(field, raw)
	}
	var value int64
	if err := cbor.Unmarshal(raw, &value); err != nil {
		return 0, makeCredentialUnexpectedType(field, raw)
	}
	return value, nil
}

func makeCredentialBool(raw cbor.RawMessage, field string) (bool, error) {
	if len(raw) != 1 || (raw[0] != 0xf4 && raw[0] != 0xf5) {
		return false, makeCredentialUnexpectedType(field, raw)
	}
	return raw[0] == 0xf5, nil
}

func hasCBORMajorType(raw cbor.RawMessage, major byte) bool {
	return len(raw) > 0 && raw[0]>>5 == major
}

func makeCredentialUnexpectedType(field string, raw cbor.RawMessage) error {
	return makeCredentialError(statusCBORUnexpectedType, fmt.Errorf("%s has unexpected CBOR type 0x%x", field, firstCBORByte(raw)))
}

func firstCBORByte(raw cbor.RawMessage) byte {
	if len(raw) == 0 {
		return 0
	}
	return raw[0]
}

func makeCredentialError(status byte, err error) error {
	return ctapError(status, err)
}
