package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"filippo.io/passkey"
	"github.com/geesawra/f2do/authenticator"
)

type ceremonyRunner struct {
	ctap    *ctapClient
	pinAuth *pinClient
	rp      *passkey.RelyingParty

	pinValue string
	rpID     string
	origin   string
	user     passkey.User
}

func (r *ceremonyRunner) run() error {
	passkeyRecord, err := r.runRegistration()
	if err != nil {
		return err
	}

	// authenticatorMakeCredential consumes the permissions of a protocol 2
	// PIN/UV token after user presence, so login needs a fresh token.
	if _, err := r.pinAuth.tokenForPIN(r.pinValue, r.rpID); err != nil {
		return fmt.Errorf("refresh PIN/UV token after registration: %w", err)
	}

	loginRequest, loginOptionsJSON, err := r.rp.NewLogin()
	if err != nil {
		return fmt.Errorf("create login options: %w", err)
	}
	loginOptions, err := parseRequestOptions(loginOptionsJSON)
	if err != nil {
		return err
	}
	loginCredential, err := r.login(loginOptions)
	if err != nil {
		return err
	}
	response, err := passkey.ParseResponse(loginCredential)
	if err != nil {
		return fmt.Errorf("parse login response: %w", err)
	}
	result, err := r.rp.Login(response, loginRequest, []string{passkeyRecord})
	if err != nil {
		return fmt.Errorf("verify login: %w", err)
	}

	fmt.Printf("registration verified; login verified (matched=%d, user_verified=%t)\n", result.Matched, result.UserVerified)
	return nil
}

func (r *ceremonyRunner) runRegistration() (string, error) {
	info, err := r.ctap.getInfo()
	if err != nil {
		return "", err
	}
	if err := validateAuthenticatorInfo(info); err != nil {
		return "", err
	}

	retries, err := r.pinAuth.getRetries()
	if err != nil {
		return "", err
	}
	if retries == 0 {
		return "", errors.New("authenticator PIN is blocked")
	}
	if !info.Options["clientPin"] {
		if err := r.pinAuth.setPIN(r.pinValue); err != nil {
			return "", err
		}
	}
	if _, err := r.pinAuth.tokenForPIN(r.pinValue, r.rpID); err != nil {
		return "", err
	}

	registrationOptionsJSON, err := r.rp.NewRegistration(r.user, nil)
	if err != nil {
		return "", fmt.Errorf("create registration options: %w", err)
	}
	registrationOptions, err := parseCreationOptions(registrationOptionsJSON)
	if err != nil {
		return "", err
	}
	registrationCredential, err := r.register(registrationOptions)
	if err != nil {
		return "", err
	}
	passkeyRecord, err := r.rp.Register(registrationCredential)
	if err != nil {
		return "", fmt.Errorf("verify registration: %w", err)
	}
	return passkeyRecord, nil
}

func validateAuthenticatorInfo(info authenticatorInfo) error {
	if !containsString(info.Versions, "FIDO_2_1") {
		return fmt.Errorf("authenticator does not advertise FIDO_2_1: %q", info.Versions)
	}
	if containsString(info.Versions, "FIDO_2_0") {
		return fmt.Errorf("authenticator advertises forbidden CTAP2.0 compatibility: %q", info.Versions)
	}
	if len(info.AAGUID) != 16 {
		return fmt.Errorf("authenticator returned an invalid AAGUID length %d", len(info.AAGUID))
	}
	if !info.Options["rk"] {
		return errors.New("authenticator does not advertise discoverable credentials")
	}
	if !containsUint8(info.PinUvAuthProtocols, pinProtocol2) {
		return errors.New("authenticator does not advertise PIN/UV auth protocol 2")
	}
	if !info.Options["pinUvAuthToken"] {
		return errors.New("authenticator does not advertise PIN/UV auth tokens")
	}
	if info.MinPINLength != 4 {
		return fmt.Errorf("authenticator minimum PIN length is %d, want 4", info.MinPINLength)
	}
	if len(info.Extensions) != 0 {
		return fmt.Errorf("authenticator advertises unsupported extensions: %q", info.Extensions)
	}
	if info.Options["credMgmt"] || info.Options["alwaysUv"] || info.Options["uv"] {
		return fmt.Errorf("authenticator advertises an unsupported option: %v", info.Options)
	}
	if !containsString(info.Transports, "usb") {
		return fmt.Errorf("authenticator does not advertise USB transport: %q", info.Transports)
	}
	if len(info.Algorithms) != 1 || info.Algorithms[0].Type != "public-key" || info.Algorithms[0].Alg != -7 {
		return fmt.Errorf("authenticator algorithms are %+v, want public-key ES256 only", info.Algorithms)
	}
	return nil
}

func (r *ceremonyRunner) register(options creationOptions) ([]byte, error) {
	if options.RP.ID != r.rpID {
		return nil, fmt.Errorf("registration options RP ID %q does not match configured RP ID %q", options.RP.ID, r.rpID)
	}
	clientData, clientDataHash, err := makeClientData("webauthn.create", options.Challenge, r.origin)
	if err != nil {
		return nil, err
	}
	userID, err := decodeBase64URL(options.User.ID)
	if err != nil {
		return nil, fmt.Errorf("decode registration user ID: %w", err)
	}

	params := make([]any, 0, len(options.PubKeyCredParams))
	for _, parameter := range options.PubKeyCredParams {
		params = append(params, map[string]any{
			"type": parameter.Type,
			"alg":  parameter.Alg,
		})
	}

	excludeList := make([]any, 0, len(options.ExcludeCredentials))
	for _, credential := range options.ExcludeCredentials {
		if credential.Type != "public-key" {
			return nil, fmt.Errorf("unsupported excluded credential type %q", credential.Type)
		}
		id, err := decodeBase64URL(credential.ID)
		if err != nil {
			return nil, fmt.Errorf("decode excluded credential ID: %w", err)
		}
		descriptor := map[string]any{
			"type": credential.Type,
			"id":   id,
		}
		if len(credential.Transports) > 0 {
			descriptor["transports"] = credential.Transports
		}
		excludeList = append(excludeList, descriptor)
	}
	pinAuth, err := r.pinAuth.authenticateClientDataHash(clientDataHash[:])
	if err != nil {
		return nil, fmt.Errorf("authenticate make credential request: %w", err)
	}

	request := map[int]any{
		1: clientDataHash[:],
		2: map[string]any{
			"id":   options.RP.ID,
			"name": options.RP.Name,
		},
		3: map[string]any{
			"id":          userID,
			"name":        options.User.Name,
			"displayName": options.User.DisplayName,
		},
		4: params,
		7: map[string]any{"rk": true, "up": true},
		8: pinAuth,
		9: pinProtocol2,
	}
	if len(excludeList) > 0 {
		request[5] = excludeList
	}

	var response makeCredentialResponse
	if err := r.ctap.command(byte(authenticator.CommandMakeCredential), request, &response); err != nil {
		return nil, fmt.Errorf("authenticatorMakeCredential: %w", err)
	}
	if response.Format != "none" {
		return nil, fmt.Errorf("unsupported attestation format %q", response.Format)
	}
	if response.AttStmt == nil {
		return nil, errors.New("none attestation response omits attStmt")
	}
	if len(response.AttStmt) != 0 {
		return nil, errors.New("none attestation response has a nonempty attStmt")
	}
	if len(response.AuthData) == 0 {
		return nil, errors.New("registration response has no authenticator data")
	}
	credentialID, err := credentialIDFromAuthData(response.AuthData)
	if err != nil {
		return nil, err
	}

	attestationObject, err := encodeCBOR(map[string]any{
		"fmt":      response.Format,
		"authData": response.AuthData,
		"attStmt":  response.AttStmt,
	})
	if err != nil {
		return nil, fmt.Errorf("encode attestation object: %w", err)
	}

	return json.Marshal(map[string]any{
		"id":    encodeBase64URL(credentialID),
		"rawId": encodeBase64URL(credentialID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    encodeBase64URL(clientData),
			"attestationObject": encodeBase64URL(attestationObject),
			"transports":        []string{"usb"},
		},
		"clientExtensionResults": map[string]any{
			"credProps": map[string]any{"rk": true},
		},
	})
}

func (r *ceremonyRunner) login(options requestOptions) ([]byte, error) {
	if options.RPID != r.rpID {
		return nil, fmt.Errorf("login options RP ID %q does not match configured RP ID %q", options.RPID, r.rpID)
	}
	clientData, clientDataHash, err := makeClientData("webauthn.get", options.Challenge, r.origin)
	if err != nil {
		return nil, err
	}

	request := map[int]any{
		1: options.RPID,
		2: clientDataHash[:],
		5: map[string]any{"up": true},
		7: pinProtocol2,
	}
	pinAuth, err := r.pinAuth.authenticateClientDataHash(clientDataHash[:])
	if err != nil {
		return nil, fmt.Errorf("authenticate get assertion request: %w", err)
	}
	request[6] = pinAuth

	var response getAssertionResponse
	if err := r.ctap.command(byte(authenticator.CommandGetAssertion), request, &response); err != nil {
		return nil, fmt.Errorf("authenticatorGetAssertion: %w", err)
	}
	if response.NumberOfCredentials != nil {
		return nil, errors.New("assertion response includes unsupported numberOfCredentials")
	}
	if response.Credential.Type != "public-key" || len(response.Credential.ID) == 0 {
		return nil, errors.New("assertion response has an invalid credential descriptor")
	}
	if len(response.AuthData) == 0 || len(response.Signature) == 0 || len(response.User.ID) == 0 {
		return nil, errors.New("assertion response is missing authenticator data, signature, or user ID")
	}

	return json.Marshal(map[string]any{
		"id":    encodeBase64URL(response.Credential.ID),
		"rawId": encodeBase64URL(response.Credential.ID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    encodeBase64URL(clientData),
			"authenticatorData": encodeBase64URL(response.AuthData),
			"signature":         encodeBase64URL(response.Signature),
			"userHandle":        encodeBase64URL(response.User.ID),
		},
		"clientExtensionResults": map[string]any{},
	})
}

func makeClientData(typ, challenge, origin string) ([]byte, [32]byte, error) {
	clientData, err := json.Marshal(struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}{
		Type:      typ,
		Challenge: challenge,
		Origin:    origin,
	})
	if err != nil {
		return nil, [32]byte{}, fmt.Errorf("encode client data: %w", err)
	}
	return clientData, sha256.Sum256(clientData), nil
}

func credentialIDFromAuthData(authData []byte) ([]byte, error) {
	const credentialDataOffset = 32 + 1 + 4 + 16
	if len(authData) < credentialDataOffset+2 || authData[32]&0x40 == 0 {
		return nil, errors.New("registration authenticator data has no attested credential data")
	}
	credentialLength := int(authData[credentialDataOffset])<<8 | int(authData[credentialDataOffset+1])
	credentialStart := credentialDataOffset + 2
	credentialEnd := credentialStart + credentialLength
	if credentialLength < 16 || credentialEnd > len(authData) {
		return nil, fmt.Errorf("invalid attested credential ID length %d", credentialLength)
	}
	return append([]byte(nil), authData[credentialStart:credentialEnd]...), nil
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func containsUint8(values []uint8, want uint8) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
