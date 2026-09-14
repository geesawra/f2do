package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"unicode/utf8"

	"github.com/geesawra/f2do/authenticator"
)

const (
	pinProtocol2 uint8 = 2

	clientPINGetRetries      uint8 = 0x01
	clientPINGetKeyAgreement uint8 = 0x02
	clientPINSetPIN          uint8 = 0x03
	clientPINGETokenWithPIN  uint8 = 0x09

	permissionMakeCredential uint8 = 0x01
	permissionGetAssertion   uint8 = 0x02
)

type coseAgreementKey struct {
	KTY uint8  `cbor:"1,keyasint"`
	Alg int32  `cbor:"3,keyasint"`
	Crv uint8  `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

type getPINRetriesRequest struct {
	Protocol uint8 `cbor:"1,keyasint"`
	Command  uint8 `cbor:"2,keyasint"`
}

type getKeyAgreementRequest struct {
	Protocol uint8 `cbor:"1,keyasint"`
	Command  uint8 `cbor:"2,keyasint"`
}

type getKeyAgreementResponse struct {
	Key coseAgreementKey `cbor:"1,keyasint"`
}

type setPINRequest struct {
	Protocol       uint8  `cbor:"1,keyasint"`
	Command        uint8  `cbor:"2,keyasint"`
	PlatformKey    any    `cbor:"3,keyasint"`
	PinUvAuthParam []byte `cbor:"4,keyasint"`
	NewPinEnc      []byte `cbor:"5,keyasint"`
}

type getPINTokenRequest struct {
	Protocol      uint8  `cbor:"1,keyasint"`
	Command       uint8  `cbor:"2,keyasint"`
	PlatformKey   any    `cbor:"3,keyasint"`
	PinHashEnc    []byte `cbor:"6,keyasint"`
	Permissions   uint8  `cbor:"9,keyasint"`
	PermissionsRP string `cbor:"10,keyasint"`
}

// pinClient implements the platform side of CTAP PIN/UV auth protocol 2.
// It deliberately retains only the current ephemeral agreement key, shared
// secret, and token needed by this one unattended test run.
type pinClient struct {
	ctap *ctapClient

	private *ecdsa.PrivateKey
	peer    coseAgreementKey
	shared  []byte
	token   []byte
}

func newPINClient(ctap *ctapClient) *pinClient {
	return &pinClient{ctap: ctap}
}

func (p *pinClient) getRetries() (uint8, error) {
	var response struct {
		Retries uint8 `cbor:"3,keyasint"`
	}
	if err := p.ctap.command(byte(authenticator.CommandClientPIN), getPINRetriesRequest{
		Protocol: pinProtocol2,
		Command:  clientPINGetRetries,
	}, &response); err != nil {
		return 0, fmt.Errorf("get PIN retries: %w", err)
	}
	return response.Retries, nil
}

func (p *pinClient) establish() error {
	var response getKeyAgreementResponse
	if err := p.ctap.command(byte(authenticator.CommandClientPIN), getKeyAgreementRequest{
		Protocol: pinProtocol2,
		Command:  clientPINGetKeyAgreement,
	}, &response); err != nil {
		return fmt.Errorf("get PIN key agreement: %w", err)
	}
	if response.Key.KTY != 2 || response.Key.Alg != -25 || response.Key.Crv != 1 || len(response.Key.X) != 32 || len(response.Key.Y) != 32 {
		return errors.New("authenticator returned an invalid P-256 PIN key agreement key")
	}
	if !elliptic.P256().IsOnCurve(bytesToInt(response.Key.X), bytesToInt(response.Key.Y)) {
		return errors.New("authenticator returned a PIN key agreement point off the P-256 curve")
	}

	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate PIN key agreement key: %w", err)
	}

	x, _ := elliptic.P256().ScalarMult(bytesToInt(response.Key.X), bytesToInt(response.Key.Y), private.D.Bytes())
	if x == nil {
		return errors.New("derive PIN shared secret: invalid shared point")
	}
	z := make([]byte, 32)
	xBytes := x.Bytes()
	copy(z[len(z)-len(xBytes):], xBytes)

	hmacKey, err := hkdf.Key(sha256.New, z, make([]byte, 32), "CTAP2 HMAC key", 32)
	if err != nil {
		return fmt.Errorf("derive PIN HMAC key: %w", err)
	}
	aesKey, err := hkdf.Key(sha256.New, z, make([]byte, 32), "CTAP2 AES key", 32)
	if err != nil {
		return fmt.Errorf("derive PIN AES key: %w", err)
	}

	p.private = private
	p.peer = response.Key
	p.shared = append(hmacKey, aesKey...)
	p.token = nil
	return nil
}

func (p *pinClient) platformKey() map[int]any {
	return map[int]any{
		1:  2,
		3:  -25,
		-1: 1,
		-2: leftPad32(p.private.PublicKey.X.Bytes()),
		-3: leftPad32(p.private.PublicKey.Y.Bytes()),
	}
}

func (p *pinClient) setPIN(pin string) error {
	if !utf8.ValidString(pin) {
		return errors.New("PIN is not valid UTF-8")
	}
	if strings.IndexByte(pin, 0) >= 0 {
		return errors.New("PIN must not contain NUL")
	}
	if utf8.RuneCountInString(pin) < 4 || len([]byte(pin)) > 63 {
		return errors.New("PIN must contain at least 4 Unicode code points and at most 63 UTF-8 bytes")
	}
	if err := p.establish(); err != nil {
		return err
	}

	padded := make([]byte, 64)
	copy(padded, []byte(pin))
	newPINEnc, err := p.encrypt(padded)
	if err != nil {
		return fmt.Errorf("encrypt new PIN: %w", err)
	}
	pinAuth := p.authenticate(newPINEnc)

	if err := p.ctap.command(byte(authenticator.CommandClientPIN), setPINRequest{
		Protocol:       pinProtocol2,
		Command:        clientPINSetPIN,
		PlatformKey:    p.platformKey(),
		PinUvAuthParam: pinAuth,
		NewPinEnc:      newPINEnc,
	}, nil); err != nil {
		return fmt.Errorf("set PIN: %w", err)
	}

	return nil
}

func (p *pinClient) tokenForPIN(pin, rpID string) ([]byte, error) {
	if err := p.establish(); err != nil {
		return nil, err
	}

	digest := sha256.Sum256([]byte(pin))
	pinHashEnc, err := p.encrypt(digest[:16])
	if err != nil {
		return nil, fmt.Errorf("encrypt PIN hash: %w", err)
	}

	var response struct {
		Token []byte `cbor:"2,keyasint"`
	}
	if err := p.ctap.command(byte(authenticator.CommandClientPIN), getPINTokenRequest{
		Protocol:      pinProtocol2,
		Command:       clientPINGETokenWithPIN,
		PlatformKey:   p.platformKey(),
		PinHashEnc:    pinHashEnc,
		Permissions:   permissionMakeCredential | permissionGetAssertion,
		PermissionsRP: rpID,
	}, &response); err != nil {
		return nil, fmt.Errorf("get PIN/UV token: %w", err)
	}

	token, err := p.decrypt(response.Token)
	if err != nil {
		return nil, fmt.Errorf("decrypt PIN/UV token: %w", err)
	}
	if len(token) != 32 {
		return nil, fmt.Errorf("authenticator returned a %d-byte PIN/UV token, want 32", len(token))
	}
	p.token = token
	return append([]byte(nil), token...), nil
}

func (p *pinClient) authenticate(message []byte) []byte {
	mac := hmac.New(sha256.New, p.shared[:32])
	_, _ = mac.Write(message)
	return mac.Sum(nil)
}

func (p *pinClient) authenticateClientDataHash(clientDataHash []byte) ([]byte, error) {
	if len(clientDataHash) != sha256.Size {
		return nil, fmt.Errorf("client data hash is %d bytes, want %d", len(clientDataHash), sha256.Size)
	}
	if len(p.token) != 32 {
		return nil, errors.New("PIN/UV token is not available")
	}
	return p.authenticateWithToken(clientDataHash), nil
}

func (p *pinClient) authenticateWithToken(message []byte) []byte {
	mac := hmac.New(sha256.New, p.token)
	_, _ = mac.Write(message)
	return mac.Sum(nil)
}

func (p *pinClient) encrypt(plaintext []byte) ([]byte, error) {
	if len(plaintext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("plaintext length %d is not an AES block multiple", len(plaintext))
	}
	block, err := aes.NewCipher(p.shared[32:])
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, err
	}
	ciphertext := make([]byte, aes.BlockSize+len(plaintext))
	copy(ciphertext, iv)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext[aes.BlockSize:], plaintext)
	return ciphertext, nil
}

func (p *pinClient) decrypt(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < 2*aes.BlockSize || (len(ciphertext)-aes.BlockSize)%aes.BlockSize != 0 {
		return nil, errors.New("encrypted PIN value has an invalid length")
	}
	block, err := aes.NewCipher(p.shared[32:])
	if err != nil {
		return nil, err
	}
	iv := ciphertext[:aes.BlockSize]
	plaintext := make([]byte, len(ciphertext)-aes.BlockSize)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plaintext, ciphertext[aes.BlockSize:])
	return plaintext, nil
}

func bytesToInt(value []byte) *big.Int {
	return new(big.Int).SetBytes(value)
}

func leftPad32(value []byte) []byte {
	padded := make([]byte, 32)
	copy(padded[len(padded)-len(value):], value)
	return padded
}
