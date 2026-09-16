package safe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
)

const armoryDerivationDomain = "f2do armory es256 scalar v1"

// deriveArmoryPrivateKey hashes the DCP-derived seed, a domain label, and the
// public credential ID until the digest is a valid P-256 private scalar. The
// deterministic result lets the Safe recover the key after restart without
// storing private-key material.
func deriveArmoryPrivateKey(seed, credentialID []byte) (*ecdsa.PrivateKey, error) {
	if len(seed) == 0 || len(credentialID) != credentialIDSize {
		return nil, errors.New("invalid Armory key derivation input")
	}

	curve := elliptic.P256()
	order := curve.Params().N
	for counter := uint32(0); ; counter++ {
		hash := sha256.New()
		_, _ = hash.Write([]byte(armoryDerivationDomain))
		_, _ = hash.Write(seed)
		_, _ = hash.Write(credentialID)
		var counterBytes [4]byte
		binary.BigEndian.PutUint32(counterBytes[:], counter)
		_, _ = hash.Write(counterBytes[:])

		d := new(big.Int).SetBytes(hash.Sum(nil))
		if d.Sign() != 0 && d.Cmp(order) < 0 {
			x, y := curve.ScalarBaseMult(d.Bytes())
			return &ecdsa.PrivateKey{
				PublicKey: ecdsa.PublicKey{
					Curve: curve,
					X:     x,
					Y:     y,
				},
				D: d,
			}, nil
		}
		if counter == ^uint32(0) {
			break
		}
	}
	return nil, errors.New("Armory key derivation exhausted")
}
