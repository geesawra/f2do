//go:build tamago

package main

import (
	"crypto/tls"
	_ "embed"
)

//go:embed tls/cert.pem
var tlsCertificate []byte

//go:embed tls/key.pem
var tlsPrivateKey []byte

func armoryTLSConfig() (*tls.Config, error) {
	certificate, err := tls.X509KeyPair(tlsCertificate, tlsPrivateKey)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate},
	}, nil
}
