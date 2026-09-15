package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"filippo.io/passkey"
)

type flags struct {
	devicePath   string
	rpID         string
	origin       string
	pin          string
	userID       string
	userName     string
	registerOnly bool
}

func (f flags) validate() error {
	for name, value := range map[string]string{
		"device":    f.devicePath,
		"rp-id":     f.rpID,
		"origin":    f.origin,
		"pin":       f.pin,
		"user-id":   f.userID,
		"user-name": f.userName,
	} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("missing %s", name)
		}
	}
	return nil
}

func readFlags() (flags, error) {
	var f flags
	flag.StringVar(&f.devicePath, "device", "/dev/hidraw0", "host-side CTAPHID device path")
	flag.StringVar(&f.rpID, "rp-id", "example.com", "Relying Party ID used for the ceremony")
	flag.StringVar(&f.origin, "origin", "https://example.com", "WebAuthn origin used for the ceremony")
	flag.StringVar(&f.pin, "pin", "", "test-only PIN; prefer F2E2DO_PIN so it is not visible in process arguments")
	flag.StringVar(&f.userID, "user-id", "f2e2do-user", "opaque WebAuthn user ID")
	flag.StringVar(&f.userName, "user-name", "f2e2do@example.com", "WebAuthn user name")
	flag.BoolVar(&f.registerOnly, "register-only", false, "stop after verifying passkey registration")
	flag.Parse()
	if f.pin == "" {
		f.pin = os.Getenv("F2E2DO_PIN")
	}
	return f, f.validate()
}

func main() {
	f, err := readFlags()
	if err != nil {
		log.Fatal(err)
	}

	device, err := os.OpenFile(f.devicePath, os.O_RDWR, 0)
	if err != nil {
		log.Fatalf("open CTAPHID device: %v", err)
	}
	defer func() {
		if err := device.Close(); err != nil {
			log.Printf("close CTAPHID device: %v", err)
		}
	}()

	hid, err := newHIDClient(newHIDRaw(device))
	if err != nil {
		log.Fatal(err)
	}
	ctap := &ctapClient{hid: hid}
	rp, err := passkey.NewRelyingParty(&passkey.Options{
		RPID:   f.rpID,
		Origin: f.origin,
	})
	if err != nil {
		log.Fatalf("configure relying party: %v", err)
	}

	runner := &ceremonyRunner{
		ctap:     ctap,
		pinAuth:  newPINClient(ctap),
		rp:       rp,
		pinValue: f.pin,
		rpID:     f.rpID,
		origin:   f.origin,
		user:     passkey.User{ID: f.userID, Name: f.userName},
	}
	if f.registerOnly {
		if _, err := runner.runRegistration(); err != nil {
			log.Fatal(err)
		}
		fmt.Println("registration verified")
		return
	}
	if err := runner.run(); err != nil {
		log.Fatal(err)
	}
}
