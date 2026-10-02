package demo

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"filippo.io/passkey"
)

const (
	accountStateVersion = 1
	maxAccountStateSize = 1 << 20
)

// Options configures optional durable account storage and authenticator reset.
// Load and Save must both be set or both be nil. Sessions and pending login
// challenges are memory-only and are cleared by reset.
type Options struct {
	// Load returns saved account state, or an empty slice when none exists.
	Load func() ([]byte, error)
	// Save stores replacement account state before returning. An error prevents the
	// new account or passkey record from being published in memory.
	Save func([]byte) error
	// ResetAuthenticator resets the attached authenticator when configured. The
	// demo reset also clears its saved accounts, sessions, and pending logins.
	// The demo omits its reset button when this callback is nil.
	ResetAuthenticator func() error
}

// NewWithOptions creates a relying-party handler with optional durable accounts.
// Storage errors and invalid saved state prevent the handler from starting.
func NewWithOptions(rpID, origin string, options Options) (http.Handler, error) {
	if (options.Load == nil) != (options.Save == nil) {
		return nil, fmt.Errorf("demo account storage requires both Load and Save")
	}
	server, err := newDemoServer(rpID, origin)
	if err != nil {
		return nil, err
	}
	if options.Load != nil {
		state, err := options.Load()
		if err != nil {
			return nil, fmt.Errorf("load demo accounts: %w", err)
		}
		if err := server.loadAccounts(state); err != nil {
			return nil, fmt.Errorf("load demo accounts: %w", err)
		}
		server.save = options.Save
	}
	server.resetAuthenticator = options.ResetAuthenticator
	return server.handler(), nil
}

type accountState struct {
	Version  int            `json:"version"`
	RPID     string         `json:"rpId"`
	Accounts []savedAccount `json:"accounts"`
}

type savedAccount struct {
	Username string   `json:"username"`
	UserID   string   `json:"userId"`
	Passkeys []string `json:"passkeys"`
}

func (s *demoServer) loadAccounts(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if len(data) > maxAccountStateSize {
		return fmt.Errorf("saved account state exceeds %d bytes", maxAccountStateSize)
	}
	var state accountState
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return fmt.Errorf("decode account state: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("unexpected trailing account state")
	}
	if state.Version != accountStateVersion {
		return fmt.Errorf("unsupported account state version %d", state.Version)
	}
	if state.RPID != s.rpID {
		return fmt.Errorf("account state belongs to RP %q, expected %q", state.RPID, s.rpID)
	}
	byName := make(map[string]*demoUser, len(state.Accounts))
	byID := make(map[string]*demoUser, len(state.Accounts))
	for _, account := range state.Accounts {
		if account.Username == "" || len(account.Username) > 128 || strings.TrimSpace(account.Username) != account.Username {
			return fmt.Errorf("invalid saved account name")
		}
		if _, exists := byName[account.Username]; exists {
			return fmt.Errorf("duplicate saved account name")
		}
		if _, exists := byID[account.UserID]; exists {
			return fmt.Errorf("duplicate saved account user ID")
		}
		if _, err := s.rp.NewRegistration(passkey.User{ID: account.UserID, Name: account.Username}, nil); err != nil {
			return fmt.Errorf("invalid saved account: %w", err)
		}
		for _, record := range account.Passkeys {
			verified, err := passkey.UserVerificationAvailable(record)
			if err != nil {
				return fmt.Errorf("invalid saved passkey: %w", err)
			}
			if !verified {
				return fmt.Errorf("saved passkey cannot provide user verification")
			}
		}
		u := &demoUser{username: account.Username, userID: account.UserID, passkeys: account.Passkeys}
		byName[u.username] = u
		byID[u.userID] = u
	}
	s.usersByName, s.usersByID = byName, byID
	return nil
}

// saveUser requires s.mu to be locked. The candidate replaces the account in
// the saved snapshot before its caller publishes it in the live maps.
func (s *demoServer) saveUser(candidate *demoUser) error {
	if s.save == nil {
		return nil
	}
	data, err := s.accountStateLocked(candidate)
	if err != nil {
		return err
	}
	if err := s.save(data); err != nil {
		return fmt.Errorf("save account state: %w", err)
	}
	return nil
}

// accountStateLocked serializes the current accounts, optionally replacing the
// account with candidate. It requires s.mu to be locked.
func (s *demoServer) accountStateLocked(candidate *demoUser) ([]byte, error) {
	state := accountState{Version: accountStateVersion, RPID: s.rpID}
	capacity := len(s.usersByName)
	if candidate != nil {
		capacity++
	}
	state.Accounts = make([]savedAccount, 0, capacity)
	for username, u := range s.usersByName {
		if candidate != nil && username == candidate.username {
			continue
		}
		state.Accounts = append(state.Accounts, savedAccount{Username: u.username, UserID: u.userID, Passkeys: u.passkeys})
	}
	if candidate != nil {
		state.Accounts = append(state.Accounts, savedAccount{
			Username: candidate.username, UserID: candidate.userID, Passkeys: candidate.passkeys,
		})
	}
	return encodeAccountState(state)
}

func encodeAccountState(state accountState) ([]byte, error) {
	slices.SortFunc(state.Accounts, func(a, b savedAccount) int { return strings.Compare(a.Username, b.Username) })
	data, err := json.Marshal(state)
	if err != nil {
		return nil, fmt.Errorf("encode account state: %w", err)
	}
	if len(data) > maxAccountStateSize {
		return nil, fmt.Errorf("account state exceeds %d bytes", maxAccountStateSize)
	}
	return data, nil
}
