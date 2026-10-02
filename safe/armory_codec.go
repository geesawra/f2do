package safe

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/crc32"
	"unicode/utf8"
)

const (
	armoryRecordMagic      = "F2DO"
	armoryRecordVersion    = 3
	armoryLegacyVersion    = 2
	armoryRecordSize       = 4 * 1024
	armoryRecordHeaderSize = 12
	armoryMaxCredentials   = 4
	armoryMaxRPID          = 64
	armoryMaxUserID        = 64
	armoryMaxUserName      = 64
	armoryMaxDisplayName   = 64
)

var (
	errArmoryRecordMissing = errors.New("armory Safe record is uninitialized")
	errArmoryRecordInvalid = errors.New("armory Safe record is invalid")
	errArmoryStateInvalid  = errors.New("armory Safe state is invalid")
)

type armoryCredentialRecord struct {
	used            bool
	id              [credentialIDSize]byte
	rpID            string
	userID          []byte
	userName        string
	userDisplayName string
	counter         uint32
	created         uint64
}

type armoryPersistentState struct {
	pinSet      bool
	pinHash     [PINHashSize]byte
	retries     uint8
	credentials [armoryMaxCredentials]armoryCredentialRecord
}

type armoryWireState struct {
	PINSet      bool                   `json:"p"`
	PINHash     []byte                 `json:"h,omitempty"`
	Retries     uint8                  `json:"r"`
	Credentials []armoryWireCredential `json:"c,omitempty"`
}

type armoryWireCredential struct {
	ID              []byte `json:"i"`
	RPID            []byte `json:"r"`
	UserID          []byte `json:"u,omitempty"`
	UserName        []byte `json:"n,omitempty"`
	UserDisplayName []byte `json:"d,omitempty"`
	Counter         uint32 `json:"c"`
	Created         uint64 `json:"o,omitempty"`
}

func newArmoryPersistentState() armoryPersistentState {
	return armoryPersistentState{retries: DefaultPINRetries}
}

func encodeArmoryRecord(state armoryPersistentState) ([]byte, error) {
	if err := validateArmoryPersistentState(state); err != nil {
		return nil, err
	}
	wire := armoryWireState{
		PINSet:  state.pinSet,
		Retries: state.retries,
	}
	if state.pinSet {
		wire.PINHash = cloneBytes(state.pinHash[:])
	}
	for i := range state.credentials {
		credential := state.credentials[i]
		if !credential.used {
			continue
		}
		if err := validateArmoryCredentialRecord(credential); err != nil {
			return nil, err
		}
		wire.Credentials = append(wire.Credentials, armoryWireCredential{
			ID:              cloneBytes(credential.id[:]),
			RPID:            []byte(credential.rpID),
			UserID:          cloneBytes(credential.userID),
			UserName:        []byte(credential.userName),
			UserDisplayName: []byte(credential.userDisplayName),
			Counter:         credential.counter,
			Created:         credential.created,
		})
	}

	payload, err := json.Marshal(wire)
	if err != nil {
		return nil, err
	}
	if len(payload) > armoryRecordSize-armoryRecordHeaderSize {
		return nil, ErrStorageFull
	}

	record := make([]byte, armoryRecordSize)
	copy(record, armoryRecordMagic)
	record[4] = armoryRecordVersion
	binary.LittleEndian.PutUint16(record[6:8], uint16(len(payload)))
	binary.LittleEndian.PutUint32(record[8:12], crc32.ChecksumIEEE(payload))
	copy(record[armoryRecordHeaderSize:], payload)
	return record, nil
}

func decodeArmoryRecord(record []byte) (armoryPersistentState, error) {
	if len(record) != armoryRecordSize {
		return armoryPersistentState{}, errArmoryRecordInvalid
	}
	if allZero(record) {
		return armoryPersistentState{}, errArmoryRecordMissing
	}
	payloadLength := int(binary.LittleEndian.Uint16(record[6:8]))
	if string(record[:len(armoryRecordMagic)]) != armoryRecordMagic ||
		(record[4] != armoryRecordVersion && record[4] != armoryLegacyVersion) ||
		record[5] != 0 ||
		payloadLength == 0 ||
		payloadLength > armoryRecordSize-armoryRecordHeaderSize {
		return armoryPersistentState{}, errArmoryRecordInvalid
	}

	payload := record[armoryRecordHeaderSize : armoryRecordHeaderSize+payloadLength]
	if !allZero(record[armoryRecordHeaderSize+payloadLength:]) {
		return armoryPersistentState{}, errArmoryRecordInvalid
	}
	if binary.LittleEndian.Uint32(record[8:12]) != crc32.ChecksumIEEE(payload) {
		return armoryPersistentState{}, errArmoryRecordInvalid
	}

	var wire armoryWireState
	if err := json.Unmarshal(payload, &wire); err != nil {
		return armoryPersistentState{}, errArmoryRecordInvalid
	}
	canonical, err := json.Marshal(wire)
	if err != nil || !bytes.Equal(payload, canonical) {
		return armoryPersistentState{}, errArmoryRecordInvalid
	}
	if (wire.PINSet && len(wire.PINHash) != PINHashSize) ||
		(!wire.PINSet && len(wire.PINHash) != 0) {
		return armoryPersistentState{}, errArmoryRecordInvalid
	}
	if len(wire.Credentials) > armoryMaxCredentials {
		return armoryPersistentState{}, errArmoryRecordInvalid
	}

	state := newArmoryPersistentState()
	state.pinSet = wire.PINSet
	state.retries = wire.Retries
	copy(state.pinHash[:], wire.PINHash)
	for i, wireCredential := range wire.Credentials {
		credential := &state.credentials[i]
		credential.used = true
		if len(wireCredential.ID) != credentialIDSize {
			return armoryPersistentState{}, errArmoryRecordInvalid
		}
		if !utf8.Valid(wireCredential.RPID) ||
			!utf8.Valid(wireCredential.UserName) ||
			!utf8.Valid(wireCredential.UserDisplayName) {
			return armoryPersistentState{}, errArmoryRecordInvalid
		}
		copy(credential.id[:], wireCredential.ID)
		credential.rpID = string(wireCredential.RPID)
		credential.userID = cloneBytes(wireCredential.UserID)
		credential.userName = string(wireCredential.UserName)
		credential.userDisplayName = string(wireCredential.UserDisplayName)
		credential.counter = wireCredential.Counter
		credential.created = wireCredential.Created
		if err := validateArmoryCredentialRecord(*credential); err != nil {
			return armoryPersistentState{}, errArmoryRecordInvalid
		}
	}
	if err := validateArmoryPersistentState(state); err != nil {
		return armoryPersistentState{}, errArmoryRecordInvalid
	}
	return state, nil
}

func validateArmoryPersistentState(state armoryPersistentState) error {
	if state.retries > DefaultPINRetries ||
		(!state.pinSet && (state.retries != DefaultPINRetries || !allZero(state.pinHash[:]))) {
		return errArmoryStateInvalid
	}

	for i, credential := range state.credentials {
		if !credential.used {
			continue
		}
		if err := validateArmoryCredentialRecord(credential); err != nil {
			return err
		}
		for j := 0; j < i; j++ {
			previous := state.credentials[j]
			if previous.used &&
				(bytes.Equal(previous.id[:], credential.id[:]) ||
					(previous.rpID == credential.rpID && bytes.Equal(previous.userID, credential.userID)) ||
					(previous.created != 0 && previous.created == credential.created)) {
				return errArmoryStateInvalid
			}
		}
	}
	return nil
}

func validateArmoryCredentialRecord(credential armoryCredentialRecord) error {
	if !credential.used ||
		allZero(credential.id[:]) ||
		credential.rpID == "" ||
		!utf8.ValidString(credential.rpID) ||
		len(credential.rpID) > armoryMaxRPID ||
		len(credential.userID) > armoryMaxUserID ||
		!utf8.ValidString(credential.userName) ||
		len(credential.userName) > armoryMaxUserName ||
		!utf8.ValidString(credential.userDisplayName) ||
		len(credential.userDisplayName) > armoryMaxDisplayName {
		return ErrInvalidCredential
	}
	return nil
}

func allZero(value []byte) bool {
	for _, b := range value {
		if b != 0 {
			return false
		}
	}
	return true
}
