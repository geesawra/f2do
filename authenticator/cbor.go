package authenticator

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
	"github.com/geesawra/f2do/ctaphid"
)

// decodeCTAPRequest enforces the CTAP 2.1 section 8 message-encoding rules
// before exposing recognized unsigned top-level keys to command validation.
func decodeCTAPRequest(data []byte, command string) (map[uint64]cbor.RawMessage, error) {
	decoder, err := cbor.DecOptions{
		DupMapKey:       cbor.DupMapKeyEnforcedAPF,
		IndefLength:     cbor.IndefLengthForbidden,
		TagsMd:          cbor.TagsForbidden,
		MaxNestedLevels: 4,
	}.DecMode()
	if err != nil {
		panic(fmt.Errorf("create CTAP2 decoder: %w", err))
	}
	if err := decoder.Wellformed(data); err != nil {
		return nil, ctapError(statusInvalidCBOR, err)
	}
	if _, err := scanCanonicalCBORItem(data, 0); err != nil {
		return nil, ctapError(statusInvalidCBOR, err)
	}

	major, pairs, headerLength, err := decodeCBORHead(data, 0)
	if err != nil || major != 5 {
		if err == nil {
			err = fmt.Errorf("%s request is not a map", command)
		}
		return nil, ctapError(statusCBORUnexpectedType, err)
	}

	request := make(map[uint64]cbor.RawMessage)
	position := headerLength
	for range pairs {
		keyStart := position
		keyEnd, err := scanCanonicalCBORItem(data, keyStart)
		if err != nil {
			return nil, ctapError(statusInvalidCBOR, err)
		}
		valueStart := keyEnd
		valueEnd, err := scanCanonicalCBORItem(data, valueStart)
		if err != nil {
			return nil, ctapError(statusInvalidCBOR, err)
		}

		keyMajor, key, _, err := decodeCBORHead(data, keyStart)
		if err != nil {
			return nil, ctapError(statusInvalidCBOR, err)
		}
		if keyMajor == 0 {
			request[key] = cbor.RawMessage(data[valueStart:valueEnd])
		}
		position = valueEnd
	}
	if position != len(data) {
		return nil, ctapError(statusInvalidCBOR, errors.New("trailing CBOR data"))
	}
	return request, nil
}

// scanCanonicalCBORItem returns the first byte following a canonical CBOR item.
// Unlike a decode/re-encode check, it preserves CTAP's semantic distinction
// between equal floating-point values encoded at different widths.
func scanCanonicalCBORItem(data []byte, start int) (int, error) {
	major, argument, headLength, err := decodeCBORHead(data, start)
	if err != nil {
		return 0, err
	}
	additional := data[start] & 0x1f
	if major <= 5 && !isMinimalCBORArgument(additional, argument) {
		return 0, errors.New("CBOR integer or length is not minimally encoded")
	}
	position := start + headLength

	switch major {
	case 0, 1:
		return position, nil
	case 2, 3:
		if argument > uint64(len(data)-position) {
			return 0, errors.New("CBOR string length exceeds input")
		}
		return position + int(argument), nil
	case 4:
		for range argument {
			position, err = scanCanonicalCBORItem(data, position)
			if err != nil {
				return 0, err
			}
		}
		return position, nil
	case 5:
		var previousKey []byte
		for range argument {
			keyStart := position
			position, err = scanCanonicalCBORItem(data, position)
			if err != nil {
				return 0, err
			}
			key := data[keyStart:position]
			if previousKey != nil && compareCanonicalCBORKeys(previousKey, key) >= 0 {
				return 0, errors.New("CBOR map keys are not in CTAP2 canonical order")
			}
			previousKey = key
			position, err = scanCanonicalCBORItem(data, position)
			if err != nil {
				return 0, err
			}
		}
		return position, nil
	case 6:
		return 0, errors.New("CBOR tags are forbidden")
	case 7:
		if additional == 24 && argument < 32 {
			return 0, errors.New("CBOR simple value is not minimally encoded")
		}
		return position, nil
	default:
		return 0, errors.New("invalid CBOR major type")
	}
}

func decodeCBORHead(data []byte, start int) (major byte, argument uint64, length int, err error) {
	if start < 0 || start >= len(data) {
		return 0, 0, 0, errors.New("truncated CBOR item")
	}
	initial := data[start]
	major = initial >> 5
	additional := initial & 0x1f
	switch {
	case additional < 24:
		return major, uint64(additional), 1, nil
	case additional == 24:
		if start+2 > len(data) {
			return 0, 0, 0, errors.New("truncated CBOR uint8 argument")
		}
		return major, uint64(data[start+1]), 2, nil
	case additional == 25:
		if start+3 > len(data) {
			return 0, 0, 0, errors.New("truncated CBOR uint16 argument")
		}
		return major, uint64(binary.BigEndian.Uint16(data[start+1 : start+3])), 3, nil
	case additional == 26:
		if start+5 > len(data) {
			return 0, 0, 0, errors.New("truncated CBOR uint32 argument")
		}
		return major, uint64(binary.BigEndian.Uint32(data[start+1 : start+5])), 5, nil
	case additional == 27:
		if start+9 > len(data) {
			return 0, 0, 0, errors.New("truncated CBOR uint64 argument")
		}
		return major, binary.BigEndian.Uint64(data[start+1 : start+9]), 9, nil
	case additional == 31:
		return 0, 0, 0, errors.New("indefinite-length CBOR item")
	default:
		return 0, 0, 0, errors.New("reserved CBOR additional information")
	}
}

func isMinimalCBORArgument(additional byte, argument uint64) bool {
	switch additional {
	case 24:
		return argument >= 24
	case 25:
		return argument > 0xff
	case 26:
		return argument > 0xffff
	case 27:
		return argument > 0xffffffff
	default:
		return true
	}
}

func compareCanonicalCBORKeys(left, right []byte) int {
	leftMajor := left[0] >> 5
	rightMajor := right[0] >> 5
	if leftMajor != rightMajor {
		return int(leftMajor) - int(rightMajor)
	}
	if len(left) != len(right) {
		return len(left) - len(right)
	}
	return bytes.Compare(left, right)
}

func ctapError(status byte, err error) error {
	return ctaphid.Error{Byte: status, Err: err}
}
