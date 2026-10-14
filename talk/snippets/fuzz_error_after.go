resp = ctaphidError(t, ErrInvalidCmd)
framedError = true // PING and CBOR leave this false.

// After command dispatch:
if framedError {
	return [][]byte{fullResp}, nil
}
r, err := formatResponse(t, fullResp)
