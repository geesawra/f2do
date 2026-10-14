// Simplified dispatch; INIT/CBOR and Go error checks omitted.
var fullResp []byte
var framedError bool // Starts false.
switch t.Command {
case CommandPing:
	fullResp = t.Data() // Payload only; framedError stays false.
default:
	fullResp = ctaphidError(t, ErrInvalidCmd) // Header included.
	framedError = true
}
if framedError {
	return [][]byte{fullResp}, nil
}
return formatResponse(t, fullResp)
