// Simplified dispatch; INIT/CBOR and Go error checks omitted.
var fullResp []byte
switch t.Command {
case CommandPing:
	fullResp = t.Data() // Payload only.
default:
	fullResp = ctaphidError(t, ErrInvalidCmd) // Header included.
}
if len(fullResp) == MaxPacketSize && fullResp[4] == byte(CommandError) {
	return [][]byte{fullResp}, nil
}
return formatResponse(t, fullResp)
