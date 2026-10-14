payload := make([]byte, 64)
payload[4] = 0xbf // CommandError
fullResp := payload // PING echoes the payload.
if len(fullResp) == 64 && fullResp[4] == 0xbf {
	return [][]byte{fullResp}, nil // Skips normal HID framing.
}
