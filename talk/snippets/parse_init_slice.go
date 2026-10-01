func parseInitSlice(b []byte) (p initPacket, err error) {
	if len(b) != MaxPacketSize {
		return p, fmt.Errorf("wrong report size: %d", len(b))
	}
	copy(p.ChannelID[:], b[:4])
	p.Command = Command(b[4])
	p.PayloadLength = binary.BigEndian.Uint16(b[5:7])
	copy(p.Data[:], b[7:])
	if !isCommand(p.Command) {
		return p, errors.New("not an init packet")
	}
	return p, nil
}
