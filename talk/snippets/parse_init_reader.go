func parseInitReader(r io.Reader) (p initPacket, err error) {
	if _, err = io.ReadFull(r, p.ChannelID[:]); err != nil {
		return
	}
	if err = binary.Read(r, binary.BigEndian, &p.Command); err != nil {
		return
	}
	if err = binary.Read(r, binary.BigEndian, &p.PayloadLength); err != nil {
		return
	}
	if _, err = io.ReadFull(r, p.Data[:]); err != nil {
		return
	}
	if !isCommand(p.Command) {
		return p, errors.New("not an init packet")
	}
	return p, nil
}
