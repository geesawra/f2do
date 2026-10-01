// Fields from parseInitPacket; validation checks omitted.
cid, err := parseChannelID(br)
ip.ChannelID = cid
_, err = io.ReadFull(br, command[:])
ip.Command = Command(command[0])
pl, err := parsePayloadLength(br)
ip.PayloadLength = pl
_, err = io.ReadFull(br, ip.Data[:])
