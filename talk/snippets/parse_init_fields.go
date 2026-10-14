br := bufio.NewReader(r) // r is an io.Reader, comes from the USB stack
var command [1]byte
var length [2]byte

_, err := io.ReadFull(br, ip.ChannelID[:]) // 4 bytes
_, err = io.ReadFull(br, command[:])       // next byte
ip.Command = Command(command[0])

_, err = io.ReadFull(br, length[:]) // next 2 bytes
ip.PayloadLength = binary.BigEndian.Uint16(length[:])
_, err = io.ReadFull(br, ip.Data[:]) // next 57 bytes
