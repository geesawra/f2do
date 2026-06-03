package authenticator

//go:generate stringer -type=Command
type Command byte

const (
	CommandMakeCredential Command = 0x01
	CommandGetInfo        Command = 0x04
	CommandReset          Command = 0x07
)
