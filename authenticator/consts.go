package authenticator

//go:generate stringer -type=Command
type Command byte

const (
	CommandMakeCredential   Command = 0x01
	CommandGetAssertion     Command = 0x02
	CommandGetInfo          Command = 0x04
	CommandClientPIN        Command = 0x06
	CommandReset            Command = 0x07
	CommandGetNextAssertion Command = 0x08
	// CommandSelection asks for user presence to select this authenticator.
	CommandSelection Command = 0x0b
)
