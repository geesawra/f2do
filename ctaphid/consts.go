package ctaphid

import "github.com/geesawra/f2do/lib/set"

/*
ERR_INVALID_CMD 	0x01 	The command in the request is invalid
ERR_INVALID_PAR 	0x02 	The parameter(s) in the request is invalid
ERR_INVALID_LEN 	0x03 	The length field (BCNT) is invalid for the request
ERR_INVALID_SEQ 	0x04 	The sequence does not match expected value
ERR_MSG_TIMEOUT 	0x05 	The message has timed out
ERR_CHANNEL_BUSY 	0x06 	The device is busy for the requesting channel. The client SHOULD retry the request after a short delay. Note that the client MAY abort the transaction if the command is no longer relevant.
ERR_LOCK_REQUIRED 	0x0A 	Command requires channel lock
ERR_INVALID_CHANNEL 	0x0B 	CID is not valid.
ERR_OTHER 	0x7F 	Unspecified error
*/

const (
	ErrSuccess     byte = 0x00
	ErrInvalidCmd  byte = 0x01
	ErrInvalidPar  byte = 0x02
	ErrInvalidLen  byte = 0x03
	ErrInvalidSeq  byte = 0x04
	ErrMsgTimeout  byte = 0x05
	ErrChannelBusy byte = 0x06

	ErrLockRequired   byte = 0x0a
	ErrInvalidChannel byte = 0x0b

	ErrInvalidOption byte = 0x2c

	ErrOther byte = 0x7f
)

//go:generate stringer -type=Command
type Command byte

const (
	commandBase Command = 128

	CommandMsg       Command = commandBase + 0x03
	CommandCBOR      Command = commandBase + 0x10
	CommandInit      Command = commandBase + 0x06
	CommandPing      Command = commandBase + 0x01
	CommandCancel    Command = commandBase + 0x11
	CommandError     Command = commandBase + 0x3f
	CommandKeepalive Command = commandBase + 0x3b
)

var commands = set.New(
	CommandMsg,
	CommandCBOR,
	CommandInit,
	CommandPing,
	CommandCancel,
	CommandError,
	CommandKeepalive,
)
