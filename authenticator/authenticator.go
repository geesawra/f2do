package authenticator

import (
	"fmt"

	"go.uber.org/zap"
)

type Authenticator struct {
	l *zap.SugaredLogger
}

func New(l *zap.SugaredLogger) *Authenticator {
	return &Authenticator{
		l: l,
	}
}

// Process processes an authenticator command and returns a slice of bytes
// containing a response.
func (a *Authenticator) Process(data []byte) (resp []byte, err error) {
	c := Command(data[0])

	data = data[1:]

	a.l.Debugln("command:", c)

	switch c {
	case CommandMakeCredential:
		return a.makeCredential(data)
	case CommandGetInfo:
		return getInfo()
	case CommandReset:
		return reset()
	default:
		return nil, fmt.Errorf("unknown command 0x%x", c)
	}
}
