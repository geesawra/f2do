package authenticator

import (
	"fmt"

	"github.com/geesawra/f2do/ctaphid"
	"go.uber.org/zap"
)

type Authenticator struct {
	l *zap.SugaredLogger
}

func New(l *zap.SugaredLogger) *Authenticator {
	if l == nil {
		l = zap.NewNop().Sugar()
	}
	return &Authenticator{
		l: l,
	}
}

// Process processes an authenticator command and returns a slice of bytes
// containing a response.
func (a *Authenticator) Process(data []byte) (resp []byte, err error) {
	if len(data) == 0 {
		return nil, ctaphid.Error{Err: fmt.Errorf("missing CTAP command byte"), Byte: ctaphid.ErrInvalidLen}
	}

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
