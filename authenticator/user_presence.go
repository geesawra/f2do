package authenticator

import "time"

const defaultUserPresenceDelay = time.Second

// UserPresence waits until the authenticator may assert user presence.
type UserPresence interface {
	Wait()
}

// TimedUserPresence automatically grants user presence after Delay.
type TimedUserPresence struct {
	Delay time.Duration
}

// Wait blocks for the configured delay.
func (p TimedUserPresence) Wait() {
	time.Sleep(p.Delay)
}

// Option configures an Authenticator.
type Option func(*Authenticator) error

// WithUserPresence replaces the default one-second automatic presence source.
func WithUserPresence(p UserPresence) Option {
	return func(a *Authenticator) error {
		if p == nil {
			return errNilUserPresence
		}
		a.userPresence = p
		return nil
	}
}
