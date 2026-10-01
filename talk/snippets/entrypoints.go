// Linux: cmd/f2do_linux/main.go
authn, err := authenticator.New(safe.NewMemory(), l)
h, err := ctaphid.NewArbitrator(authn.Process)

// Armory: cmd/f2do_armory/main.go
store, err := safe.NewArmory(l, armoryRecordLBA)
authn, err := authenticator.New(store, l)
arbitrator, err := ctaphid.NewArbitrator(authn.Process)
