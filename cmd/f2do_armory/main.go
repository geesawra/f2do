//go:build tamago

package main

import (
	"github.com/usbarmory/tamago/board/usbarmory/mk2"
	"go.uber.org/zap"

	"github.com/geesawra/f2do/authenticator"
	"github.com/geesawra/f2do/ctaphid"
	"github.com/geesawra/f2do/safe"
)

const armoryRecordLBA = (50_000_000 + 512 - 1) / 512

func main() {
	logger, err := zap.NewDevelopment()
	if err != nil {
		panic(err)
	}
	defer func() {
		_ = logger.Sync()
	}()

	l := logger.Sugar()

	store, err := safe.NewArmory(l, armoryRecordLBA)
	if err != nil {
		logger.Fatal("initialize Armory Safe", zap.Error(err))
	}
	status, err := store.PINState()
	if err != nil {
		logger.Fatal("read Armory Safe state", zap.Error(err))
	}
	l.Info("Armory Safe initialized",
		zap.Bool("pin_set", status.Set),
		zap.Uint8("pin_retries", status.Retries),
	)

	authn, err := authenticator.New(store, l)
	if err != nil {
		l.Fatal("initialize authenticator", zap.Error(err))
	}

	arbitrator, err := ctaphid.NewArbitrator(authn.Process)
	if err != nil {
		l.Fatal("initialize CTAPHID arbitrator", zap.Error(err))
	}

	adapter := newHIDAdapter(arbitrator, l)
	device, err := newUSBDevice(adapter)
	if err != nil {
		l.Fatal("configure Armory USB HID", zap.Error(err))
	}

	l.Info("starting Armory USB HID")
	mk2.USB1.Init()
	mk2.USB1.DeviceMode()
	mk2.USB1.Reset()

	// USB.Start owns the device loop and does not return.
	mk2.USB1.Start(device)
}
