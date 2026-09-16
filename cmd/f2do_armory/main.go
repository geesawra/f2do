//go:build tamago

package main

import (
	"go.uber.org/zap"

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

	store, err := safe.NewArmory(logger.Sugar(), armoryRecordLBA)
	if err != nil {
		logger.Fatal("initialize Armory Safe", zap.Error(err))
	}
	status, err := store.PINState()
	if err != nil {
		logger.Fatal("read Armory Safe state", zap.Error(err))
	}
	logger.Info("Armory Safe initialized",
		zap.Bool("pin_set", status.Set),
		zap.Uint8("pin_retries", status.Retries),
	)
	select {}
}
