//go:build tamago

package main

import (
	"go.uber.org/zap"

	"github.com/geesawra/f2do/safe"
)

var _ = safe.NewArmory

func main() {
	logger, err := zap.NewDevelopment()
	if err != nil {
		panic(err)
	}
	defer func() {
		_ = logger.Sync()
	}()

	logger.Info("Armory Safe target build probe")
	select {}
}
