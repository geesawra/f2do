//go:build tamago

package main

import (
	"fmt"
	"log"
	"net/http"
	"runtime/debug"
	"time"

	"github.com/usbarmory/tamago/board/usbarmory/mk2"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/geesawra/f2do/authenticator"
	"github.com/geesawra/f2do/ctaphid"
	"github.com/geesawra/f2do/internal/demo"
	"github.com/geesawra/f2do/lib/weblog"
	"github.com/geesawra/f2do/safe"
)

const armoryRecordLBA = (50_000_000 + 512 - 1) / 512

func main() {
	defer func() {
		if value := recover(); value != nil {
			fmt.Printf("f2do panic: %v\n", value)
			debug.PrintStack()
			for white := true; ; white = !white {
				_ = mk2.LED("white", white)
				_ = mk2.LED("blue", !white)
				time.Sleep(250 * time.Millisecond)
			}
		}
	}()

	_ = mk2.LED("white", true)
	_ = mk2.LED("blue", true)

	// UART2 reaches the accessory only after the Type-C controller detects it.
	if model, _ := mk2.Model(); model == mk2.BETA || model == mk2.GAMMA {
		if detected, err := mk2.DetectDebugAccessory(500 * time.Millisecond); err != nil {
			fmt.Printf("enable Armory debug accessory: %v\n", err)
		} else {
			<-detected
		}
	}

	logger, err := zap.NewDevelopment()
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	webLogger, err := weblog.Setup(zap.DebugLevel, mux, "/logs", false)
	if err != nil {
		panic(fmt.Errorf("initialize web logs: %w", err))
	}
	logger = logger.WithOptions(zap.WrapCore(func(core zapcore.Core) zapcore.Core {
		return zapcore.NewTee(core, webLogger.Desugar().Core())
	}))
	defer func() {
		_ = logger.Sync()
	}()

	l := logger.Sugar()
	log.SetFlags(0)
	log.SetOutput(zap.NewStdLog(logger).Writer())
	l.Info("starting f2do Armory")

	store, err := safe.NewArmory(l, armoryRecordLBA)
	if err != nil {
		panic(fmt.Errorf("initialize Armory Safe: %w", err))
	}
	status, err := store.PINState()
	if err != nil {
		panic(fmt.Errorf("read Armory Safe state: %w", err))
	}
	logger.Info("Armory Safe initialized",
		zap.Bool("pin_set", status.Set),
		zap.Uint8("pin_retries", status.Retries),
	)
	info := demoMedium.Info()
	if info.BlockSize != 512 || armoryDemoRecordLBA > info.Blocks-demoRecordSize/512 {
		panic("selected medium has no room for the demo account record")
	}
	accounts := &demoStorage{medium: demoMedium}
	tlsConfig, err := armoryTLSConfig()
	if err != nil {
		panic(fmt.Errorf("initialize HTTPS certificate: %w", err))
	}

	authn, err := authenticator.New(store, l)
	if err != nil {
		panic(fmt.Errorf("initialize authenticator: %w", err))
	}
	if err := mountDemo(mux, demo.Options{
		Load: accounts.load,
		Save: accounts.save,
		ResetAuthenticator: func() error {
			_, err := authn.Process([]byte{byte(authenticator.CommandReset)})
			return err
		},
	}); err != nil {
		panic(fmt.Errorf("initialize demo relying party: %w", err))
	}

	arbitrator, err := ctaphid.NewArbitrator(authn.Process, l)
	if err != nil {
		panic(fmt.Errorf("initialize CTAPHID arbitrator: %w", err))
	}

	adapter := newHIDAdapter(arbitrator, l)
	ethernet, listener, err := newLogNetwork(l)
	if err != nil {
		panic(fmt.Errorf("initialize USB log network: %w", err))
	}
	services, err := startMDNS(ethernet, l)
	if err != nil {
		panic(fmt.Errorf("initialize USB hostname discovery: %w", err))
	}
	defer func() { _ = services.Close() }()
	redirectListener, err := ethernet.stack.(*logNetwork).listen(80)
	if err != nil {
		panic(fmt.Errorf("initialize HTTP redirect listener: %w", err))
	}
	device, err := newUSBDevice(adapter, ethernet)
	if err != nil {
		panic(fmt.Errorf("configure Armory USB HID and Ethernet: %w", err))
	}

	server := &http.Server{
		Handler: mux, ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout: 30 * time.Second, ErrorLog: zap.NewStdLog(logger),
		TLSConfig: tlsConfig,
	}
	go func() {
		if err := server.ServeTLS(listener, "", ""); err != nil && err != http.ErrServerClosed {
			l.Errorw("USB HTTPS server stopped", "error", err)
		}
	}()
	go func() {
		redirectServer := &http.Server{
			Handler: http.HandlerFunc(redirectToHTTPS), ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout: 30 * time.Second, ErrorLog: zap.NewStdLog(logger),
		}
		if err := redirectServer.Serve(redirectListener); err != nil && err != http.ErrServerClosed {
			l.Errorw("USB HTTP redirect server stopped", "error", err)
		}
	}()
	l.Infow("starting Armory USB HID and Ethernet", "demo", armoryOrigin, "logs", armoryOrigin+"/logs")
	mk2.USB1.Init()
	mk2.USB1.DeviceMode()
	mk2.USB1.Reset()

	// USB.Start owns the device loop and does not return.
	mk2.USB1.Start(device)
}
