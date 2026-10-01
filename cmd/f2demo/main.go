package main

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/geesawra/f2do/internal/demo"
	"github.com/geesawra/f2do/lib/weblog"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func main() {
	addr := env("LISTEN_ADDR", ":8080")
	rpID := env("RP_ID", "localhost")
	origin := env("ORIGIN", "http://localhost:8080")

	handler, err := demo.New(rpID, origin)
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/", handler)
	logger, err := zap.NewDevelopment()
	if err != nil {
		log.Fatal(err)
	}
	webLogger, err := weblog.Setup(zap.DebugLevel, mux, "/logs", false)
	if err != nil {
		log.Fatal(err)
	}
	logger = logger.WithOptions(zap.WrapCore(func(core zapcore.Core) zapcore.Core {
		return zapcore.NewTee(core, webLogger.Desugar().Core())
	}))
	defer func() { _ = logger.Sync() }()
	log.SetFlags(0)
	log.SetOutput(zap.NewStdLog(logger).Writer())
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       time.Minute,
	}
	log.Printf("f2demo listening on %s for RP %s and origin %s", addr, rpID, origin)
	if err := httpServer.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(fmt.Errorf("serve demo: %w", err))
	}
}
