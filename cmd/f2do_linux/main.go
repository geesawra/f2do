package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/geesawra/f2do/authenticator"
	"github.com/geesawra/f2do/ctaphid"
	"github.com/geesawra/f2do/safe"
	"go.uber.org/zap"
)

type flags struct {
	dummyHCDPath string
}

func (f *flags) validate() error {
	if strings.TrimSpace(f.dummyHCDPath) == "" {
		return fmt.Errorf("missing dummyhcd-device-path")
	}

	return nil
}

func readFlags() (f flags, err error) {
	flag.StringVar(&f.dummyHCDPath, "dummyhcd-device-path", "", "device-side handle path of the dummy_hcd gadget")
	flag.Parse()

	return f, f.validate()
}

func main() {
	rl, err := zap.NewDevelopment()
	if err != nil {
		panic(fmt.Errorf("set up logger: %w", err))
	}

	l := rl.Sugar()

	f, err := readFlags()
	if err != nil {
		l.Fatalln("parse flags:", err)
	}

	go func() {
		l.Infoln("running pprof on localhost:6060")
		if err := http.ListenAndServe("localhost:6060", nil); err != nil {
			l.Errorln("pprof server:", err)
		}
	}()

	authn, err := authenticator.New(safe.NewMemory(), l)
	if err != nil {
		l.Fatalln("setup authenticator:", err)
	}

	h, err := ctaphid.NewArbitrator(authn.Process)
	if err != nil {
		l.Fatalln("setup arbitrator", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		fmt.Println()
		l.Infoln("ctrl+c detected, exiting")
		os.Exit(0)
	}()

	l.Infoln("listening")

	for {
		dummyHCD, err := os.OpenFile(f.dummyHCDPath, os.O_RDWR, 0)
		if err != nil {
			l.Fatalln("open dummy_hcd gadget:", err)
		}

		func() {
			packet, err := io.ReadAll(io.LimitReader(dummyHCD, 64))
			if err != nil {
				l.Infoln("read:", packet)
				l.Fatalln("read packet:", err)
			}

			resp, err := h.Process(packet)
			if err != nil {
				l.Errorln("process packet:", err)
				return
			}

			for _, rp := range resp {
				n, err := dummyHCD.Write(rp)
				if err != nil {
					l.Errorln("write packet:", err)
					return
				}

				if n != len(rp) {
					l.Errorln("written", n, "but packet size is", len(rp))
					return
				}
			}
		}()

		_ = dummyHCD.Close()
	}
}
