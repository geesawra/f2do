package weblog_test

import (
	"net/http"
	"testing"
	"time"

	_ "embed"

	. "github.com/empijei/tst"
	"github.com/geesawra/f2do/lib/weblog"
	"go.uber.org/zap/zapcore"
)

func TestWeblog(t *testing.T) {
	m := http.NewServeMux()

	zl := Do(weblog.Setup(zapcore.DebugLevel, m, "/", false))(t)

	go func() {
		if err := http.ListenAndServe("localhost:9999", m); err != nil {
			panic(err)
		}
	}()

	for i := range 10000 {
		zl.Infow("new data", "integer", i)
		time.Sleep(250 * time.Millisecond)
	}
}
