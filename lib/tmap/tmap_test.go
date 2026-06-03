package tmap_test

import (
	"maps"
	"testing"

	. "github.com/empijei/tst"
	"github.com/geesawra/f2do/lib/tmap"
)

func TestTmap(t *testing.T) {
	m := tmap.New[string, string]()

	m.Store("key", "value")
	v, ok := m.Load("key")
	Be(ok, t)
	Is("value", v, t)

	v, ok = m.Load("no")
	Be(!ok, t)
	Is("", v, t)

	m.Delete("key")
	v, ok = m.Load("key")
	Be(!ok, t)
	Is("", v, t)

	keys := map[string]string{
		"a": "a",
		"b": "b",
		"c": "c",
	}

	for k, v := range keys {
		m.Store(k, v)
	}

	found := maps.Collect(m.Iter())

	Is(keys, found, t)

}
