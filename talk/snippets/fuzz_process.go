func FuzzProcess(f *testing.F) {
	// Corpus setup and standalone report checks omitted.
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 256*MaxPacketSize {
			t.Skip()
		}
		a := newFuzzArbitrator(t) // Echo handler, no-op logger.
		for len(raw) > 0 {
			n := min(len(raw), MaxPacketSize)
			checkFuzzProcess(t, a, raw[:n])
			raw = raw[n:]
		}
	})
}
