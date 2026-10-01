func FuzzProcess(f *testing.F) {
	// f.Add(...) seeds a valid CTAPHID initialization report.
	f.Fuzz(func(t *testing.T, cid, raw []byte) {
		if len(cid) != 4 || len(raw) == 0 || len(raw)%60 != 0 {
			return
		}
		a, err := NewArbitrator(func([]byte) ([]byte, error) {
			return []byte{1}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		chunks := slices.Collect(slices.Chunk(raw, 60))
		if _, err := a.Process(append(cid, chunks[0]...)); err != nil {
			return
		}
		for _, c := range chunks[1:] {
			_, _ = a.Process(append(cid, c...))
		}
	})
}
