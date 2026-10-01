//go:build armorytest && !tamago

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

type testDemoMedium struct {
	record            []byte
	readErr, writeErr error
	writes            int
}

func (m *testDemoMedium) ReadBlocks(lba int, out []byte) error {
	if lba != armoryDemoRecordLBA || len(out) != demoRecordSize {
		return errors.New("wrong demo storage region")
	}
	copy(out, m.record)
	return m.readErr
}

func (m *testDemoMedium) WriteBlocks(lba int, in []byte) error {
	if lba != armoryDemoRecordLBA || len(in) != demoRecordSize {
		return errors.New("wrong demo storage region")
	}
	if m.writeErr != nil {
		return m.writeErr
	}
	m.record = bytes.Clone(in)
	m.writes++
	return nil
}

func TestDemoStorage(t *testing.T) {
	medium := &testDemoMedium{}
	s := &demoStorage{medium: medium}
	if data, err := s.load(); err != nil || len(data) != 0 {
		t.Fatalf("uninitialized storage: %q, %v", data, err)
	}
	medium.record = bytes.Repeat([]byte{0xff}, demoRecordSize)
	if data, err := s.load(); err != nil || len(data) != 0 {
		t.Fatalf("erased storage: %q, %v", data, err)
	}
	payload := []byte(`{"registered":"demo@example.com"}`)
	if err := s.save(payload); err != nil {
		t.Fatal(err)
	}
	restarted := &demoStorage{medium: medium}
	loaded, err := restarted.load()
	if err != nil || !bytes.Equal(loaded, payload) {
		t.Fatalf("reboot round trip: %q, %v", loaded, err)
	}
	loaded[0] ^= 1
	loaded, err = restarted.load()
	if err != nil || !bytes.Equal(loaded, payload) {
		t.Fatal("load aliases stored data")
	}
	good := bytes.Clone(medium.record)
	for _, mutate := range []func([]byte){
		func(b []byte) { b[0] ^= 1 },
		func(b []byte) { b[demoRecordHeaderSize] ^= 1 },
		func(b []byte) { b[len(b)-1] = 1 },
		func(b []byte) { binary.BigEndian.PutUint32(b[8:12], 0xffffffff) },
	} {
		medium.record = bytes.Clone(good)
		mutate(medium.record)
		if _, err := s.load(); err == nil {
			t.Fatal("accepted corrupt account record")
		}
	}
	medium.record = good
	if err := s.save(make([]byte, demoRecordSize)); err == nil || medium.writes != 1 {
		t.Fatal("oversized payload wrote storage")
	}
	medium.readErr = errors.New("read failure")
	if _, err := s.load(); !errors.Is(err, medium.readErr) {
		t.Fatalf("read failure: %v", err)
	}
	medium.writeErr = errors.New("write failure")
	if err := s.save(payload); !errors.Is(err, medium.writeErr) || medium.writes != 1 {
		t.Fatalf("write failure: %v", err)
	}
}
