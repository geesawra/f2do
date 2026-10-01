//go:build tamago || armorytest

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
)

const (
	// The RP record is separate from the Safe at 50 MB and the firmware below it.
	armoryDemoRecordLBA  = (51_000_000 + 511) / 512
	demoRecordSize       = 16 * 1024
	demoRecordHeaderSize = 16
	demoRecordMagic      = "F2DORP\x00\x01"
)

type demoBlockStorage interface {
	ReadBlocks(int, []byte) error
	WriteBlocks(int, []byte) error
}

type demoStorage struct {
	medium demoBlockStorage
}

func (s *demoStorage) load() ([]byte, error) {
	record := make([]byte, demoRecordSize)
	if err := s.medium.ReadBlocks(armoryDemoRecordLBA, record); err != nil {
		return nil, fmt.Errorf("read demo accounts: %w", err)
	}
	if bytes.Equal(record, make([]byte, len(record))) || bytes.Equal(record, bytes.Repeat([]byte{0xff}, len(record))) {
		return nil, nil
	}
	payloadSize := binary.BigEndian.Uint32(record[8:12])
	if string(record[:8]) != demoRecordMagic || payloadSize > demoRecordSize-demoRecordHeaderSize {
		return nil, fmt.Errorf("invalid demo account record")
	}
	size := int(payloadSize)
	payload := record[demoRecordHeaderSize : demoRecordHeaderSize+size]
	if crc32.ChecksumIEEE(payload) != binary.BigEndian.Uint32(record[12:16]) ||
		!bytes.Equal(record[demoRecordHeaderSize+size:], make([]byte, len(record)-demoRecordHeaderSize-size)) {
		return nil, fmt.Errorf("corrupt demo account record")
	}
	return payload, nil
}

func (s *demoStorage) save(payload []byte) error {
	if len(payload) > demoRecordSize-demoRecordHeaderSize {
		return fmt.Errorf("demo account record is full")
	}
	record := make([]byte, demoRecordSize)
	copy(record, demoRecordMagic)
	binary.BigEndian.PutUint32(record[8:12], uint32(len(payload)))
	binary.BigEndian.PutUint32(record[12:16], crc32.ChecksumIEEE(payload))
	copy(record[demoRecordHeaderSize:], payload)
	if err := s.medium.WriteBlocks(armoryDemoRecordLBA, record); err != nil {
		return fmt.Errorf("save demo accounts: %w", err)
	}
	return nil
}
