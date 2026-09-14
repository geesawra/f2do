package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/geesawra/f2do/ctaphid"
)

func TestEncodeHIDMessage(t *testing.T) {
	cid := [4]byte{1, 2, 3, 4}
	payload := bytes.Repeat([]byte{0x42}, hidInitDataSize+hidContinuationSize+1)

	packets, err := ctaphid.EncodeMessage(cid, ctaphid.CommandCBOR, payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(packets) != 3 {
		t.Fatalf("got %d packets, want 3", len(packets))
	}
	for _, packet := range packets {
		if len(packet) != hidReportSize {
			t.Fatalf("packet length = %d, want %d", len(packet), hidReportSize)
		}
		if !bytes.Equal(packet[:4], cid[:]) {
			t.Fatalf("packet channel = %x, want %x", packet[:4], cid)
		}
	}
	if packets[0][4] != byte(ctaphid.CommandCBOR) {
		t.Fatalf("request command = 0x%x, want 0x%x", packets[0][4], ctaphid.CommandCBOR)
	}
	if got := binary.BigEndian.Uint16(packets[0][5:7]); got != uint16(len(payload)) {
		t.Fatalf("request length = %d, want %d", got, len(payload))
	}
	if !bytes.Equal(packets[0][7:], payload[:hidInitDataSize]) {
		t.Fatal("initial packet payload mismatch")
	}
	if packets[1][4] != 0 || packets[2][4] != 1 {
		t.Fatalf("continuation sequence = %d, %d, want 0, 1", packets[1][4], packets[2][4])
	}
	if !bytes.Equal(packets[1][5:], payload[hidInitDataSize:hidInitDataSize+hidContinuationSize]) {
		t.Fatal("first continuation payload mismatch")
	}
	if !bytes.Equal(packets[2][5:6], payload[len(payload)-1:]) {
		t.Fatal("last continuation payload mismatch")
	}
	if !bytes.Equal(packets[2][6:], make([]byte, hidReportSize-6)) {
		t.Fatal("unused continuation bytes are not zero")
	}
}

func TestHIDClientReadResponse(t *testing.T) {
	cid := [4]byte{1, 2, 3, 4}
	command := byte(ctaphid.CommandCBOR)
	payload := bytes.Repeat([]byte{0x37}, hidInitDataSize+hidContinuationSize+1)
	keepalive := make([]byte, hidReportSize)
	copy(keepalive[:4], cid[:])
	keepalive[4] = byte(ctaphid.CommandKeepalive)
	keepalive[6] = 1
	keepalive[7] = 2

	var response bytes.Buffer
	response.Write(keepalive)
	packets, err := ctaphid.EncodeMessage(cid, ctaphid.Command(command), payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, packet := range packets {
		response.Write(packet)
	}

	c := &hidClient{rw: &response, cid: cid}
	got, err := c.readResponse(cid, command)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("response payload mismatch")
	}
}

func TestNewHIDClient(t *testing.T) {
	var nonceResponse = [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	allocatedCID := [4]byte{9, 10, 11, 12}
	responsePayload := append(nonceResponse[:], allocatedCID[:]...)
	responsePayload = append(responsePayload, 2, 1, 2, 3, 0x04)

	script := &initScriptReadWriter{responsePayload: responsePayload}

	client, err := newHIDClient(script)
	if err != nil {
		t.Fatal(err)
	}
	if client.cid != allocatedCID {
		t.Fatalf("allocated CID = %x, want %x", client.cid, allocatedCID)
	}
	if script.writes.Len() != hidReportSize {
		t.Fatalf("wrote %d bytes, want one HID report", script.writes.Len())
	}
	request := script.writes.Bytes()
	if !bytes.Equal(request[:4], broadcastCID[:]) {
		t.Fatalf("request CID = %x, want broadcast", request[:4])
	}
	if request[4] != byte(ctaphid.CommandInit) {
		t.Fatalf("request command = 0x%x, want 0x%x", request[4], ctaphid.CommandInit)
	}
	if got := binary.BigEndian.Uint16(request[5:7]); got != 8 {
		t.Fatalf("request length = %d, want 8", got)
	}
}

func TestNewHIDClientRejectsExtraInitData(t *testing.T) {
	responsePayload := append(make([]byte, 8), make([]byte, 10)...)
	script := &initScriptReadWriter{responsePayload: responsePayload}

	if _, err := newHIDClient(script); err == nil || !strings.Contains(err.Error(), "want 17") {
		t.Fatalf("error = %v, want exact INIT response length error", err)
	}
}

func TestHIDRawWriteAddsReportNumberOnce(t *testing.T) {
	report := bytes.Repeat([]byte{0x42}, hidReportSize)
	underlying := &recordingReadWriter{}
	d := newHIDRaw(underlying)

	n, err := d.Write(report)
	if err != nil {
		t.Fatal(err)
	}
	if n != hidReportSize {
		t.Fatalf("reported write count = %d, want %d", n, hidReportSize)
	}
	if len(underlying.writes) != hidReportSize+1 {
		t.Fatalf("underlying write count = %d, want %d", len(underlying.writes), hidReportSize+1)
	}
	if underlying.writes[0] != 0 {
		t.Fatalf("report number = 0x%x, want 0", underlying.writes[0])
	}
	if !bytes.Equal(underlying.writes[1:], report) {
		t.Fatal("hidraw report payload was modified")
	}
}

func TestHIDRawShortWriteDoesNotRetry(t *testing.T) {
	report := bytes.Repeat([]byte{0x42}, hidReportSize)
	underlying := &shortRecordingReadWriter{max: hidReportSize}
	d := newHIDRaw(underlying)

	_, err := d.Write(report)
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("error = %v, want io.ErrShortWrite", err)
	}
	if underlying.calls != 1 {
		t.Fatalf("underlying write calls = %d, want 1", underlying.calls)
	}
}

func TestHIDClientReadResponseErrors(t *testing.T) {
	cid := [4]byte{1, 2, 3, 4}
	packet := make([]byte, hidReportSize)
	copy(packet[:4], cid[:])
	packet[4] = byte(ctaphid.CommandInit)
	packet[6] = 1

	c := &hidClient{rw: &scriptedReadWriter{reads: *bytes.NewBuffer(packet)}}
	_, err := c.readResponse(cid, byte(ctaphid.CommandCBOR))
	if err == nil || !strings.Contains(err.Error(), "unexpected CTAPHID response command") {
		t.Fatalf("error = %v, want unexpected command", err)
	}

	wrongCID := append([]byte(nil), packet...)
	wrongCID[0] = 9
	c = &hidClient{rw: &scriptedReadWriter{reads: *bytes.NewBuffer(wrongCID)}}
	_, err = c.readResponse(cid, byte(ctaphid.CommandCBOR))
	if err == nil || !strings.Contains(err.Error(), "channel mismatch") {
		t.Fatalf("error = %v, want channel mismatch", err)
	}
}

type scriptedReadWriter struct {
	reads  bytes.Buffer
	writes bytes.Buffer
}

type recordingReadWriter struct {
	writes []byte
}

func (r *recordingReadWriter) Read([]byte) (int, error) { return 0, io.EOF }

func (r *recordingReadWriter) Write(p []byte) (int, error) {
	r.writes = append(r.writes, p...)
	return len(p), nil
}

type shortRecordingReadWriter struct {
	max   int
	calls int
}

func (r *shortRecordingReadWriter) Read([]byte) (int, error) { return 0, io.EOF }

func (r *shortRecordingReadWriter) Write(p []byte) (int, error) {
	r.calls++
	if len(p) > r.max {
		return r.max, nil
	}
	return len(p), nil
}

type initScriptReadWriter struct {
	reads           bytes.Buffer
	writes          bytes.Buffer
	responsePayload []byte
}

func (s *initScriptReadWriter) Read(p []byte) (int, error) {
	return s.reads.Read(p)
}

func (s *initScriptReadWriter) Write(p []byte) (int, error) {
	if s.writes.Len() == 0 {
		nonce := append([]byte(nil), p[7:15]...)
		responsePayload := append(nonce, s.responsePayload[8:]...)
		packets, err := ctaphid.EncodeMessage(broadcastCID, ctaphid.CommandInit, responsePayload)
		if err != nil {
			panic(err)
		}
		for _, packet := range packets {
			s.reads.Write(packet)
		}
	}
	return s.writes.Write(p)
}

func (s *scriptedReadWriter) Read(p []byte) (int, error) {
	return s.reads.Read(p)
}

func (s *scriptedReadWriter) Write(p []byte) (int, error) {
	return s.writes.Write(p)
}

type shortWriter struct {
	max int
}

func (w shortWriter) Write(p []byte) (int, error) {
	if len(p) > w.max {
		return w.max, nil
	}
	return len(p), nil
}

func TestWriteFull(t *testing.T) {
	data := bytes.Repeat([]byte{1}, 17)
	if err := writeFull(shortWriter{max: 3}, data); err != nil {
		t.Fatal(err)
	}
	if err := writeFull(zeroWriter{}, data); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("error = %v, want io.ErrShortWrite", err)
	}
}

type zeroWriter struct{}

func (zeroWriter) Write([]byte) (int, error) { return 0, nil }
