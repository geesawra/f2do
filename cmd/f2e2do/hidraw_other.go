//go:build !linux

package main

import (
	"io"
	"time"
)

// hidrawDevice keeps the host client buildable on non-Linux systems. The
// f2e2do executable still requires a platform HID device path; Linux hidraw
// remains the supported raw-device transport.
type hidrawDevice struct {
	rw io.ReadWriter
}

func newHIDRaw(rw io.ReadWriter) *hidrawDevice {
	return &hidrawDevice{rw: rw}
}

func (d *hidrawDevice) Read(p []byte) (int, error) {
	return d.rw.Read(p)
}

func (d *hidrawDevice) Write(report []byte) (int, error) {
	if len(report) != hidReportSize {
		return 0, io.ErrShortWrite
	}

	userspaceReport := make([]byte, hidReportSize+1)
	copy(userspaceReport[1:], report)
	n, err := d.rw.Write(userspaceReport)
	if err != nil {
		return 0, err
	}
	if n != len(userspaceReport) {
		return 0, io.ErrShortWrite
	}
	return len(report), nil
}

func (d *hidrawDevice) SetReadDeadline(deadline time.Time) error {
	if rw, ok := d.rw.(interface{ SetReadDeadline(time.Time) error }); ok {
		return rw.SetReadDeadline(deadline)
	}
	return nil
}

func (d *hidrawDevice) SetWriteDeadline(deadline time.Time) error {
	if rw, ok := d.rw.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return rw.SetWriteDeadline(deadline)
	}
	return nil
}
