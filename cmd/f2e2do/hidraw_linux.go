//go:build linux

package main

import (
	"io"
	"time"
)

// hidrawDevice adapts the CTAPHID report shape used by this package to the
// Linux hidraw userspace ABI.  The descriptor used by f2do has no Report ID,
// but hidraw still requires a zero report-number byte on every write.  Reads
// do not contain that byte for an unnumbered report.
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
		// Do not let a caller retry the unwritten tail as another HID report.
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
