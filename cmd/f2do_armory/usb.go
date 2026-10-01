//go:build tamago

package main

import (
	"encoding/binary"
	"fmt"

	"github.com/geesawra/f2do/ctaphid"
	"github.com/usbarmory/tamago/soc/nxp/usb"
)

const (
	hidDescriptorType       = 0x21
	hidReportDescriptorType = 0x22
	hidRequestSetIdle       = 0x0a

	usbRequestTypeClassInterface   = 0x21
	usbRequestTypeStandardDevice   = 0x00
	usbRequestTypeStandardIface    = 0x81
	usbRequestTypeStandardIfaceOut = 0x01
)

// fidoHIDReportDescriptor is the 64-byte input/output report definition used
// by the host-side gadget and by CTAPHID's fixed report format.
var fidoHIDReportDescriptor = []byte{
	0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09,
	0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08,
	0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00,
	0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91,
	0x02, 0xc0,
}

type hidDescriptor struct {
	length               uint8
	descriptorType       uint8
	bcdHID               uint16
	countryCode          uint8
	numDescriptors       uint8
	reportDescriptorType uint8
	descriptorLength     uint16
}

func (d hidDescriptor) bytes() []byte {
	buf := make([]byte, 9)
	buf[0] = d.length
	buf[1] = d.descriptorType
	binary.LittleEndian.PutUint16(buf[2:4], d.bcdHID)
	buf[4] = d.countryCode
	buf[5] = d.numDescriptors
	buf[6] = d.reportDescriptorType
	binary.LittleEndian.PutUint16(buf[7:9], d.descriptorLength)
	return buf
}

func newUSBDevice(adapter *hidAdapter, ethernet *ethernetAdapter) (*usb.Device, error) {
	if adapter == nil {
		return nil, fmt.Errorf("HID adapter is nil")
	}
	if ethernet == nil || ethernet.stack == nil {
		return nil, fmt.Errorf("Ethernet adapter is nil or has no network stack")
	}

	device := &usb.Device{}
	if err := device.SetLanguageCodes([]uint16{0x0409}); err != nil {
		return nil, fmt.Errorf("set USB language codes: %w", err)
	}

	device.Descriptor = &usb.DeviceDescriptor{}
	device.Descriptor.SetDefaults()
	// The IAD groups the CDC control/data interfaces beside the HID function.
	device.Descriptor.DeviceClass = 0xef
	device.Descriptor.DeviceSubClass = 0x02
	device.Descriptor.DeviceProtocol = 0x01
	device.Descriptor.VendorId = 0x1209
	device.Descriptor.ProductId = 0x2702
	device.Descriptor.Device = 0x0101

	var err error
	if device.Descriptor.Manufacturer, err = device.AddString("F2Do"); err != nil {
		return nil, fmt.Errorf("add USB manufacturer string: %w", err)
	}
	if device.Descriptor.Product, err = device.AddString("F2Do HID and Ethernet"); err != nil {
		return nil, fmt.Errorf("add USB product string: %w", err)
	}
	if device.Descriptor.SerialNumber, err = device.AddString("12345678"); err != nil {
		return nil, fmt.Errorf("add USB serial string: %w", err)
	}

	conf := &usb.ConfigurationDescriptor{}
	conf.SetDefaults()
	conf.MaxPower = 50 // 100 mA, in the USB descriptor's 2 mA units.

	iface := &usb.InterfaceDescriptor{}
	iface.SetDefaults()
	iface.NumEndpoints = 2
	iface.InterfaceClass = 0x03 // HID
	iface.InterfaceSubClass = 0
	iface.InterfaceProtocol = 0
	iface.Interface, err = device.AddString("F2Do FIDO HID interface")
	if err != nil {
		return nil, fmt.Errorf("add USB interface string: %w", err)
	}

	in := &usb.EndpointDescriptor{}
	in.SetDefaults()
	in.EndpointAddress = 0x81
	in.Attributes = usb.INTERRUPT
	in.MaxPacketSize = ctaphid.MaxPacketSize
	in.Interval = 5
	in.Zero = false
	in.Function = adapter.transmit

	out := &usb.EndpointDescriptor{}
	out.SetDefaults()
	out.EndpointAddress = 0x01
	out.Attributes = usb.INTERRUPT
	// Like fidati, use a high-speed USB packet size larger than the HID report.
	// A 64-byte report then terminates TamaGo's initial OUT transfer as a short
	// packet, before receive supplies the fixed 64-byte buffer for later reads.
	out.MaxPacketSize = 512
	out.Interval = 5
	out.Zero = false
	out.Function = adapter.receive

	iface.Endpoints = append(iface.Endpoints, out, in)
	iface.ClassDescriptors = append(iface.ClassDescriptors, hidClassDescriptor())
	conf.AddInterface(iface)
	if err := addEthernetInterfaces(device, conf, ethernet); err != nil {
		return nil, err
	}

	if err := device.AddConfiguration(conf); err != nil {
		return nil, fmt.Errorf("add USB configuration: %w", err)
	}

	device.Qualifier = &usb.DeviceQualifierDescriptor{}
	device.Qualifier.SetDefaults()
	device.Qualifier.DeviceClass = device.Descriptor.DeviceClass
	device.Qualifier.DeviceSubClass = device.Descriptor.DeviceSubClass
	device.Qualifier.DeviceProtocol = device.Descriptor.DeviceProtocol
	device.Qualifier.NumConfigurations = uint8(len(device.Configurations))
	device.Setup = compositeSetup(fidoHIDReportDescriptor, adapter.clearResponses, ethernet)

	return device, nil
}

func hidClassDescriptor() []byte {
	descriptor := hidDescriptor{
		length:               9,
		descriptorType:       hidDescriptorType,
		bcdHID:               0x0111,
		countryCode:          0,
		numDescriptors:       1,
		reportDescriptorType: hidReportDescriptorType,
		descriptorLength:     uint16(len(fidoHIDReportDescriptor)),
	}
	return descriptor.bytes()
}

func compositeSetup(reportDescriptor []byte, clearReports func(), ethernet *ethernetAdapter) usb.SetupFunction {
	return func(setup *usb.SetupData) (in []byte, ack, done bool, err error) {
		switch {
		case setup.RequestType == usbRequestTypeStandardDevice &&
			setup.Request == usb.SET_CONFIGURATION:
			clearReports()
			ethernet.reset()
			return nil, false, false, nil
		case setup.RequestType == usbRequestTypeStandardIface &&
			setup.Request == usb.GET_INTERFACE:
			if setup.Value != 0 || setup.Length != 1 {
				return nil, false, true, fmt.Errorf("invalid GET_INTERFACE request")
			}
			alternate, err := ethernet.alternate(setup.Index)
			if err != nil {
				return nil, false, true, err
			}
			return []byte{alternate}, false, true, nil
		case setup.RequestType == usbRequestTypeStandardIfaceOut &&
			setup.Request == usb.SET_INTERFACE:
			if setup.Length != 0 || setup.Value&0xff != 0 {
				return nil, false, true, fmt.Errorf("invalid SET_INTERFACE request")
			}
			// TamaGo exposes wValue with its bytes swapped in this callback.
			if err := ethernet.setAlternate(setup.Index, setup.Value>>8); err != nil {
				return nil, false, true, err
			}
			return nil, true, true, nil
		case setup.RequestType == usbRequestTypeClassInterface &&
			setup.Request == usb.SET_ETHERNET_PACKET_FILTER:
			if setup.Length != 0 {
				return nil, false, true, fmt.Errorf("invalid Ethernet packet filter request")
			}
			filter := setup.Value<<8 | setup.Value>>8
			if err := ethernet.setPacketFilter(setup.Index, filter); err != nil {
				return nil, false, true, err
			}
			return nil, true, true, nil
		case setup.RequestType == usbRequestTypeClassInterface &&
			setup.Request == usb.SET_CONFIGURATION && setup.Index == 0:
			return nil, false, true, fmt.Errorf("HID SET_REPORT is unsupported")
		case setup.RequestType == usbRequestTypeClassInterface &&
			setup.Request == hidRequestSetIdle &&
			setup.Length == 0 &&
			setup.Index == 0:
			// FIDO's report descriptor has no idle-driven reports. Acknowledge
			// SET_IDLE while retaining the default idle duration.
			return nil, true, true, nil
		case setup.RequestType == usbRequestTypeStandardIface &&
			setup.Request == usb.GET_DESCRIPTOR &&
			setup.Index == 0 &&
			setup.Value&0xff == hidDescriptorType:
			// TamaGo swaps the controller's setup value before invoking this
			// callback, so its descriptor type is exposed in the low byte.
			report := hidClassDescriptor()
			if int(setup.Length) < len(report) {
				report = report[:setup.Length]
			}
			if len(report) == 0 {
				return nil, true, true, nil
			}
			return report, false, true, nil
		case setup.RequestType == usbRequestTypeStandardIface &&
			setup.Request == usb.GET_DESCRIPTOR &&
			setup.Index == 0 &&
			setup.Value&0xff == hidReportDescriptorType:
			report := reportDescriptor
			if int(setup.Length) < len(report) {
				report = report[:setup.Length]
			}
			if len(report) == 0 {
				return nil, true, true, nil
			}
			return report, false, true, nil
		default:
			return nil, false, false, nil
		}
	}
}
