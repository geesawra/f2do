//go:build tamago

package main

import (
	"fmt"
	"strings"

	"github.com/usbarmory/tamago/soc/nxp/usb"
)

// addEthernetInterfaces follows the CDC ECM topology in section 3.2 of the
// USB-IF Ethernet Control Model specification, revision 1.2.
func addEthernetInterfaces(device *usb.Device, conf *usb.ConfigurationDescriptor, ethernet *ethernetAdapter) error {
	control := &usb.InterfaceDescriptor{}
	control.SetDefaults()
	control.NumEndpoints = 1
	control.InterfaceClass = usb.COMMUNICATION_INTERFACE_CLASS
	control.InterfaceSubClass = usb.ETH_SUBCLASS
	var err error
	control.Interface, err = device.AddString("F2Do log Ethernet control")
	if err != nil {
		return fmt.Errorf("add Ethernet control string: %w", err)
	}
	control.IAD = &usb.InterfaceAssociationDescriptor{}
	control.IAD.SetDefaults()
	control.IAD.FirstInterface = ethernetControlInterface
	control.IAD.InterfaceCount = 2
	control.IAD.FunctionClass = control.InterfaceClass
	control.IAD.FunctionSubClass = control.InterfaceSubClass
	control.IAD.Function = control.Interface

	header := &usb.CDCHeaderDescriptor{}
	header.SetDefaults()
	union := &usb.CDCUnionDescriptor{}
	union.SetDefaults()
	union.MasterInterface = ethernetControlInterface
	union.SlaveInterface0 = ethernetDataInterface
	network := &usb.CDCEthernetDescriptor{}
	network.SetDefaults()
	network.MacAddress, err = device.AddString(strings.ReplaceAll(ethernetHostMAC, ":", ""))
	if err != nil {
		return fmt.Errorf("add Ethernet MAC string: %w", err)
	}
	control.ClassDescriptors = append(control.ClassDescriptors, header.Bytes(), union.Bytes(), network.Bytes())
	notification := &usb.EndpointDescriptor{}
	notification.SetDefaults()
	notification.EndpointAddress = 0x83
	notification.Attributes = usb.INTERRUPT
	notification.MaxPacketSize = 16
	notification.Interval = 9
	notification.Zero = false
	notification.Function = ethernet.control
	control.Endpoints = append(control.Endpoints, notification)
	conf.AddInterface(control)

	dataInactive := &usb.InterfaceDescriptor{}
	dataInactive.SetDefaults()
	dataInactive.NumEndpoints = 0
	dataInactive.InterfaceClass = usb.DATA_INTERFACE_CLASS
	dataInactive.Interface, err = device.AddString("F2Do log Ethernet data")
	if err != nil {
		return fmt.Errorf("add Ethernet data string: %w", err)
	}
	conf.AddInterface(dataInactive)

	data := &usb.InterfaceDescriptor{}
	data.SetDefaults()
	data.AlternateSetting = 1
	data.NumEndpoints = 2
	data.InterfaceClass = usb.DATA_INTERFACE_CLASS
	data.Interface = dataInactive.Interface
	bulkIn := &usb.EndpointDescriptor{}
	bulkIn.SetDefaults()
	bulkIn.EndpointAddress = 0x82
	bulkIn.Attributes = usb.BULK
	bulkIn.MaxPacketSize = 512
	// ECM uses a short packet or ZLP to delimit each Ethernet frame.
	bulkIn.Zero = true
	bulkIn.Function = ethernet.transmit
	bulkOut := &usb.EndpointDescriptor{}
	bulkOut.SetDefaults()
	bulkOut.EndpointAddress = 0x02
	bulkOut.Attributes = usb.BULK
	bulkOut.MaxPacketSize = 512
	bulkOut.Zero = true
	bulkOut.Function = ethernet.receive
	data.Endpoints = append(data.Endpoints, bulkOut, bulkIn)
	conf.AddInterface(data)
	return nil
}
