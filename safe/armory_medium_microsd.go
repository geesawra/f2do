//go:build tamago && microsd && !emmc

package safe

import (
	usbarmory "github.com/usbarmory/tamago/board/usbarmory/mk2"
	"github.com/usbarmory/tamago/soc/nxp/usdhc"
)

const armoryMediumName = "microsd"

var armoryMedium *usdhc.USDHC = usbarmory.SD
