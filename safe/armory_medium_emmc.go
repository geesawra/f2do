//go:build tamago && emmc && !microsd

package safe

import (
	usbarmory "github.com/usbarmory/tamago/board/usbarmory/mk2"
	"github.com/usbarmory/tamago/soc/nxp/usdhc"
)

const armoryMediumName = "emmc"

var armoryMedium *usdhc.USDHC = usbarmory.MMC
