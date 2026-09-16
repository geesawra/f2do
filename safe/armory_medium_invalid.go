//go:build tamago && ((microsd && emmc) || (!microsd && !emmc))

package safe

import "github.com/usbarmory/tamago/soc/nxp/usdhc"

const armoryMediumName = "invalid"

var armoryMedium *usdhc.USDHC
