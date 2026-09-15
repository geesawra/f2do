package authenticator

const (
	statusInvalidParameter       byte = 0x02
	statusCBORUnexpectedType     byte = 0x11
	statusInvalidCBOR            byte = 0x12
	statusMissingParameter       byte = 0x14
	statusPINInvalid             byte = 0x31
	statusPINBlocked             byte = 0x32
	statusPINAuthInvalid         byte = 0x33
	statusPINAuthBlocked         byte = 0x34
	statusPINNotSet              byte = 0x35
	statusPINPolicyViolation     byte = 0x37
	statusInvalidSubcommand      byte = 0x3e
	statusUnauthorizedPermission byte = 0x40
)
