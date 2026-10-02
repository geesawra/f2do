package authenticator

const (
	statusInvalidCommand         byte = 0x01
	statusInvalidParameter       byte = 0x02
	statusInvalidLength          byte = 0x03
	statusCBORUnexpectedType     byte = 0x11
	statusInvalidCBOR            byte = 0x12
	statusMissingParameter       byte = 0x14
	statusCredentialExcluded     byte = 0x19
	statusUnsupportedAlgorithm   byte = 0x26
	statusKeyStoreFull           byte = 0x28
	statusNotAllowed             byte = 0x30
	statusUnsupportedOption      byte = 0x2b
	statusInvalidOption          byte = 0x2c
	statusNoCredentials          byte = 0x2e
	statusPINInvalid             byte = 0x31
	statusPINBlocked             byte = 0x32
	statusPINAuthInvalid         byte = 0x33
	statusPINAuthBlocked         byte = 0x34
	statusPINNotSet              byte = 0x35
	statusPUATRequired           byte = 0x36
	statusPINPolicyViolation     byte = 0x37
	statusInvalidSubcommand      byte = 0x3e
	statusUnauthorizedPermission byte = 0x40
)
