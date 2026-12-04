package pptp

import (
	"encoding/binary"
	"zspure/modules/model"
	pptpvpn "zspure/modules/pptp/pptp_vpn"
)

func NewPPTP() []model.ModuleMethods {
	return []model.ModuleMethods{
		&pptpvpn.PPTPVPN{},
	}
}

func NewPPTPScanner() *PPTPScanning {
	return new(PPTPScanning)
}

const (
	PPTP_MAGIC_COOKIE       = 0x1A2B3C4D // PPTP Magic Cookie in bytes, see RFC 2637 section 1.4
	PPTP_CONTROL_MESSAGE    = 1
	PPTP_START_CONN_REQUEST = 1
	PPTP_PROTOCOL_VERSION   = 0x0100 // Split into two 16-bit values for binary.BigEndian.PutUint16
)

// Start-Control-Connection-Request message
func createSCCRMessage() []byte {
	message := make([]byte, 156)
	binary.BigEndian.PutUint16(message[0:2], 156)                                    // Length
	binary.BigEndian.PutUint16(message[2:4], PPTP_CONTROL_MESSAGE)                   // PPTP Message Type
	binary.BigEndian.PutUint32(message[4:8], PPTP_MAGIC_COOKIE)                      // Magic Cookie
	binary.BigEndian.PutUint16(message[8:10], PPTP_START_CONN_REQUEST)               // Control Message Type
	binary.BigEndian.PutUint16(message[10:12], uint16(PPTP_PROTOCOL_VERSION>>16))    // Protocol Version (high 16 bits)
	binary.BigEndian.PutUint16(message[12:14], uint16(PPTP_PROTOCOL_VERSION&0xFFFF)) // Protocol Version (low 16 bits)
	binary.BigEndian.PutUint32(message[14:18], 0)                                    // Framing Capabilities
	binary.BigEndian.PutUint32(message[18:22], 0)                                    // Bearer Capabilities
	binary.BigEndian.PutUint16(message[22:24], 0)                                    // Maximum Channels
	binary.BigEndian.PutUint16(message[24:26], 0)                                    // Firmware Revision
	copy(message[26:90], "ZSPURE-SCANNER")                                           // Host Name
	copy(message[90:], "ZSPURE")                                                     // Vendor Name
	return message
}

func VerifyPPTPContents(response []byte) bool {
	if len(response) < 8 {
		return false
	}
	receivedMagicCookie := binary.BigEndian.Uint32(response[4:8])
	return receivedMagicCookie == PPTP_MAGIC_COOKIE
}

func removeNullBytes(data []byte) []byte {
	result := make([]byte, 0, len(data))
	for _, b := range data {
		if b != 0 {
			result = append(result, b)
		}
	}
	return result
}