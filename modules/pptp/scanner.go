package pptp

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"time"
	"zspure/modules/model"
)

type PPTPScanning struct {
	IP     net.IP     `json:"ip,omitempty"`
	Port   int        `json:"port,omitempty"`
	Status string     `json:"status,omitempty"`
	Banner pptpBanner `json:"banner,omitempty"`
	Sha256 string     `json:"sha_256,omitempty"`

	Timeout time.Duration `json:"timeout,omitempty"`
	Description     string `json:"description,omitempty"`
	DetectionPacket []byte `json:"detection_packet,omitempty"`
	BannerPacket    []byte `json:"banner_packet,omitempty"`
}

type pptpBanner struct {
	HostName   string `json:"HostName"`
	VendorName string `json:"VendorName"`
	Banner     string `json:"banner"`
	Sha256     string `json:"sha256"`
}

func (p *PPTPScanning) PrintInfo() {
	fmt.Println(p.Description)
}

func (p *PPTPScanning) SetDescription() {
	p.Description = "PPTP (Point-to-Point Tunneling Protocol) is an obsolete VPN protocol that creates a secure tunnel over IP networks."
}

func (p *PPTPScanning) SetAddress(ip net.IP, port int, timeout time.Duration) {
	p.IP = ip
	p.Port = port
	p.Timeout = timeout
}

func (p *PPTPScanning) SetDetectionPacket(packet []byte) {
	if len(packet) == 0 || packet == nil {
		p.DetectionPacket = createSCCRMessage()
	} else {
		p.DetectionPacket = packet
	}
}

func (p *PPTPScanning) SetBannerPacket(packet []byte) {
	if len(packet) == 0 || packet == nil {
		p.BannerPacket = []byte("\r\n")
	} else {
		p.BannerPacket = packet
	}
}

func (p *PPTPScanning) ServiceDetection(conn *net.Conn) (bool, error) {
	(*conn).SetDeadline(time.Now().Add(p.Timeout))
	if _, err := (*conn).Write(p.DetectionPacket); err != nil {
		return false, fmt.Errorf("Write error: %v", err)
	}
	response := make([]byte, 4096)
	n, err := (*conn).Read(response)
	if err != nil {
		return false, fmt.Errorf("Read error: %v", err)
	}
	if VerifyPPTPContents(response[:n]) {
		p.Banner.HostName = strings.TrimRight(string(removeNullBytes(response[28:92])), " ")
		p.Banner.VendorName = strings.TrimRight(string(removeNullBytes(response[92:])), " ")
		p.Banner.Banner = strings.TrimSuffix(string(response[:n]), "\r\n")
		hash := sha256.Sum256(response[:n])
		p.Banner.Sha256 = hex.EncodeToString(hash[:])
		p.Status = "success"
		return true, nil
	}
	p.Status = "failed"
	return false, nil
}

func (p *PPTPScanning) BannerGathering(conn *net.Conn) (bool, error) {
	/*
		The PPTP protocol is none probe and with the first packet it will give us the informatiom that we want, so in this protocol the ServiceDetection will do everything
	*/
	return true, nil
}

func (p *PPTPScanning) PrintResult() model.ScanStructure {
	return model.ScanStructure{
		IP: p.IP,
		Data: model.ScanDataStructure{
			Status:    p.Status,
			Protocol:  "pptp",
			Port:      p.Port,
			Result:    p.Banner,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		},
	}
}
