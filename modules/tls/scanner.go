package tls

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"time"
	"zspure/modules/model"
)

type TLSScanning struct {
	IP     net.IP    `json:"ip,omitempty"`
	Port   int       `json:"port,omitempty"`
	Status string    `json:"status,omitempty"`
	Banner tlsBanner `json:"banner,omitempty"`

	Timeout         time.Duration `json:"timeout,omitempty"`
	Description     string        `json:"description,omitempty"`
	DetectionPacket []byte        `json:"detection_packet,omitempty"`
	BannerPacket    []byte        `json:"banner_packet,omitempty"`
}

type tlsBanner struct {
	HandshakeLog map[string]interface{} `json:"handshake_log"`
	Sha256       string                 `json:"sha256"`
}

func (t *TLSScanning) PrintInfo() {
	fmt.Println(t.Description)
}

func (t *TLSScanning) SetDescription() {
	t.Description = "TLS (Transport Layer Security) is a cryptographic protocol designed to provide communications security over a computer network."
}

func (t *TLSScanning) SetAddress(ip net.IP, port int, timeout time.Duration) {
	t.IP = ip
	t.Port = port
	t.Timeout = timeout
}

func (t *TLSScanning) SetDetectionPacket(packet []byte) {
	if len(packet) == 0 {
		t.DetectionPacket = nil
	} else {
		t.DetectionPacket = packet
	}
}

func (t *TLSScanning) SetBannerPacket(packet []byte) {
	if len(packet) == 0 {
		t.BannerPacket = []byte("\r\n")
	} else {
		t.BannerPacket = packet
	}
}

func (t *TLSScanning) ServiceDetection(conn *net.Conn) (bool, error) {
	t.Status = "failed"
	(*conn).SetDeadline(time.Now().Add(t.Timeout))
	config := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         t.IP.String(),
	}
	tlsConn := tls.Client(*conn, config)
	if err := tlsConn.Handshake(); err != nil {
		return false, fmt.Errorf("TLS handshake error: %v", err)
	}
	defer tlsConn.Close()
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return false, fmt.Errorf("no peer certificate received")
	}

	cert := state.PeerCertificates[0]
	t.Banner.HandshakeLog = make(map[string]interface{})
	t.Banner.HandshakeLog["server_certificates"] = map[string]interface{}{
		"certificate": map[string]interface{}{
			"parsed": map[string]interface{}{
				"issuer_dn":  cert.Subject.String(),
				"subject_dn": cert.Issuer.String(),
			},
		},
	}
	hash := sha256.Sum256(cert.Raw)
	t.Banner.Sha256 = hex.EncodeToString(hash[:])
	t.Status = "success"
	return true, nil
}

func (t *TLSScanning) BannerGathering(conn *net.Conn) (bool, error) {
	/*
		The TLS protocol has no separate banner phase; the certificate is already obtained during the handshake in ServiceDetection.
	*/
	return true, nil
}

func (t *TLSScanning) PrintResult() model.ScanStructure {
	return model.ScanStructure{
		IP: t.IP,
		Data: model.ScanDataStructure{
			Status:    t.Status,
			Protocol:  "tls",
			Port:      t.Port,
			Result:    t.Banner,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		},
	}
}
