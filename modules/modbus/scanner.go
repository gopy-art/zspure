package modbus

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"time"
	"zspure/modules/model"
)

type ModbusScanning struct {
	IP     net.IP       `json:"ip,omitempty"`
	Port   int          `json:"port,omitempty"`
	Status string       `json:"status,omitempty"`
	Banner modbusBanner `json:"banner,omitempty"`

	Timeout         time.Duration `json:"timeout,omitempty"`
	Description     string        `json:"description,omitempty"`
	DetectionPacket []byte        `json:"detection_packet,omitempty"`
	BannerPacket    []byte        `json:"banner_packet,omitempty"`
}

type modbusBanner struct {
	MEIResponse map[string]interface{} `json:"mei_response,omitempty"`
	Banner      string                 `json:"banner"`
	Sha256      string                 `json:"sha256"`
}

func (m *ModbusScanning) PrintInfo() {
	fmt.Println(m.Description)
}

func (m *ModbusScanning) SetDescription() {
	m.Description = "Modbus is a serial communication protocol originally developed by Modicon in 1979 for use with programmable logic controllers (PLCs)."
}

func (m *ModbusScanning) SetAddress(ip net.IP, port int, timeout time.Duration) {
	m.IP = ip
	m.Port = port
	m.Timeout = timeout
}

func (m *ModbusScanning) SetDetectionPacket(packet []byte) {
	if len(packet) == 0 {
		code := "000000000005002B0E0106" // RTU
		m.DetectionPacket, _ = hex.DecodeString(code)
	} else {
		m.DetectionPacket = packet
	}
}

func (m *ModbusScanning) SetBannerPacket(packet []byte) {
	if len(packet) == 0 {
		m.BannerPacket = []byte("\r\n")
	} else {
		m.BannerPacket = packet
	}
}

func (m *ModbusScanning) ServiceDetection(conn *net.Conn) (bool, error) {
	(*conn).SetDeadline(time.Now().Add(m.Timeout))
	if _, err := (*conn).Write(m.DetectionPacket); err != nil {
		return false, fmt.Errorf("write error: %v", err)
	}
	response := make([]byte, 4096)
	n, err := (*conn).Read(response)
	if n == 0 {
		if err == io.EOF {
			return false, fmt.Errorf("connection closed with no data")
		}
		if err != nil {
			return false, fmt.Errorf("read error: %v", err)
		}
		return false, fmt.Errorf("no data received")
	}
	data := response[:n]
	if !VerifyMODBUSContents(data) {
		m.Status = "failed"
		return false, nil
	}
	m.Banner.Banner = string(data)
	hash := sha256.Sum256(data)
	m.Banner.Sha256 = hex.EncodeToString(hash[:])
	m.Banner.MEIResponse = parseMEIResponse(data)
	m.Status = "success"
	return true, nil
}

func (m *ModbusScanning) BannerGathering(conn *net.Conn) (bool, error) {
	return true, nil
}

func (m *ModbusScanning) PrintResult() model.ScanStructure {
	return model.ScanStructure{
		IP: m.IP,
		Data: model.ScanDataStructure{
			Status:    m.Status,
			Protocol:  "modbus",
			Port:      m.Port,
			Result:    m.Banner,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		},
	}
}
