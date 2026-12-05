package http

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
	"zspure/modules/model"
)

type HttpScanning struct {
	IP     net.IP     `json:"ip,omitempty"`
	Port   int        `json:"port,omitempty"`
	Status string     `json:"status,omitempty"`
	Banner httpBanner `json:"banner,omitempty"`
	Sha256 string     `json:"sha_256,omitempty"`

	Timeout         time.Duration `json:"timeout,omitempty"`
	Description     string        `json:"description,omitempty"`
	DetectionPacket []byte        `json:"detection_packet,omitempty"`
	BannerPacket    []byte        `json:"banner_packet,omitempty"`
}

type httpBanner struct {
	Response map[string]interface{} `json:"response"`
	Banner   string                 `json:"banner"`
	Sha256   string                 `json:"sha256"`
}

func (h *HttpScanning) PrintInfo() {
	fmt.Println(h.Description)
}

func (h *HttpScanning) SetDescription() {
	h.Description = "HTTP (Hypertext Transfer Protocol) is a client-server protocol for transferring hypermedia documents (like HTML) over the internet."
}

func (h *HttpScanning) SetAddress(ip net.IP, port int, timeout time.Duration) {
	h.IP = ip
	h.Port = port
	h.Timeout = timeout
}

func (h *HttpScanning) SetDetectionPacket(packet []byte) {
	if len(packet) == 0 || packet == nil {
		h.DetectionPacket = []byte("GET / HTTP/1.1\r\nHost: " + h.IP.String() + "\r\nConnection: close\r\n\r\n")
	} else {
		h.DetectionPacket = packet
	}
}

func (h *HttpScanning) SetBannerPacket(packet []byte) {
	if len(packet) == 0 || packet == nil {
		h.BannerPacket = []byte("\r\n")
	} else {
		h.BannerPacket = packet
	}
}

func (h *HttpScanning) ServiceDetection(conn *net.Conn) (bool, error) {
	h.Status = "failed"
	(*conn).SetDeadline(time.Now().Add(h.Timeout))
	if _, err := (*conn).Write(h.DetectionPacket); err != nil {
		return false, fmt.Errorf("Write error: %v", err)
	}

	var raw bytes.Buffer
	response := make([]byte, 4096)
	for {
		n, err := (*conn).Read(response)
		if n > 0 {
			raw.Write(response[:n])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return false, fmt.Errorf("Read error: %v", err)
		}
	}

	// Parse the response packet with "http" package and without any self write validation
	resp, err := http.ReadResponse(bufio.NewReader(&raw), nil)
	if err != nil {
		return false, fmt.Errorf("Parse error: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(resp.Body)
	headers := map[string][]string{}
	for k, v := range resp.Header {
		key := strings.ToLower(strings.ReplaceAll(k, "-", "_"))
		headers[key] = v
	}
	h.Banner.Response = map[string]interface{}{
		"status_line": resp.Status,
		"status_code": resp.StatusCode,
		"headers":     headers,
		"body":        string(bodyBytes),
	}
	h.Banner.Banner = raw.String()
	hash := sha256.Sum256(raw.Bytes())
	h.Banner.Sha256 = hex.EncodeToString(hash[:])
	h.Status = "success"
	return true, nil
}

func (h *HttpScanning) BannerGathering(conn *net.Conn) (bool, error) {
	/*
		The HTTP protocol is none probe and with the first packet it will give us the informatiom that we want, so in this protocol the ServiceDetection will do everything
	*/
	return true, nil
}

func (h *HttpScanning) PrintResult() model.ScanStructure {
	return model.ScanStructure{
		IP: h.IP,
		Data: model.ScanDataStructure{
			Status:    h.Status,
			Protocol:  "http",
			Port:      h.Port,
			Result:    h.Banner,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		},
	}
}
