package model

import (
	"net"
	"time"
)

type Scan interface {
	PrintInfo()
	SetDescription()
	SetAddress(ip net.IP, port int, timeout time.Duration)
	SetDetectionPacket(packet []byte)
	SetBannerPacket(packet []byte)
	ServiceDetection(conn *net.Conn) (bool, error)
	BannerGathering(conn *net.Conn) (bool, error)
	PrintResult() ScanStructure
}

type ScanStructure struct {
	IP           net.IP            `json:"ip,omitempty"`
	GeoInfo      GeoLocationInfo   `json:"geoinfo,omitempty"`
	Data         ScanDataStructure `json:"data,omitempty"`
	FingerPrints ModuleStructure   `json:"fingerprints,omitempty"`
}

type ScanDataStructure struct {
	Status    string `json:"status,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	Port      int    `json:"port,omitempty"`
	Result    any    `json:"result,omitempty"`
	Timestamp string `json:"timestamp,omitempty"`
}

type GeoLocationInfo struct {
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
	Country   string  `json:"country"`
	IsoCode   string  `json:"iso_code"`
	City      string  `json:"city"`
}
