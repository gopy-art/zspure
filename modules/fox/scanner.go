package fox

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
	"zspure/modules/model"
)

type FoxScanning struct {
	IP     net.IP    `json:"ip,omitempty"`
	Port   int       `json:"port,omitempty"`
	Status string    `json:"status,omitempty"`
	Banner FoxBanner `json:"banner,omitempty"`

	Timeout         time.Duration `json:"timeout,omitempty"`
	Description     string        `json:"description,omitempty"`
	DetectionPacket []byte        `json:"detection_packet,omitempty"`
	BannerPacket    []byte        `json:"banner_packet,omitempty"`
}

type FoxBanner struct {
	IsFox       bool   `json:"is_fox"`
	Version     string `json:"version"`
	Id          uint32 `json:"id"`
	Hostname    string `json:"hostname"`
	HostAddress string `json:"host_address"`
	AppName     string `json:"app_name"`
	AppVersion  string `json:"app_version"`
	VMName      string `json:"vm_name"`
	VMVersion   string `json:"vm_version"`
	OSName      string `json:"os_name"`
	OSVersion   string `json:"os_version"`
	StationName string `json:"station_name"`
	Language    string `json:"language"`
	TimeZone    string `json:"time_zone"`
	HostId      string `json:"host_id"`
	VMUuid      string `json:"vm_uuid"`
	BrandId     string `json:"brand_id"`
	SysInfo     string `json:"sys_info"`
	Banner      string `json:"banner"`
	Sha256      string `json:"sha256"`
}

func (i *FoxScanning) PrintInfo() {
	fmt.Println(i.Description)
}

func (i *FoxScanning) SetDescription() {
	i.Description = "The Fox protocol (Flexible Object eXchange) is a proprietary communication protocol created by Tridium for the Niagara Framework, used in building automation and smart buildings for station-to-station and Workbench-to-station communication"
}

func (i *FoxScanning) SetAddress(ip net.IP, port int, timeout time.Duration) {
	i.IP = ip
	i.Port = port
	i.Timeout = timeout
}

func (i *FoxScanning) SetDetectionPacket(packet []byte) {
	if len(packet) == 0 || packet == nil {
		ORIGINAL_QUERY := "666f7820612031202d3120666f782068656c6c6f0a7b0a" +
			"666f782e76657273696f6e3d733a312e300a69643d693a310a686f73744e" +
			"616d653d733a7870766d2d306f6d64633031786d790a686f737441646472" +
			"6573733d733a3139322e3136382e312e3132350a6170702e6e616d653d73" +
			"3a576f726b62656e63680a6170702e76657273696f6e3d733a332e372e34" +
			"340a766d2e6e616d653d733a4a61766120486f7453706f7428544d292053" +
			"657276657220564d0a766d2e76657273696f6e3d733a32302e342d623032" +
			"0a6f732e6e616d653d733a57696e646f77732058500a6f732e7665727369" +
			"6f6e3d733a352e310a6c616e673d733a656e0a74696d655a6f6e653d733a" +
			"416d65726963612f4c6f735f416e67656c65733b2d32383830303030303b" +
			"333630303030303b30323a30303a30302e3030302c77616c6c2c6d617263" +
			"682c382c6f6e206f722061667465722c73756e6461792c756e646566696e" +
			"65643b30323a30303a30302e3030302c77616c6c2c6e6f76656d6265722c" +
			"312c6f6e206f722061667465722c73756e6461792c756e646566696e6564" +
			"0a686f737449643d733a57696e2d393943422d443439442d353434322d30" +
			"3742420a766d557569643d733a38623533306263382d373663352d343133" +
			"392d613265612d3066616264333934643330350a6272616e6449643d733a" +
			"76796b6f6e0a7d3b3b0a"

		i.DetectionPacket, _ = hex.DecodeString(ORIGINAL_QUERY)
	} else {
		i.DetectionPacket = packet
	}
}

func (i *FoxScanning) SetBannerPacket(packet []byte) {
	if len(packet) == 0 || packet == nil {
		i.BannerPacket = []byte("\r\n")
	} else {
		i.BannerPacket = packet
	}
}

func (i *FoxScanning) ServiceDetection(conn *net.Conn) (bool, error) {
	(*conn).SetDeadline(time.Now().Add(i.Timeout))
	if _, err := (*conn).Write(i.DetectionPacket); err != nil {
		return false, fmt.Errorf("Write error: %v", err)
	}
	response := make([]byte, 4096)
	n, err := (*conn).Read(response)
	if n == 0 {
		if err == io.EOF {
			return false, fmt.Errorf("connection closed with no data")
		}
		return false, fmt.Errorf("Read error: %v", err)
	}
	if VerifyFoxContents(string(response[:n])) {
		output := strings.Split(string(response[:n]), "\x0a")
		i.Banner.IsFox = true
		for _, value := range output {
			if strings.HasPrefix(value, "fox.version") && strings.Contains(value, ":") {
				i.Banner.Version = strings.Split(value, ":")[1]
			} else if strings.HasPrefix(value, "id") && strings.Contains(value, ":") {
				id, err := strconv.ParseUint(strings.Split(value, ":")[1], 10, 32)
				if err != nil {
					continue
				}
				i.Banner.Id = uint32(id)
			} else if strings.HasPrefix(value, "hostAddress") && strings.Contains(value, ":") {
				i.Banner.HostAddress = strings.Split(value, ":")[1]
			} else if strings.HasPrefix(value, "hostName") && strings.Contains(value, ":") {
				i.Banner.Hostname = strings.Split(value, ":")[1]
			} else if strings.HasPrefix(value, "app.name") && strings.Contains(value, ":") {
				i.Banner.AppName = strings.Split(value, ":")[1]
			} else if strings.HasPrefix(value, "app.version") && strings.Contains(value, ":") {
				i.Banner.AppVersion = strings.Split(value, ":")[1]
			} else if strings.HasPrefix(value, "vm.name") && strings.Contains(value, ":") {
				i.Banner.VMName = strings.Split(value, ":")[1]
			} else if strings.HasPrefix(value, "vm.version") && strings.Contains(value, ":") {
				i.Banner.VMVersion = strings.Split(value, ":")[1]
			} else if strings.HasPrefix(value, "os.name") && strings.Contains(value, ":") {
				i.Banner.OSName = strings.Split(value, ":")[1]
			} else if strings.HasPrefix(value, "os.version") && strings.Contains(value, ":") {
				i.Banner.OSVersion = strings.Split(value, ":")[1]
			} else if strings.HasPrefix(value, "station.name") && strings.Contains(value, ":") {
				i.Banner.StationName = strings.Split(value, ":")[1]
			} else if strings.HasPrefix(value, "lang") && strings.Contains(value, ":") {
				i.Banner.Language = strings.Split(value, ":")[1]
			} else if strings.HasPrefix(value, "timeZone") && strings.Contains(value, ":") {
				timeZone := strings.Split(value, ":")[1]
				if strings.Contains(timeZone, ";") {
					timeZone = strings.Split(timeZone, ";")[0]
				}
				i.Banner.TimeZone = timeZone
			} else if strings.HasPrefix(value, "hostId") && strings.Contains(value, ":") {
				i.Banner.HostId = strings.Split(value, ":")[1]
			} else if strings.HasPrefix(value, "vmUuid") && strings.Contains(value, ":") {
				i.Banner.VMUuid = strings.Split(value, ":")[1]
			} else if strings.HasPrefix(value, "brandId") && strings.Contains(value, ":") {
				i.Banner.BrandId = strings.Split(value, ":")[1]
			} else if strings.HasPrefix(value, "sysInfo") && strings.Contains(value, ":") {
				i.Banner.SysInfo = strings.Split(value, ":")[1]
			}
		}

		i.Banner.Banner = strings.TrimSuffix(string(response[:n]), "\r\n")
		hash := sha256.Sum256(response[:n])
		i.Banner.Sha256 = hex.EncodeToString(hash[:])
		i.Status = "success"
		return true, nil
	}
	i.Status = "failed"
	return false, nil
}

func (i *FoxScanning) BannerGathering(conn *net.Conn) (bool, error) {
	/*
		The Fox protocol is none probe and with the first packet it will give us the informatiom that we want, so in this protocol the ServiceDetection will do everything
	*/
	return true, nil
}

func (i *FoxScanning) PrintResult() model.ScanStructure {
	return model.ScanStructure{
		IP: i.IP,
		Data: model.ScanDataStructure{
			Status:    i.Status,
			Protocol:  "fox",
			Port:      i.Port,
			Result:    i.Banner,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		},
	}
}
