package moxaindustrialsecurerouter

import (
	"strings"
	"zspure/handler"
	"zspure/modules/model"
)

type MoxaIndustrialSecureRouter struct {
	Category    string   `json:"dvs_category"`
	DeviceName  string   `json:"device_name"`
	Version     string   `json:"version"`
	CveList     []string `json:"cves"`
	Sensibility string   `json:"base_severity"`
	CveScore    float64  `json:"cve_score"`
}

func (m *MoxaIndustrialSecureRouter) SetCategory(category ...string) {
	m.Category = model.Category.Industrial()
}

func (m *MoxaIndustrialSecureRouter) SetDeviceName(device ...string) {
	m.DeviceName = "Moxa Industrial Secure Router"
}

func (m *MoxaIndustrialSecureRouter) Patterns() []map[string]interface{} {
	return []map[string]interface{}{
		{"result.handshake_log.server_certificates.certificate.parsed.subject.common_name": "Moxa Networking Co"},
		{"result.handshake_log.server_certificates.certificate.parsed.subject_dn": "Moxa Networking Co"},
	}
}

func (m *MoxaIndustrialSecureRouter) Filters(banner map[string]interface{}) bool {
	if banner["handshake_log"] == nil {
		return false
	}
	if val, ok := banner["handshake_log"].(map[string]interface{})["server_certificates"].(map[string]interface{})["certificate"].(map[string]interface{})["parsed"].(map[string]interface{})["subject_dn"]; ok {
		if strings.Contains(strings.ToLower(val.(string)), "moxa networking co") {
			return true
		}
	}
	return false
}

func (m *MoxaIndustrialSecureRouter) DeviceScan(banner map[string]interface{}) bool {
	return false
}

func (m *MoxaIndustrialSecureRouter) CveScan(els *handler.Elastic) {}

func (m *MoxaIndustrialSecureRouter) PrintInfo() string { return model.Category.Industrial() + " | Moxa Industrial Secure Router" }

func (m *MoxaIndustrialSecureRouter) Result() model.ModuleStructure {
	return model.ModuleStructure{
		Category:    m.Category,
		DeviceName:  m.DeviceName,
		Version:     m.Version,
		CveList:     m.CveList,
		Sensibility: m.Sensibility,
		CveScore:    m.CveScore,
	}
}