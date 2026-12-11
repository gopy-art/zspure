package arris

import (
	"strings"
	"zspure/handler"
	"zspure/modules/model"
)

type ArrisRouter struct {
	Category    string   `json:"dvs_category"`
	DeviceName  string   `json:"device_name"`
	Version     string   `json:"version"`
	CveList     []string `json:"cves"`
	Sensibility string   `json:"base_severity"`
	CveScore    float64  `json:"cve_score"`
}

func (a *ArrisRouter) SetCategory(category ...string) {
	a.Category = model.Category.Router()
}

func (a *ArrisRouter) SetDeviceName(device ...string) {
	a.DeviceName = "Arris Router TLS Panel"
}

func (a *ArrisRouter) Patterns() []map[string]interface{} {
	return []map[string]interface{}{
		{"result.handshake_log.server_certificates.certificate.parsed.subject.common_name": "ARRIS Group"},
		{"result.handshake_log.server_certificates.certificate.parsed.subject_dn": "ARRIS Group"},
	}
}

func (a *ArrisRouter) Filters(banner map[string]interface{}) bool {
	if banner["handshake_log"] == nil {
		return false
	}
	if val, ok := banner["handshake_log"].(map[string]interface{})["server_certificates"].(map[string]interface{})["certificate"].(map[string]interface{})["parsed"].(map[string]interface{})["subject_dn"]; ok {
		if strings.Contains(strings.ToLower(val.(string)), "arris group") {
			return true
		}
	}
	return false
}

func (a *ArrisRouter) DeviceScan(banner map[string]interface{}) bool {
	return false
}

func (a *ArrisRouter) CveScan(els *handler.Elastic) {}

func (a *ArrisRouter) PrintInfo() string { return model.Category.Router() + " | Arris Router TLS Panel" }

func (a *ArrisRouter) Result() model.ModuleStructure {
	return model.ModuleStructure{
		Category:    a.Category,
		DeviceName:  a.DeviceName,
		Version:     a.Version,
		CveList:     a.CveList,
		Sensibility: a.Sensibility,
		CveScore:    a.CveScore,
	}
}