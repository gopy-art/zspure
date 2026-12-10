package ruijiereyee

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"zspure/config"
	"zspure/config/cmd"
	"zspure/handler"
	"zspure/modules/model"
	"zspure/utils"
)

type RuijieReyee struct {
	Category         string                `json:"dvs_category"`
	DeviceName       string                `json:"device_name"`
	Version          string                `json:"version"`
	CveList          []string              `json:"cves"`
	Sensibility      string                `json:"base_severity"`
	CveScore         float64               `json:"cve_score"`
	ExtraInformation model.ModuleExtraInfo `json:"dvs_extra"`
}

func (r *RuijieReyee) SetCategory(category ...string) {
	r.Category = model.Category.Router()
}

func (r *RuijieReyee) SetDeviceName(device ...string) {
	r.DeviceName = "Ruijie Reyee"
}

func (r *RuijieReyee) Patterns() []map[string]interface{} {
	return []map[string]interface{}{
		{"result.response.body": "Ruijie Networks Co., Ltd."},
		{"result.response.body": "<title>Ruijie"},
	}
}

func (r *RuijieReyee) Filters(banner map[string]interface{}) bool {
	if banner["response"] == nil {
		return false
	}
	if val, ok := banner["response"].(map[string]interface{})["body"]; ok {
		if strings.Contains(val.(string), "Ruijie Networks Co., Ltd.") &&
			strings.Contains(val.(string), "<title>Ruijie") &&
			!strings.Contains(val.(string), "0<!DOCTYPE html>") &&
			!strings.Contains(val.(string), "<p hidden>") {
			return true
		}
	}
	return false
}

func (r *RuijieReyee) DeviceScan(banner map[string]interface{}) bool {
	if banner["response"] == nil {
		return false
	}
	r.ExtraInformation.NewExtraInfo()
	if val, ok := banner["response"].(map[string]interface{})["headers"]; ok {
		if server, sok := val.(map[string]interface{})["server"].([]any); sok {
			r.ExtraInformation.SetExtraInfo("server", server[0].(string))
		}
	}
	if val, ok := banner["response"].(map[string]interface{})["headers"]; ok {
		if pl, pok := val.(map[string]interface{})["x_powered_by"].([]any); pok {
			r.ExtraInformation.SetExtraInfo("programming_language", pl[0].(string))
		}
	}
	if val, ok := banner["response"].(map[string]interface{})["body"].(string); ok {
		var reModel = regexp.MustCompile(`<div class="switch-logo">.*?</div>\s*<p>([^<]+)</p>`)
		version := reModel.FindStringSubmatch(val)
		if version != nil {
			r.Version = version[1]
		}
		return true
	}
	return false
}

func (r *RuijieReyee) CveScan(els *handler.Elastic) {
	var CVE []model.CVEStructure = make([]model.CVEStructure, 0)
	var totalScore float64 = 0

	if config.LOGIC == "execute" {
		result := utils.RemoveDuplicatesFromMap(els.GatherAllDataInMap(els.CveIndex, "and", map[string]interface{}{"cve.descriptions.value": fmt.Sprintf("%s %s", r.DeviceName, r.Version)}))
		if len(result) == 0 {
			return
		}
		for _, c := range result {
			if len(CVE) == 10 {
				break
			}
			cveMod := model.NewCVEStructure(c)
			CVE = append(CVE, cveMod)
		}
	} else if config.FIND_CVE {
		url := fmt.Sprintf(model.CVE.MainResource(),
			strings.ToLower(strings.ReplaceAll(fmt.Sprintf("%v %v", r.DeviceName, r.Version), " ", "%20")))
		recieve, err := utils.GatherCVEOnline(url)
		if err != nil {
			cmd.ErrorLogger.Println("[CVE] error in gather the CVE for this device. (Server error)")
			return
		}
		CVE = append(CVE, recieve...)
	}

	if len(CVE) == 0 {
		cmd.InfoLogger.Println("[CVE] do not find any CVE for this module.")
		return
	}

	for _, v := range CVE {
		r.CveList = append(r.CveList, v.CVEID)
		totalScore += v.BaseScore
	}

	r.CveScore, _ = strconv.ParseFloat(fmt.Sprintf("%.2f", totalScore/float64(len(CVE))), 64)
	if r.CveScore > 7 {
		r.Sensibility = "HIGH"
	} else if r.CveScore >= 4 && r.CveScore <= 7 {
		r.Sensibility = "MEDIUM"
	} else if r.CveScore < 4 {
		r.Sensibility = "LOW"
	}
	r.CveList = utils.RemoveDuplicates(r.CveList)
}

func (r *RuijieReyee) PrintInfo() string { return model.Category.Router() + " | Ruijie Reyee" }

func (r *RuijieReyee) Result() model.ModuleStructure {
	return model.ModuleStructure{
		Category:         r.Category,
		DeviceName:       r.DeviceName,
		Version:          r.Version,
		CveList:          r.CveList,
		Sensibility:      r.Sensibility,
		CveScore:         r.CveScore,
		ExtraInformation: r.ExtraInformation,
	}
}