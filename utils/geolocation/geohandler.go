package geolocation

import (
	"fmt"
	"net"
	"strings"

	"github.com/oschwald/geoip2-golang"
)

type mmdbHnadler string
var MMDB mmdbHnadler

func (m *mmdbHnadler) SetFilePath(path string) { *m = mmdbHnadler(path) }
func (m *mmdbHnadler) MmdbFile() (*geoip2.Reader, error) { // Read the file
	return geoip2.Open(string(*m))
}

// get the geo locations [ lat, lon ]
func (m *mmdbHnadler) GetGeoPointResult(ipnet string, mmdbC *geoip2.Reader) []float64 {
	var loc []float64 = make([]float64, 2)
	if !strings.Contains(ipnet, "/") {
		ipnet = ipnet + "/32"
	}
	_, ipNet, err := net.ParseCIDR(ipnet)
	if err != nil {
		return nil
	}
	if mmdbC != nil {
		recordC, errL := mmdbC.City(ipNet.IP)
		if errL != nil {
			fmt.Println(errL.Error())
			return nil
		} else {
			loc[1] = recordC.Location.Latitude
			loc[0] = recordC.Location.Longitude
		}
	}
	return loc
}

// get the city name
func (m *mmdbHnadler) GetGeoCityResult(ipnet string, mmdbC *geoip2.Reader) string {
	if !strings.Contains(ipnet, "/") {
		ipnet = ipnet + "/32"
	}
	_, ipNet, err := net.ParseCIDR(ipnet)
	if err != nil {
		return ""
	}
	if mmdbC != nil {
		recordC, errL := mmdbC.City(ipNet.IP)
		if errL != nil {
			fmt.Println(errL.Error())
			return ""
		}
		if val, ok := recordC.City.Names["en"]; ok {
			return val
		}
	}
	return ""
}

// get the country name
func (m *mmdbHnadler) GetGeoCountryResult(ipnet string, mmdbC *geoip2.Reader) string {
	if !strings.Contains(ipnet, "/") {
		ipnet = ipnet + "/32"
	}
	_, ipNet, err := net.ParseCIDR(ipnet)
	if err != nil {
		return ""
	}
	if mmdbC != nil {
		recordC, errL := mmdbC.City(ipNet.IP)
		if errL != nil {
			fmt.Println(errL.Error())
			return ""
		}
		if val, ok := recordC.Country.Names["en"]; ok {
			return val
		}
	}
	return ""
}

// get the country code
func (m *mmdbHnadler) GetGeoCountryCodeResult(ipnet string, mmdbC *geoip2.Reader) string {
	if !strings.Contains(ipnet, "/") {
		ipnet = ipnet + "/32"
	}
	_, ipNet, err := net.ParseCIDR(ipnet)
	if err != nil {
		return ""
	}
	if mmdbC != nil {
		recordC, errL := mmdbC.City(ipNet.IP)
		if errL != nil {
			fmt.Println(errL.Error())
			return ""
		}
		if val := recordC.Country.IsoCode; val != "" {
			return val
		}
	}
	return ""
}
