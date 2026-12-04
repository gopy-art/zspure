package fox

import (
	"strings"
	devices "zspure/modules/fox/Devices"
	qnx "zspure/modules/fox/qnx"
	"zspure/modules/model"
)

func NewFox() []model.ModuleMethods {
	return []model.ModuleMethods{
		&devices.FoxDevices{},
		&qnx.FoxQnx{},
	}
}

func NewFoxScanner() *FoxScanning {
	return new(FoxScanning)
}

func VerifyFoxContents(banner string) bool {
	var RESPONSE_PREFIX string = "fox a 0 -1 fox hello"
	return strings.HasPrefix(banner, RESPONSE_PREFIX) 
}