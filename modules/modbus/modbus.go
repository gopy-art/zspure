package modbus

import (
	abb "zspure/modules/modbus/Abb"
	actl "zspure/modules/modbus/Actl"
	avatechmei "zspure/modules/modbus/Avatech_Mei"
	computec "zspure/modules/modbus/Computec"
	crouzet "zspure/modules/modbus/Crouzet"
	flexim "zspure/modules/modbus/Flexim"
	kontakttechnik "zspure/modules/modbus/Kontakttechnik"
	label "zspure/modules/modbus/LAB-EL"
	lantronix "zspure/modules/modbus/Lantronix"
	ocmprocf "zspure/modules/modbus/OcmProCF"
	panasonic "zspure/modules/modbus/Panasonic"
	rockwell "zspure/modules/modbus/Rockwell"
	seelectronic "zspure/modules/modbus/SEElectronic"
	schniderelectric "zspure/modules/modbus/Schnider_Electric"
	siemens "zspure/modules/modbus/Siemens"
	solar "zspure/modules/modbus/Solar"
	telemecanique "zspure/modules/modbus/Telemecanique"
	"zspure/modules/model"
)

func NewMODBUS() []model.ModuleMethods {
	return []model.ModuleMethods{
		&abb.Abb{},
		&actl.Actl{},
		&avatechmei.AvatechMei{},
		&computec.Computec{},
		&crouzet.Crouzet{},
		&flexim.Flexim{},
		&kontakttechnik.WAGOKontakttechnikGmbH{},
		&label.Lab_EL{},
		&lantronix.Lantronix{},
		&ocmprocf.OcmProCF{},
		&panasonic.Panasonic{},
		&rockwell.Rockwell{},
		&schniderelectric.SchniderElectric{},
		&seelectronic.SeElectronic{},
		&siemens.Siemens{},
		&solar.Solar{},
		&telemecanique.Telemecanique{},
	}
}

func NewMODBUSScanner() *ModbusScanning {
	return new(ModbusScanning)
}

func VerifyMODBUSContents(data []byte) bool {
	if len(data) < 14 {
		return false
	}
	// Protocol ID must be 0 (Modbus TCP)
	if data[2] != 0x00 || data[3] != 0x00 {
		return false
	}
	// Function Code 0x2B, MEI Type 0x0E
	if data[7] != 0x2B || data[8] != 0x0E {
		return false
	}
	// Object count must be present
	if data[13] == 0x00 {
		return false
	}
	return true
}

// parseMEIResponse extracts conformity_level, more_follows, next_object_id,
// object_count and the three mandatory objects (vendor, product_code, revision).
func parseMEIResponse(data []byte) map[string]interface{} {
	// MBAP header = 7 bytes, then PDU: FC(1) MEI(1) ReadCode(1) Conformity(1)
	// MoreFollows(1) NextObjID(1) ObjCount(1) then objects
	if len(data) < 14 {
		return nil
	}

	conformityLevel := data[10]
	moreFollows := data[11] != 0x00
	nextObjectID := data[12]
	objectCount := int(data[13])

	objects := map[string]string{}
	offset := 14
	for i := 0; i < objectCount && offset+2 <= len(data); i++ {
		objID := data[offset]
		objLen := int(data[offset+1])
		if offset+2+objLen > len(data) {
			break
		}
		value := string(data[offset+2 : offset+2+objLen])
		switch objID {
		case 0x00:
			objects["vendor"] = value
		case 0x01:
			objects["product_code"] = value
		case 0x02:
			objects["revision"] = value
		}
		offset += 2 + objLen
	}

	return map[string]interface{}{
		"conformity_level": conformityLevel,
		"more_follows":     moreFollows,
		"next_object_id":   nextObjectID,
		"object_count":     objectCount,
		"objects":          objects,
	}
}
