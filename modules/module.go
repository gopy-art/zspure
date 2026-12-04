package modules

import (
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"zspure/modules/fox"
	"zspure/modules/ftp"
	"zspure/modules/http"
	"zspure/modules/imap"
	"zspure/modules/modbus"
	"zspure/modules/model"
	"zspure/modules/mongodb"
	"zspure/modules/mssql"
	"zspure/modules/mysql"
	"zspure/modules/ntp"
	"zspure/modules/pop3"
	"zspure/modules/pptp"
	"zspure/modules/redis"
	"zspure/modules/smtp"
	"zspure/modules/ssh"
	"zspure/modules/tls"
	"zspure/modules/upnp"
)

var (
	ModuleList []string = []string{
		"http",
		"mssql",
		"ntp",
		"pptp",
		"ssh",
		"mongodb",
		"mysql",
		"redis",
		"tls",
		"modbus",
		"ftp",
		"upnp",
		"imap",
		"pop3",
		"smtp",
		"fox",
	}
)

func NewModule(protocol string) ([]model.ModuleMethods, error) {
	switch protocol {
	case "http":
		return http.NewHTTP(), nil
	case "mssql":
		return mssql.NewMSSQL(), nil
	case "modbus":
		return modbus.NewMODBUS(), nil
	case "ntp":
		return ntp.NewNTP(), nil
	case "pptp":
		return pptp.NewPPTP(), nil
	case "ssh":
		return ssh.NewSSH(), nil
	case "mongodb":
		return mongodb.NewMONGODB(), nil
	case "mysql":
		return mysql.NewMYSQL(), nil
	case "redis":
		return redis.NewRedis(), nil
	case "tls":
		return tls.NewTLS(), nil
	case "ftp":
		return ftp.NewFTP(), nil
	case "upnp":
		return upnp.NewUpnp(), nil
	case "imap":
		return imap.NewImap(), nil
	case "pop3":
		return pop3.NewPop3(), nil
	case "smtp":
		return smtp.NewSmtp(), nil
	case "fox":
		return fox.NewFox(), nil
	default:
		return nil, fmt.Errorf("protocol not supported")
	}
}

func NewScanner(protocol string) (model.Scan, error) {
	switch protocol {
	case "http":
		return http.NewHTTPScanner(), nil
	case "mssql":
		return mssql.NewMSSQLScanner(), nil
	case "modbus":
		return modbus.NewMODBUSScanner(), nil
	case "ntp":
		return ntp.NewNTPScanner(), nil
	case "pptp":
		return pptp.NewPPTPScanner(), nil
	case "ssh":
		return ssh.NewSSHScanner(), nil
	case "mongodb":
		return mongodb.NewMongoDBScanner(), nil
	case "mysql":
		return mysql.NewMysqlScanner(), nil
	case "redis":
		return redis.NewRedisScanner(), nil
	case "tls":
		return tls.NewTLSScanner(), nil
	case "ftp":
		return ftp.NewFTPScanner(), nil
	case "upnp":
		return upnp.NewUPNPScanner(), nil
	case "imap":
		return imap.NewImapScanner(), nil
	case "pop3":
		return pop3.NewPOP3Scanner(), nil
	case "smtp":
		return smtp.NewSMTPScanner(), nil
	case "fox":
		return fox.NewFoxScanner(), nil
	default:
		return nil, fmt.Errorf("protocol not supported")
	}
}

func PrintModuleDevices() {
	var TotalCount int = 0
	var categories map[string]int = make(map[string]int)
	for n, m := range ModuleList {
		fmt.Printf("%d) %v\n", n+1, m)
		if devices, err := NewModule(m); err == nil {
			for num, d := range devices {
				fmt.Printf("\t%d-%d) %v\n", n+1, num+1, d.PrintInfo())
				d.SetCategory()
				if _, ok := categories[d.Result().Category]; ok {
					categories[d.Result().Category]++
				} else {
					categories[d.Result().Category] = 1
				}
				TotalCount++
			}
		}
	}

	fmt.Println(strings.Repeat("-", 100))
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "Category\tDevice/Service Count")
	for k, v := range categories {
		fmt.Fprintf(w, "%s\t%d\t\n", k, v)
	}
	fmt.Fprintf(w, "TOTAL\t%d\n", TotalCount)
	w.Flush()
}

func PrintModuleProtocols() {
	for n, m := range ModuleList {
		fmt.Printf("%d) %v : ", n+1, m)
		if protocol, err := NewScanner(m); err == nil {
			protocol.SetDescription()
			protocol.PrintInfo()
		}
	}
}
