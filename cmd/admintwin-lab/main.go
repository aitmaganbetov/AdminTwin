// Command admintwin-lab — лабораторный стенд для проверки подключений без реального оборудования.
//
// Поднимает на loopback эмуляторы за настоящими протоколами (SSH, HTTPS):
//   - 127.0.0.2:8006 — Proxmox VE API (узел pve-lab-01, ВМ lab-web-01 / lab-db-01 / lab-win-01);
//   - 127.0.0.3:2222 — Linux-сервер lab-web-01 (это же гостевая ОС ВМ lab-web-01; служба php-fpm упала);
//   - 127.0.0.4:2222 — физический Linux-сервер lab-app-02;
//   - 127.0.0.5:161/udp — коммутатор Huawei S5735 sw-core-01 (SNMPv3 USM authPriv); если порт 161 занят
//     или требует прав администратора — 127.0.0.5:1161/udp.
//
// Учётные данные стенда — фиктивные, только для эмуляторов. Сведения для мастера подключения
// (адреса, отпечатки ключей хостов, CA Proxmox) печатаются и сохраняются в --out.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/aitmaganbetov/admintwin/connectors/hypervisor/pvelab"
	"github.com/aitmaganbetov/admintwin/connectors/linux/linuxlab"
	"github.com/aitmaganbetov/admintwin/connectors/snmp/snmplab"
	"github.com/gosnmp/gosnmp"
)

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "admintwin-lab:", err)
		os.Exit(1)
	}
}

func main() {
	out := flag.String("out", ".lab", "каталог для сведений стенда (lab.json, proxmox-ca.pem)")
	flag.Parse()
	users := map[string]string{"admintwin-ro": "lab-ro-pass", "admintwin-ops": "lab-ops-pass", "guest": "guest-pass"}
	web, err := linuxlab.New(linuxlab.Host{Hostname: "lab-web-01", OSRelease: "Ubuntu 24.04.1 LTS", Users: users,
		Restricted: map[string]bool{"guest": true}, Writers: map[string]bool{"admintwin-ops": true},
		Units: map[string]*linuxlab.Unit{"nginx.service": {Active: true}, "php-fpm.service": {Active: false}, "cron.service": {Active: true}}})
	must(err)
	must(web.Listen("127.0.0.3:2222"))
	app, err := linuxlab.New(linuxlab.Host{Hostname: "lab-app-02", OSRelease: "Debian GNU/Linux 12 (bookworm)", Users: users,
		Restricted: map[string]bool{"guest": true}, Writers: map[string]bool{"admintwin-ops": true}, DiskUsed: 87,
		Units: map[string]*linuxlab.Unit{"nginx.service": {Active: true}, "redis-server.service": {Active: true}}})
	must(err)
	must(app.Listen("127.0.0.4:2222"))
	pve, err := pvelab.New(pvelab.Cluster{Local: "pve-lab-01", Nodes: []string{"pve-lab-01"}, Guests: []pvelab.Guest{
		{VMID: 101, Name: "lab-web-01", Node: "pve-lab-01", Kind: "qemu", Running: true, CPUs: 2, MemMB: 4096, GuestIPs: []string{"127.0.0.3"}},
		{VMID: 102, Name: "lab-db-01", Node: "pve-lab-01", Kind: "qemu", Running: false, CPUs: 4, MemMB: 8192},
		{VMID: 103, Name: "lab-win-01", Node: "pve-lab-01", Kind: "qemu", Running: true, CPUs: 4, MemMB: 8192},
		// шаблон с cloud-init для runbook proxmox.vm.create
		{VMID: 9000, Name: "ubuntu-24.04-cloud", Node: "pve-lab-01", Kind: "qemu", Template: true, CloudInit: true, CPUs: 1, MemMB: 1024, DiskGB: 10},
	}, Tokens: map[string]string{"admintwin@pve!ro=lab-pve-token": "auditor", "nobody@pve!ro=lab-noperm": "none",
		"admintwin@pve!ops=lab-pve-ops-token": "admin"},
		Users: map[string]pvelab.User{"admintwin@pve": {Password: "lab-pve-pass", Role: "auditor"}, "nobody@pve": {Password: "lab-nobody-pass", Role: "none"},
			"admintwin-ops@pve": {Password: "lab-pve-ops-pass", Role: "admin"}},
		Bridges: map[string][]string{"pve-lab-01": {"vmbr0", "vmbr1"}}})
	must(err)
	must(pve.Listen("127.0.0.2:8006"))
	sw, err := snmplab.New(snmplab.Device{Vars: snmplab.HuaweiS5735().Vars(), Users: []snmplab.User{
		{Name: "admintwin-ro", AuthProtocol: gosnmp.SHA256, AuthPassword: "lab-snmp-auth", PrivProtocol: gosnmp.AES, PrivPassword: "lab-snmp-priv"}}})
	must(err)
	if err := sw.Listen("127.0.0.5:161"); err != nil {
		must(sw.Listen("127.0.0.5:1161"))
	}

	must(os.MkdirAll(*out, 0o700))
	caPath := filepath.Join(*out, "proxmox-ca.pem")
	must(os.WriteFile(caPath, pve.CACert(), 0o600))
	info := map[string]any{
		"linux": []map[string]any{
			{"name": "lab-web-01", "address": "127.0.0.3", "port": 2222, "fingerprint": web.Fingerprint(), "host_key": web.HostKey()},
			{"name": "lab-app-02", "address": "127.0.0.4", "port": 2222, "fingerprint": app.Fingerprint(), "host_key": app.HostKey()},
		},
		"ssh_users": map[string]string{"read_only": "admintwin-ro / lab-ro-pass", "execution": "admintwin-ops / lab-ops-pass",
			"no_read_rights": "guest / guest-pass"},
		"proxmox": map[string]any{"address": "127.0.0.2", "port": 8006, "token_id": "admintwin@pve!ro", "token_secret": "lab-pve-token",
			"token_without_rights": "nobody@pve!ro / lab-noperm",
			// учётка с правами на создание ВМ (runbook proxmox.vm.create, шаблон ubuntu-24.04-cloud)
			"provisioning_token": "admintwin@pve!ops / lab-pve-ops-token", "provisioning_user": "admintwin-ops@pve / lab-pve-ops-pass",
			"user": "admintwin@pve / lab-pve-pass", "user_without_rights": "nobody@pve / lab-nobody-pass", "ca_cert_file": caPath},
		"snmpv3": map[string]any{"name": "sw-core-01", "address": "127.0.0.5", "port": sw.Addr().Port, "username": "admintwin-ro",
			"auth_protocol": "SHA-256", "auth_password": "lab-snmp-auth", "priv_protocol": "AES-128", "priv_password": "lab-snmp-priv"},
	}
	b, _ := json.MarshalIndent(info, "", "  ")
	must(os.WriteFile(filepath.Join(*out, "lab.json"), b, 0o600))
	fmt.Println("AdminTwin lab is running (emulators, fake credentials):")
	fmt.Println(string(b))
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
}
