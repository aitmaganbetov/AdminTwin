package snmp

import (
	"context"
	"sort"
	"strconv"
	"strings"

	"github.com/aitmaganbetov/admintwin/connectors/internal/common"
	"github.com/aitmaganbetov/admintwin/services/discovery"
	gateway "github.com/aitmaganbetov/admintwin/services/execution-gateway"
	"github.com/aitmaganbetov/admintwin/services/inventory"
	"github.com/aitmaganbetov/admintwin/services/telemetry"
)

// --- discovery ---

// Collector — read-only сборщик snmpv3.
func (c *Connector) Collector() discovery.Collector { return collector{c} }

type collector struct{ c *Connector }

func (collector) Method() string { return Method }

// AssetType — тип актива CMDB по вендору, sysDescr и sysServices (RFC 3418): firewall | switch | router | network_device.
func AssetType(s System) string {
	d := strings.ToLower(s.Descr)
	switch {
	case s.Vendor == "Fortinet" || s.Vendor == "Palo Alto Networks" || s.Vendor == "Check Point" ||
		strings.Contains(d, "firewall") || strings.Contains(d, "fortigate"):
		return "firewall"
	case strings.Contains(d, "switch"):
		return "switch"
	case strings.Contains(d, "router"):
		return "router"
	case s.Services&2 != 0: // уровень 2 (datalink/subnetwork)
		return "switch"
	case s.Services&4 != 0: // уровень 3 (internet)
		return "router"
	}
	return "network_device"
}

// Collect — сетевое устройство: имя, вендор, модель, серийный номер, прошивка, интерфейсы.
// Первый запрос (sysDescr, sysObjectID, sysName) — проверка связи мастера; его ошибки классифицированы.
func (k collector) Collect(ctx context.Context, t discovery.Target, cred discovery.Credential) (discovery.Observation, error) {
	conn := &inventory.Connection{Method: Method, Address: t.Address, Port: t.Port, CredentialRef: t.CredentialRef}
	d, err := k.c.Device(ctx, conn, common.FromDiscovery(cred), DeviceOptions{Interfaces: true, Entity: true})
	if err != nil {
		return discovery.Observation{}, err
	}
	obs := discovery.Observation{Confidence: 0.95, Warnings: d.Warnings}
	if len(d.Warnings) > 0 {
		obs.Confidence = 0.8
	}
	s := d.System
	a := inventory.Asset{TenantID: t.TenantID, Type: AssetType(s), Source: "discovery", Reachability: "reachable", Connection: conn,
		Name: s.Name, Objects: map[string][]string{}, Attributes: map[string]string{}}
	attr := func(k, v string) {
		if v != "" {
			a.Attributes[k] = v
		}
	}
	attr("vendor", s.Vendor)
	attr("sys_object_id", s.ObjectID)
	attr("sys_descr", common.Truncate(s.Descr, 255))
	attr("location", s.Location)
	attr("contact", s.Contact)
	if s.Vendor != "" {
		a.Objects["vendor"] = []string{s.Vendor}
	}
	if ch := d.Chassis; ch != nil {
		model := ch.Model
		if model == "" {
			model = ch.Name
		}
		if model != "" {
			a.Objects["model"] = []string{model}
		}
		if ch.Serial != "" {
			a.Objects["serial"] = []string{ch.Serial}
		}
		fw := ch.Software
		if fw == "" {
			fw = ch.Firmware
		}
		if fw != "" {
			a.Objects["firmware"] = []string{fw}
		}
	}
	var downWarn []string
	for _, i := range d.Interfaces {
		if len(a.Objects["interface"]) < maxInterfaces {
			a.Objects["interface"] = append(a.Objects["interface"], common.Truncate(i.Label(), 64))
		}
		// Описанный (с ifAlias) и включённый, но неработающий порт — вероятно, проблема; пустые порты доступа не шумят.
		if i.Alias != "" && i.Admin == "up" && i.Oper != "up" && i.Oper != "dormant" {
			downWarn = append(downWarn, i.Label()+" ("+common.Truncate(i.Alias, 64)+")")
		}
	}
	sort.Strings(a.Objects["interface"])
	for n, w := range downWarn {
		if n >= maxAliasWarn {
			obs.Warnings = append(obs.Warnings, strconv.Itoa(len(downWarn)-n)+" more described interfaces are administratively up but operationally down")
			break
		}
		obs.Warnings = append(obs.Warnings, "interface "+w+" is administratively up but operationally down")
	}
	if len(a.Objects) == 0 {
		a.Objects = nil
	}
	if a.Name == "" {
		a.Name = t.Address
		obs.Confidence = 0.7
	}
	obs.Assets = []inventory.Asset{a}
	return obs, nil
}

// --- метрики ---

const maxPolledInterfaces = 512

// Metrics — опрос для телеметрии: net_device_uptime_seconds; по интерфейсам (labels interface, if_index) —
// net_interface_oper_up, net_interface_admin_up, net_interface_speed_mbps, net_interface_{in,out}_octets_total,
// net_interface_{in,out}_errors_total, net_interface_{in,out}_discards_total; у Huawei —
// net_cpu_usage_percent{entity}, net_memory_used_percent{entity}.
func (c *Connector) Metrics(ctx context.Context, a inventory.Asset, cred gateway.Credential) ([]telemetry.Sample, error) {
	d, err := c.Device(ctx, a.Connection, cred, DeviceOptions{Interfaces: true, Perf: true})
	if err != nil {
		return nil, err
	}
	now := c.o.Now().UTC()
	out := []telemetry.Sample{{TenantID: a.TenantID, AssetID: a.ID, Metric: "net_device_uptime_seconds", Value: d.System.Uptime.Seconds(), At: now}}
	add := func(metric string, lbl map[string]string, v float64) {
		l := make(map[string]string, len(lbl))
		for k, x := range lbl {
			l[k] = x
		}
		out = append(out, telemetry.Sample{TenantID: a.TenantID, AssetID: a.ID, Metric: metric, Labels: l, Value: v, At: now})
	}
	b := func(v bool) float64 {
		if v {
			return 1
		}
		return 0
	}
	for n, i := range d.Interfaces {
		if n >= maxPolledInterfaces {
			break
		}
		lbl := map[string]string{"interface": common.Truncate(i.Label(), 64), "if_index": strconv.Itoa(i.Index)}
		add("net_interface_oper_up", lbl, b(i.Oper == "up"))
		add("net_interface_admin_up", lbl, b(i.Admin == "up"))
		if i.Admin != "up" {
			continue // счётчики выключенных портов не нужны
		}
		add("net_interface_speed_mbps", lbl, float64(i.SpeedMbps))
		add("net_interface_in_octets_total", lbl, float64(i.InOctets))
		add("net_interface_out_octets_total", lbl, float64(i.OutOctets))
		add("net_interface_in_errors_total", lbl, float64(i.InErrors))
		add("net_interface_out_errors_total", lbl, float64(i.OutErrors))
		add("net_interface_in_discards_total", lbl, float64(i.InDiscards))
		add("net_interface_out_discards_total", lbl, float64(i.OutDiscards))
	}
	for _, l := range d.CPU {
		add("net_cpu_usage_percent", map[string]string{"entity": l.Entity}, float64(l.Value))
	}
	for _, l := range d.Memory {
		add("net_memory_used_percent", map[string]string{"entity": l.Entity}, float64(l.Value))
	}
	return out, nil
}
