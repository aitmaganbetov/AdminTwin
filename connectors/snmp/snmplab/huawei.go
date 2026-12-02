package snmplab

import (
	"strconv"

	"github.com/gosnmp/gosnmp"
)

// Port — порт эмулируемого интерфейса.
type Port struct {
	Index       int
	Name        string // ifName / ifDescr
	Alias       string
	Type        int // IANAifType: 6 ethernetCsmacd, 24 softwareLoopback, 136 l3ipvlan
	Admin, Oper int // 1 up, 2 down
	SpeedMbps   uint64
	InOctets    uint64
	OutOctets   uint64
	InErrors    uint32
	OutErrors   uint32
}

// Switch — параметры Huawei-подобного коммутатора.
type Switch struct {
	SysName     string
	SysDescr    string
	SysObjectID string // .1.3.6.1.4.1.2011... — Huawei
	Location    string
	Contact     string
	Model       string
	Serial      string
	Software    string
	Ports       []Port
	CPU, Memory int // hwEntityCpuUsage / hwEntityMemUsage платы MPU, %
}

// Индексы ENTITY-MIB (как у коммутаторов Huawei серии S).
const (
	chassisIndex = 16777216
	mpuIndex     = 16842753
)

// HuaweiS5735 — коммутатор доступа Huawei S5735 (VRP V200R021) с пятью портами, VLAN-интерфейсом и loopback.
func HuaweiS5735() Switch {
	return Switch{
		SysName: "sw-core-01",
		SysDescr: "Huawei Versatile Routing Platform Software\r\nVRP (R) software, Version 5.170 (S5735 V200R021C10SPC100)\r\n" +
			"Copyright (C) 2000-2021 HUAWEI TECH Co., Ltd.\r\nHUAWEI S5735-L48T4X-A1 Routing Switch",
		SysObjectID: ".1.3.6.1.4.1.2011.2.23.580",
		Location:    "DC1, row 3, rack 12",
		Contact:     "noc@example.org",
		Model:       "S5735-L48T4X-A1",
		Serial:      "2102353AMN10K1000123",
		Software:    "V200R021C10SPC100",
		CPU:         23,
		Memory:      61,
		Ports: []Port{
			{Index: 1, Name: "InLoopBack0", Type: 24, Admin: 1, Oper: 1},
			{Index: 5, Name: "GigabitEthernet0/0/1", Alias: "uplink to fw-edge-01", Type: 6, Admin: 1, Oper: 1, SpeedMbps: 1000, InOctets: 9876543210, OutOctets: 1234567890, InErrors: 3},
			{Index: 6, Name: "GigabitEthernet0/0/2", Alias: "srv-db-01", Type: 6, Admin: 1, Oper: 1, SpeedMbps: 1000, InOctets: 5550001, OutOctets: 7770002},
			{Index: 7, Name: "GigabitEthernet0/0/3", Alias: "srv-backup-01", Type: 6, Admin: 1, Oper: 2, SpeedMbps: 1000},
			{Index: 8, Name: "GigabitEthernet0/0/4", Type: 6, Admin: 2, Oper: 2, SpeedMbps: 1000},
			{Index: 52, Name: "XGigabitEthernet0/0/1", Alias: "to sw-dist-01", Type: 6, Admin: 1, Oper: 1, SpeedMbps: 10000, InOctets: 1 << 40, OutOctets: 1 << 39, OutErrors: 1},
			{Index: 60, Name: "Vlanif10", Type: 136, Admin: 1, Oper: 1, SpeedMbps: 1000},
		},
	}
}

func oid(base string, idx int) string { return base + "." + strconv.Itoa(idx) }

// Vars — объекты MIB коммутатора: SNMPv2-MIB system, IF-MIB ifTable/ifXTable, ENTITY-MIB,
// HUAWEI-ENTITY-EXTENT-MIB (загрузка CPU и памяти).
func (s Switch) Vars() []Var {
	str := func(o, v string) Var { return Var{OID: o, Type: gosnmp.OctetString, Value: v} }
	in := func(o string, v int) Var { return Var{OID: o, Type: gosnmp.Integer, Value: v} }
	g32 := func(o string, v uint32) Var { return Var{OID: o, Type: gosnmp.Gauge32, Value: v} }
	c32 := func(o string, v uint32) Var { return Var{OID: o, Type: gosnmp.Counter32, Value: v} }
	c64 := func(o string, v uint64) Var { return Var{OID: o, Type: gosnmp.Counter64, Value: v} }
	vs := []Var{
		str(".1.3.6.1.2.1.1.1.0", s.SysDescr),
		{OID: ".1.3.6.1.2.1.1.2.0", Type: gosnmp.ObjectIdentifier, Value: s.SysObjectID},
		{OID: ".1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(123456789)},
		str(".1.3.6.1.2.1.1.4.0", s.Contact),
		str(".1.3.6.1.2.1.1.5.0", s.SysName),
		str(".1.3.6.1.2.1.1.6.0", s.Location),
		in(".1.3.6.1.2.1.1.7.0", 78),
		in(".1.3.6.1.2.1.2.1.0", len(s.Ports)),
	}
	for _, p := range s.Ports {
		speed := p.SpeedMbps * 1_000_000
		if speed > 4294967295 {
			speed = 4294967295
		}
		vs = append(vs,
			in(oid(".1.3.6.1.2.1.2.2.1.1", p.Index), p.Index),
			str(oid(".1.3.6.1.2.1.2.2.1.2", p.Index), p.Name),
			in(oid(".1.3.6.1.2.1.2.2.1.3", p.Index), p.Type),
			g32(oid(".1.3.6.1.2.1.2.2.1.5", p.Index), uint32(speed)),
			in(oid(".1.3.6.1.2.1.2.2.1.7", p.Index), p.Admin),
			in(oid(".1.3.6.1.2.1.2.2.1.8", p.Index), p.Oper),
			c32(oid(".1.3.6.1.2.1.2.2.1.10", p.Index), uint32(p.InOctets)),
			c32(oid(".1.3.6.1.2.1.2.2.1.13", p.Index), 0),
			c32(oid(".1.3.6.1.2.1.2.2.1.14", p.Index), p.InErrors),
			c32(oid(".1.3.6.1.2.1.2.2.1.16", p.Index), uint32(p.OutOctets)),
			c32(oid(".1.3.6.1.2.1.2.2.1.19", p.Index), 0),
			c32(oid(".1.3.6.1.2.1.2.2.1.20", p.Index), p.OutErrors),
			str(oid(".1.3.6.1.2.1.31.1.1.1.1", p.Index), p.Name),
			c64(oid(".1.3.6.1.2.1.31.1.1.1.6", p.Index), p.InOctets),
			c64(oid(".1.3.6.1.2.1.31.1.1.1.10", p.Index), p.OutOctets),
			g32(oid(".1.3.6.1.2.1.31.1.1.1.15", p.Index), uint32(p.SpeedMbps)),
			str(oid(".1.3.6.1.2.1.31.1.1.1.18", p.Index), p.Alias),
		)
	}
	ent := ".1.3.6.1.2.1.47.1.1.1.1"
	vs = append(vs,
		str(oid(ent+".2", chassisIndex), "HUAWEI "+s.Model),
		in(oid(ent+".5", chassisIndex), 3), // chassis
		str(oid(ent+".7", chassisIndex), s.Model),
		str(oid(ent+".8", chassisIndex), "VER.A"),
		str(oid(ent+".9", chassisIndex), ""),
		str(oid(ent+".10", chassisIndex), s.Software),
		str(oid(ent+".11", chassisIndex), s.Serial),
		str(oid(ent+".12", chassisIndex), "Huawei"),
		str(oid(ent+".13", chassisIndex), s.Model),
		str(oid(ent+".2", mpuIndex), "MPU Board"),
		in(oid(ent+".5", mpuIndex), 9), // module
		str(oid(ent+".7", mpuIndex), "MPU Board 0"),
		// HUAWEI-ENTITY-EXTENT-MIB::hwEntityCpuUsage / hwEntityMemUsage: у шасси 0, у платы MPU — загрузка.
		in(oid(".1.3.6.1.4.1.2011.5.25.31.1.1.1.1.5", chassisIndex), 0),
		in(oid(".1.3.6.1.4.1.2011.5.25.31.1.1.1.1.5", mpuIndex), s.CPU),
		in(oid(".1.3.6.1.4.1.2011.5.25.31.1.1.1.1.7", chassisIndex), 0),
		in(oid(".1.3.6.1.4.1.2011.5.25.31.1.1.1.1.7", mpuIndex), s.Memory),
	)
	return vs
}
