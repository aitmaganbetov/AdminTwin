// Package snmp — read-only коннектор SNMPv3 (USM authPriv, UDP/161) для сетевого оборудования
// (Huawei и других вендоров): стандартные MIB — SNMPv2-MIB system, IF-MIB ifTable/ifXTable, ENTITY-MIB;
// у Huawei дополнительно загрузка CPU и памяти (HUAWEI-ENTITY-EXTENT-MIB). Discovery, проверка связи
// мастера и метрики интерфейсов для телеметрии.
//
// Только чтение: клиент умеет исключительно GET, GETNEXT и GETBULK (обход); методов SET в коде нет.
// Только SNMPv3 USM authPriv: SNMPv1/v2c (community) и уровни noAuth/authNoPriv не поддерживаются.
// Пароли USM берутся из Vault (read-only профиль) и не журналируются; ошибки не содержат секретов.
package snmp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"

	"github.com/aitmaganbetov/admintwin/connectors/internal/common"
	"github.com/aitmaganbetov/admintwin/services/discovery"
	gateway "github.com/aitmaganbetov/admintwin/services/execution-gateway"
	"github.com/aitmaganbetov/admintwin/services/inventory"
)

// Method — значение inventory.Connection.Method.
const Method = "snmpv3"

// DefaultPort — UDP-порт агента SNMP.
const DefaultPort = 161

const (
	maxInterfaces  = 1000 // строк ifTable на устройство
	maxEntities    = 2000 // строк entPhysicalTable при поиске шасси
	maxPerfEntries = 64   // плат с hwEntityCpuUsage/hwEntityMemUsage
	maxAliasWarn   = 20
)

// OID стандартных MIB (только чтение).
const (
	oidSysDescr    = ".1.3.6.1.2.1.1.1.0"
	oidSysObjectID = ".1.3.6.1.2.1.1.2.0"
	oidSysUpTime   = ".1.3.6.1.2.1.1.3.0"
	oidSysContact  = ".1.3.6.1.2.1.1.4.0"
	oidSysName     = ".1.3.6.1.2.1.1.5.0"
	oidSysLocation = ".1.3.6.1.2.1.1.6.0"
	oidSysServices = ".1.3.6.1.2.1.1.7.0"

	oidIfDescr       = ".1.3.6.1.2.1.2.2.1.2"
	oidIfType        = ".1.3.6.1.2.1.2.2.1.3"
	oidIfSpeed       = ".1.3.6.1.2.1.2.2.1.5"
	oidIfAdminStatus = ".1.3.6.1.2.1.2.2.1.7"
	oidIfOperStatus  = ".1.3.6.1.2.1.2.2.1.8"
	oidIfInOctets    = ".1.3.6.1.2.1.2.2.1.10"
	oidIfInDiscards  = ".1.3.6.1.2.1.2.2.1.13"
	oidIfInErrors    = ".1.3.6.1.2.1.2.2.1.14"
	oidIfOutOctets   = ".1.3.6.1.2.1.2.2.1.16"
	oidIfOutDiscards = ".1.3.6.1.2.1.2.2.1.19"
	oidIfOutErrors   = ".1.3.6.1.2.1.2.2.1.20"
	oidIfName        = ".1.3.6.1.2.1.31.1.1.1.1"
	oidIfHCInOctets  = ".1.3.6.1.2.1.31.1.1.1.6"
	oidIfHCOutOctets = ".1.3.6.1.2.1.31.1.1.1.10"
	oidIfHighSpeed   = ".1.3.6.1.2.1.31.1.1.1.15"
	oidIfAlias       = ".1.3.6.1.2.1.31.1.1.1.18"

	oidEntPhysical = ".1.3.6.1.2.1.47.1.1.1.1" // .<column>.<entPhysicalIndex>
	oidEntClass    = oidEntPhysical + ".5"

	// HUAWEI-ENTITY-EXTENT-MIB::hwEntityStateTable.
	oidHwCPU = ".1.3.6.1.4.1.2011.5.25.31.1.1.1.1.5"
	oidHwMem = ".1.3.6.1.4.1.2011.5.25.31.1.1.1.1.7"
)

// Протоколы USM профиля snmpv3_usm (services/infra.SNMPAuthProtocols / SNMPPrivProtocols).
var (
	authProtocols = map[string]gosnmp.SnmpV3AuthProtocol{"SHA": gosnmp.SHA, "SHA-256": gosnmp.SHA256, "SHA-384": gosnmp.SHA384, "SHA-512": gosnmp.SHA512}
	privProtocols = map[string]gosnmp.SnmpV3PrivProtocol{"AES-128": gosnmp.AES, "AES": gosnmp.AES, "AES-192": gosnmp.AES192,
		"AES-256": gosnmp.AES256, "AES-192-C": gosnmp.AES192C, "AES-256-C": gosnmp.AES256C}
)

// Ошибки проверки связи — понятные администратору, без секретов. Класс (discovery.ConnError) задан явно.
var (
	ErrAuth           = errors.New("snmpv3: agent rejected the credentials: unknown user name, or wrong authentication password or protocol")
	ErrUnknownUser    = errors.New("snmpv3: unknown user name on the agent")
	ErrDecryption     = errors.New("snmpv3: agent could not decrypt the request: wrong privacy password or privacy protocol")
	ErrSecurityLevel  = errors.New("snmpv3: agent does not allow authPriv for this user (check the user's security level on the device)")
	ErrTimeout        = errors.New("snmpv3: no response from the agent (timeout): check UDP port reachability, the device's SNMP ACL for the AdminTwin address and that SNMPv3 is enabled; some agents silently drop requests with wrong credentials")
	ErrTimeWindow     = errors.New("snmpv3: request is outside the agent's time window (snmpEngineBoots/Time)")
	ErrNotInView      = errors.New("snmpv3: the system group is not readable: grant the user a read-only view including system, interfaces, ifMIB and entityMIB")
	ErrNotPermitted   = errors.New("snmpv3: access denied by the agent (authorizationError/noAccess): check the user's read view")
	errLimit          = errors.New("walk limit reached")
	hostRe            = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,252})$`)
	defaultAuthName   = "SHA-256"
	defaultPrivName   = "AES-128"
	errMissingSecrets = errors.New("snmpv3: authentication and privacy passwords are not configured in vault")
)

// Options — параметры коннектора.
type Options struct {
	Logger *slog.Logger
	// Timeout — ожидание ответа на один запрос (3 с); Retries — повторы (1). Итоговое время ограничено контекстом.
	Timeout time.Duration
	Retries int
	// MaxRepetitions — max-repetitions для GETBULK (20).
	MaxRepetitions uint32
	Now            func() time.Time
}

// Connector — SNMPv3 (gosnmp).
type Connector struct{ o Options }

// New создаёт коннектор.
func New(o Options) *Connector {
	if o.Timeout <= 0 {
		o.Timeout = 3 * time.Second
	}
	if o.Timeout > 30*time.Second {
		o.Timeout = 30 * time.Second
	}
	if o.Retries < 0 || o.Retries > 3 {
		o.Retries = 1
	}
	if o.MaxRepetitions == 0 || o.MaxRepetitions > 50 {
		o.MaxRepetitions = 20
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	o.Logger = common.Logger(o.Logger)
	return &Connector{o: o}
}

// client — сеанс к одному агенту. Только GET/GETNEXT/GETBULK.
type client struct {
	g *gosnmp.GoSNMP
}

func connErr(class string, err error) error { return &discovery.ConnError{Class: class, Err: err} }

func (c *Connector) dial(ctx context.Context, conn *inventory.Connection, cred gateway.Credential) (*client, error) {
	if conn == nil || conn.Address == "" {
		return nil, errors.New("snmpv3: asset has no connection address")
	}
	host := conn.Address
	if net.ParseIP(host) == nil && !hostRe.MatchString(host) {
		return nil, errors.New("snmpv3: address must be a host name or IP")
	}
	if cred.Username == "" {
		return nil, connErr(inventory.ConnAuth, errors.New("snmpv3: credential has no username"))
	}
	if cred.AuthPassword == "" || cred.PrivPassword == "" {
		return nil, connErr(inventory.ConnAuth, errMissingSecrets)
	}
	an, pn := cred.AuthProtocol, cred.PrivProtocol
	if an == "" {
		an = defaultAuthName
	}
	if pn == "" {
		pn = defaultPrivName
	}
	ap, ok := authProtocols[an]
	if !ok {
		return nil, fmt.Errorf("snmpv3: unsupported authentication protocol %q", common.Truncate(an, 16))
	}
	pp, ok := privProtocols[pn]
	if !ok {
		return nil, fmt.Errorf("snmpv3: unsupported privacy protocol %q", common.Truncate(pn, 16))
	}
	port := conn.Port
	if port == 0 {
		port = DefaultPort
	}
	if port < 1 || port > 65535 {
		return nil, errors.New("snmpv3: invalid port")
	}
	g := &gosnmp.GoSNMP{
		Target: host, Port: uint16(port), Transport: "udp", Version: gosnmp.Version3, Context: ctx,
		Timeout: c.o.Timeout, Retries: c.o.Retries, MaxRepetitions: c.o.MaxRepetitions, MaxOids: 32,
		SecurityModel: gosnmp.UserSecurityModel, MsgFlags: gosnmp.AuthPriv, ContextName: cred.ContextName,
		SecurityParameters: &gosnmp.UsmSecurityParameters{UserName: cred.Username,
			AuthenticationProtocol: ap, AuthenticationPassphrase: cred.AuthPassword,
			PrivacyProtocol: pp, PrivacyPassphrase: cred.PrivPassword},
	}
	if err := g.Connect(); err != nil {
		return nil, fmt.Errorf("snmpv3: connect failed: %v", err)
	}
	return &client{g: g}, nil
}

func (cl *client) close() {
	if cl.g.Conn != nil {
		_ = cl.g.Conn.Close()
	}
}

// mapErr — ошибки gosnmp → понятные классы проверки связи (аутентификация, сеть, права).
func mapErr(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	m := err.Error()
	switch {
	case errors.Is(err, gosnmp.ErrUnknownUsername):
		return connErr(inventory.ConnAuth, ErrUnknownUser)
	case errors.Is(err, gosnmp.ErrWrongDigest), strings.Contains(m, "not authentic"):
		// Отчёт агента об ошибке аутентификации не подписан (у агента нет верного ключа): клиент
		// видит неаутентичный ответ. Неизвестный пользователь выглядит так же.
		return connErr(inventory.ConnAuth, ErrAuth)
	case errors.Is(err, gosnmp.ErrDecryption):
		return connErr(inventory.ConnAuth, ErrDecryption)
	case errors.Is(err, gosnmp.ErrUnknownSecurityLevel):
		return connErr(inventory.ConnAuth, ErrSecurityLevel)
	case errors.Is(err, gosnmp.ErrNotInTimeWindow):
		return connErr(inventory.ConnError, ErrTimeWindow)
	case errors.Is(err, gosnmp.ErrMaxRetriesExceeded), errors.Is(err, context.DeadlineExceeded),
		strings.Contains(m, "timeout"), ctx.Err() != nil:
		return connErr(inventory.ConnNetwork, ErrTimeout)
	}
	var ne net.Error
	if errors.As(err, &ne) || strings.Contains(m, "refused") {
		return connErr(inventory.ConnNetwork, fmt.Errorf("snmpv3: request failed: %v", err))
	}
	return fmt.Errorf("snmpv3: request failed: %v", common.Truncate(m, 200))
}

// get — GET; ошибка PDU (error-status) — отказ.
func (cl *client) get(oids ...string) (map[string]gosnmp.SnmpPDU, error) {
	res, err := cl.g.Get(oids)
	if err != nil {
		return nil, mapErr(cl.g.Context, err)
	}
	if res.Error != gosnmp.NoError {
		if res.Error == gosnmp.AuthorizationError || res.Error == gosnmp.NoAccess {
			return nil, connErr(inventory.ConnPermission, ErrNotPermitted)
		}
		return nil, fmt.Errorf("snmpv3: agent returned %s", res.Error)
	}
	out := make(map[string]gosnmp.SnmpPDU, len(res.Variables))
	for _, v := range res.Variables {
		switch v.Type {
		case gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView, gosnmp.Null:
			continue
		}
		out[v.Name] = v
	}
	return out, nil
}

// walk — обход столбца (GETBULK) с ограничением числа строк: fn получает индекс строки (суффикс OID).
func (cl *client) walk(root string, limit int, fn func(idx string, v gosnmp.SnmpPDU)) error {
	n := 0
	err := cl.g.BulkWalk(root, func(v gosnmp.SnmpPDU) error {
		if !strings.HasPrefix(v.Name, root+".") {
			return nil
		}
		switch v.Type {
		case gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView:
			return nil
		}
		if n >= limit {
			return errLimit
		}
		n++
		fn(strings.TrimPrefix(v.Name, root+"."), v)
		return nil
	})
	if errors.Is(err, errLimit) {
		return nil
	}
	return mapErr(cl.g.Context, err)
}

// --- данные устройства ---

// System — группа system (SNMPv2-MIB) и вендор по sysObjectID.
type System struct {
	Descr, ObjectID, Name, Contact, Location string
	Uptime                                   time.Duration
	Services                                 int
	Enterprise                               int
	Vendor                                   string
}

// Interface — строка ifTable/ifXTable.
type Interface struct {
	Index              int
	Name, Descr, Alias string
	Type               int    // IANAifType
	Admin, Oper        string // up | down | testing | unknown | dormant | notPresent | lowerLayerDown
	SpeedMbps          uint64
	// InOctets/OutOctets — ifHCIn/OutOctets (HC = true) или 32-битные ifIn/OutOctets.
	InOctets, OutOctets     uint64
	HC                      bool
	InErrors, OutErrors     uint64
	InDiscards, OutDiscards uint64
}

// ifRow — строка при сборке: столбцы ifTable и ifXTable приходят отдельными обходами.
type ifRow struct {
	Interface
	speedBits, highSpeed   uint64
	hasSpeed, hasHighSpeed bool
	in32, out32            uint64
	has32, hasHC           bool
}

// Label — имя интерфейса для отображения: ifName, иначе ifDescr, иначе индекс.
func (i Interface) Label() string {
	switch {
	case i.Name != "":
		return i.Name
	case i.Descr != "":
		return i.Descr
	}
	return "ifIndex " + strconv.Itoa(i.Index)
}

// Entity — шасси из ENTITY-MIB (entPhysicalClass = chassis).
type Entity struct {
	Name, Descr, Model, Serial, Hardware, Firmware, Software, Manufacturer string
}

// Load — загрузка CPU или памяти платы (HUAWEI-ENTITY-EXTENT-MIB), %.
type Load struct {
	Entity string // entPhysicalIndex
	Value  int
}

// Device — сведения об устройстве.
type Device struct {
	System     System
	Interfaces []Interface
	Chassis    *Entity
	CPU        []Load
	Memory     []Load
	Warnings   []string
}

// vendors — номера предприятий IANA (sysObjectID .1.3.6.1.4.1.<n>).
var vendors = map[int]string{
	2011: "Huawei", 9: "Cisco", 12356: "Fortinet", 2636: "Juniper", 25506: "H3C", 14988: "MikroTik",
	11: "HPE", 47196: "HPE Aruba", 14823: "Aruba", 30065: "Arista", 6527: "Nokia", 6486: "Alcatel-Lucent",
	1991: "Brocade", 674: "Dell", 6027: "Dell (Force10)", 3902: "ZTE", 171: "D-Link", 4526: "Netgear",
	8072: "Net-SNMP", 25461: "Palo Alto Networks", 2620: "Check Point", 3375: "F5", 12325: "pfSense/FreeBSD",
	56813: "Eltex", 35265: "Eltex", 41112: "Ubiquiti", 4413: "Broadcom", 8741: "SonicWall", 37072: "Qtech", 27975: "Qtech",
}

// enterprise — номер предприятия из sysObjectID.
func enterprise(oid string) int {
	const p = ".1.3.6.1.4.1."
	s := "." + strings.TrimPrefix(oid, ".")
	if !strings.HasPrefix(s, p) {
		return 0
	}
	s = strings.TrimPrefix(s, p)
	if i := strings.IndexByte(s, '.'); i >= 0 {
		s = s[:i]
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// Vendor — производитель по номеру предприятия (пусто — неизвестен).
func Vendor(sysObjectID string) string { return vendors[enterprise(sysObjectID)] }

// sanitize — данные устройства недоверенные (§18.6): переводы строк — пробелы, без управляющих символов.
func sanitize(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f:
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	return strings.Join(strings.Fields(s), " ")
}

func text(v gosnmp.SnmpPDU) string {
	switch x := v.Value.(type) {
	case []byte:
		if !utf8.Valid(x) {
			return sanitize(strings.ToValidUTF8(string(x), "?"))
		}
		return sanitize(string(x))
	case string:
		return sanitize(x)
	}
	return ""
}

func num(v gosnmp.SnmpPDU) (uint64, bool) {
	switch v.Value.(type) {
	case nil, []byte, string:
		return 0, false
	}
	b := gosnmp.ToBigInt(v.Value)
	if b == nil || b.Sign() < 0 || !b.IsUint64() {
		return 0, false
	}
	return b.Uint64(), true
}

func status(n uint64) string {
	switch n {
	case 1:
		return "up"
	case 2:
		return "down"
	case 3:
		return "testing"
	case 4:
		return "unknown"
	case 5:
		return "dormant"
	case 6:
		return "notPresent"
	case 7:
		return "lowerLayerDown"
	}
	return "unknown"
}

// system — проверка связи: sysDescr, sysObjectID, sysName (и остальная группа system) одним GET.
func (cl *client) system() (System, error) {
	vs, err := cl.get(oidSysDescr, oidSysObjectID, oidSysUpTime, oidSysContact, oidSysName, oidSysLocation, oidSysServices)
	if err != nil {
		return System{}, err
	}
	if _, ok := vs[oidSysDescr]; !ok {
		if _, ok := vs[oidSysObjectID]; !ok {
			return System{}, connErr(inventory.ConnPermission, ErrNotInView)
		}
	}
	s := System{Descr: common.Truncate(text(vs[oidSysDescr]), 512), Name: common.Truncate(text(vs[oidSysName]), 128),
		Contact: common.Truncate(text(vs[oidSysContact]), 128), Location: common.Truncate(text(vs[oidSysLocation]), 128)}
	if v, ok := vs[oidSysObjectID]; ok {
		if o, ok := v.Value.(string); ok && len(o) <= 256 {
			s.ObjectID = "." + strings.TrimPrefix(sanitize(o), ".")
		}
	}
	if n, ok := num(vs[oidSysUpTime]); ok {
		s.Uptime = time.Duration(n) * 10 * time.Millisecond
	}
	if n, ok := num(vs[oidSysServices]); ok && n < 128 {
		s.Services = int(n)
	}
	s.Enterprise = enterprise(s.ObjectID)
	s.Vendor = vendors[s.Enterprise]
	return s, nil
}

// interfaces — ifTable/ifXTable по столбцам (у каждого столбца — свой обход GETBULK).
func (cl *client) interfaces() ([]Interface, error) {
	rows := map[int]*ifRow{}
	row := func(idx string) *ifRow {
		n, err := strconv.Atoi(idx)
		if err != nil || n <= 0 {
			return nil
		}
		r := rows[n]
		if r == nil {
			if len(rows) >= maxInterfaces {
				return nil
			}
			r = &ifRow{Interface: Interface{Index: n}}
			rows[n] = r
		}
		return r
	}
	type col struct {
		oid string
		set func(r *ifRow, v gosnmp.SnmpPDU)
	}
	setNum := func(f func(r *ifRow, n uint64)) func(r *ifRow, v gosnmp.SnmpPDU) {
		return func(r *ifRow, v gosnmp.SnmpPDU) {
			if n, ok := num(v); ok {
				f(r, n)
			}
		}
	}
	cols := []col{
		{oidIfDescr, func(r *ifRow, v gosnmp.SnmpPDU) { r.Descr = common.Truncate(text(v), 128) }},
		{oidIfType, setNum(func(r *ifRow, n uint64) { r.Type = int(min(n, 1<<16)) })},
		{oidIfSpeed, setNum(func(r *ifRow, n uint64) { r.speedBits, r.hasSpeed = n, true })},
		{oidIfAdminStatus, setNum(func(r *ifRow, n uint64) { r.Admin = status(n) })},
		{oidIfOperStatus, setNum(func(r *ifRow, n uint64) { r.Oper = status(n) })},
		{oidIfInOctets, setNum(func(r *ifRow, n uint64) { r.in32, r.has32 = n, true })},
		{oidIfOutOctets, setNum(func(r *ifRow, n uint64) { r.out32 = n })},
		{oidIfInErrors, setNum(func(r *ifRow, n uint64) { r.InErrors = n })},
		{oidIfOutErrors, setNum(func(r *ifRow, n uint64) { r.OutErrors = n })},
		{oidIfInDiscards, setNum(func(r *ifRow, n uint64) { r.InDiscards = n })},
		{oidIfOutDiscards, setNum(func(r *ifRow, n uint64) { r.OutDiscards = n })},
		{oidIfName, func(r *ifRow, v gosnmp.SnmpPDU) { r.Name = common.Truncate(text(v), 128) }},
		{oidIfAlias, func(r *ifRow, v gosnmp.SnmpPDU) { r.Alias = common.Truncate(text(v), 128) }},
		{oidIfHighSpeed, setNum(func(r *ifRow, n uint64) { r.highSpeed, r.hasHighSpeed = n, true })},
		{oidIfHCInOctets, setNum(func(r *ifRow, n uint64) { r.InOctets, r.hasHC = n, true })},
		{oidIfHCOutOctets, setNum(func(r *ifRow, n uint64) { r.OutOctets = n })},
	}
	for i, c := range cols {
		err := cl.walk(c.oid, maxInterfaces, func(idx string, v gosnmp.SnmpPDU) {
			if r := row(idx); r != nil {
				c.set(r, v)
			}
		})
		if err != nil {
			if i == 0 {
				return nil, err // ifTable недоступна целиком
			}
			var ce *discovery.ConnError
			if errors.As(err, &ce) && ce.Class == inventory.ConnNetwork {
				return nil, err
			}
			// ifXTable может отсутствовать у старых агентов: остаёмся с ifTable.
		}
	}
	out := make([]Interface, 0, len(rows))
	for _, r := range rows {
		switch {
		case r.hasHighSpeed && r.highSpeed > 0:
			r.SpeedMbps = r.highSpeed
		case r.hasSpeed:
			r.SpeedMbps = r.speedBits / 1_000_000
		}
		if r.hasHC {
			r.HC = true
		} else if r.has32 {
			r.InOctets, r.OutOctets = r.in32, r.out32
		}
		if r.Admin == "" {
			r.Admin = "unknown"
		}
		if r.Oper == "" {
			r.Oper = "unknown"
		}
		out = append(out, r.Interface)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out, nil
}

// chassis — первое шасси ENTITY-MIB (entPhysicalClass = 3); nil — MIB не поддерживается или не в view.
func (cl *client) chassis() *Entity {
	idx := ""
	_ = cl.walk(oidEntClass, maxEntities, func(i string, v gosnmp.SnmpPDU) {
		if n, ok := num(v); ok && n == 3 && idx == "" {
			idx = i
		}
	})
	if idx == "" {
		return nil
	}
	c := func(col int) string { return oidEntPhysical + "." + strconv.Itoa(col) + "." + idx }
	vs, err := cl.get(c(2), c(7), c(8), c(9), c(10), c(11), c(12), c(13))
	if err != nil {
		return nil
	}
	t := func(col int) string { return common.Truncate(text(vs[c(col)]), 64) }
	return &Entity{Descr: t(2), Name: t(7), Hardware: t(8), Firmware: t(9), Software: t(10), Serial: t(11), Manufacturer: t(12), Model: t(13)}
}

// huaweiLoad — hwEntityCpuUsage / hwEntityMemUsage плат (ненулевые значения).
func (cl *client) huaweiLoad(root string) []Load {
	var out []Load
	_ = cl.walk(root, maxPerfEntries, func(idx string, v gosnmp.SnmpPDU) {
		if n, ok := num(v); ok && n > 0 && n <= 100 {
			out = append(out, Load{Entity: idx, Value: int(n)})
		}
	})
	return out
}

// DeviceOptions — что собирать помимо группы system.
type DeviceOptions struct {
	Interfaces bool
	Entity     bool
	Perf       bool // загрузка CPU и памяти (Huawei)
}

// Device — сведения об устройстве (только чтение).
func (c *Connector) Device(ctx context.Context, conn *inventory.Connection, cred gateway.Credential, o DeviceOptions) (*Device, error) {
	cl, err := c.dial(ctx, conn, cred)
	if err != nil {
		return nil, err
	}
	defer cl.close()
	sys, err := cl.system()
	if err != nil {
		return nil, err
	}
	d := &Device{System: sys}
	if o.Interfaces {
		ifs, err := cl.interfaces()
		if err != nil {
			var ce *discovery.ConnError
			if errors.As(err, &ce) && ce.Class == inventory.ConnNetwork {
				return nil, err
			}
			d.Warnings = append(d.Warnings, "interfaces (IF-MIB) are not readable with this SNMP view")
		}
		d.Interfaces = ifs
	}
	if o.Entity {
		d.Chassis = cl.chassis()
	}
	if o.Perf && sys.Enterprise == 2011 {
		d.CPU, d.Memory = cl.huaweiLoad(oidHwCPU), cl.huaweiLoad(oidHwMem)
	}
	return d, nil
}
