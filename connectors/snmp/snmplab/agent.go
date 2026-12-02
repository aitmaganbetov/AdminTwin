// Package snmplab — эмулятор агента SNMPv3 для тестов и лабораторного стенда (cmd/admintwin-lab).
//
// Настоящий протокол поверх UDP: обнаружение engine ID (RFC 3414 §4), USM authPriv (HMAC-SHA/SHA-2,
// AES-CFB), отчёты usmStats* при неизвестном пользователе, неверном дайджесте, ошибке расшифровки и
// недостаточном уровне безопасности. Кодирование и криптография — библиотеки gosnmp (та же, что у
// коннектора), но пакеты разбираются и собираются на стороне агента: ключи локализуются engine ID
// агента, ответы шифруются и подписываются ключами пользователя агента.
//
// Только чтение: GET, GETNEXT и GETBULK; на SET агент отвечает noAccess и учитывает попытку
// (тесты проверяют, что коннектор SET не отправляет). SNMPv1/v2c и noAuth/authNoPriv не принимаются.
package snmplab

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gosnmp/gosnmp"
)

// USM-счётчики отчётов (RFC 3414 §5, SNMP-USER-BASED-SM-MIB).
const (
	oidUnsupportedSecLevels = ".1.3.6.1.6.3.15.1.1.1.0"
	oidUnknownUserNames     = ".1.3.6.1.6.3.15.1.1.3.0"
	oidUnknownEngineIDs     = ".1.3.6.1.6.3.15.1.1.4.0"
	oidWrongDigests         = ".1.3.6.1.6.3.15.1.1.5.0"
	oidDecryptionErrors     = ".1.3.6.1.6.3.15.1.1.6.0"
)

const (
	maxBulkRepetitions = 50
	maxResponseVars    = 400
	rxBufSize          = 65535
)

// User — пользователь USM агента (authPriv).
type User struct {
	Name         string
	AuthProtocol gosnmp.SnmpV3AuthProtocol
	AuthPassword string
	PrivProtocol gosnmp.SnmpV3PrivProtocol
	PrivPassword string
}

// Var — объект MIB агента.
type Var struct {
	OID   string // с ведущей точкой или без
	Type  gosnmp.Asn1BER
	Value any // OctetString — string/[]byte; ObjectIdentifier — string; Integer — int; Counter32/Gauge32/TimeTicks — uint32; Counter64 — uint64
}

// Device — состояние эмулируемого устройства.
type Device struct {
	// EngineID — snmpEngineID агента (5..32 байт); пусто — формат RFC 3411 по номеру предприятия 2011 и MAC.
	EngineID string
	Users    []User
	Vars     []Var
}

type entry struct {
	oid []uint32
	pdu gosnmp.SnmpPDU
}

// Agent — UDP-агент SNMPv3.
type Agent struct {
	engineID string
	boots    uint32
	start    time.Time
	users    map[string]*gosnmp.UsmSecurityParameters
	macLen   map[string]int

	mu   sync.RWMutex
	mib  []entry
	reqs map[string]int

	conn   *net.UDPConn
	silent atomic.Bool
	done   chan struct{}
}

// New создаёт агента.
func New(d Device) (*Agent, error) {
	eid := d.EngineID
	if eid == "" {
		eid = string([]byte{0x80, 0x00, 0x07, 0xdb, 0x03, 0x00, 0xe0, 0xfc, 0x12, 0x34, 0x56})
	}
	if len(eid) < 5 || len(eid) > 32 {
		return nil, errors.New("snmplab: engine id must be 5..32 octets")
	}
	a := &Agent{engineID: eid, boots: 1, start: time.Now(), users: map[string]*gosnmp.UsmSecurityParameters{},
		macLen: map[string]int{}, reqs: map[string]int{}}
	for _, u := range d.Users {
		if u.AuthProtocol <= gosnmp.NoAuth || u.PrivProtocol <= gosnmp.NoPriv {
			return nil, fmt.Errorf("snmplab: user %s must be authPriv", u.Name)
		}
		sp := &gosnmp.UsmSecurityParameters{AuthoritativeEngineID: eid, UserName: u.Name,
			AuthenticationProtocol: u.AuthProtocol, AuthenticationPassphrase: u.AuthPassword,
			PrivacyProtocol: u.PrivProtocol, PrivacyPassphrase: u.PrivPassword}
		if err := sp.InitSecurityKeys(); err != nil {
			return nil, fmt.Errorf("snmplab: user %s: %w", u.Name, err)
		}
		a.users[u.Name] = sp
		a.macLen[u.Name] = macLength(u.AuthProtocol)
	}
	for _, v := range d.Vars {
		if err := a.Put(v); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// macLength — длина msgAuthenticationParameters (RFC 3414, RFC 7860).
func macLength(p gosnmp.SnmpV3AuthProtocol) int {
	switch p {
	case gosnmp.MD5, gosnmp.SHA:
		return 12
	case gosnmp.SHA224:
		return 16
	case gosnmp.SHA256:
		return 24
	case gosnmp.SHA384:
		return 32
	case gosnmp.SHA512:
		return 48
	}
	return 0
}

func parseOID(s string) ([]uint32, error) {
	s = strings.TrimPrefix(s, ".")
	if s == "" {
		return nil, errors.New("empty oid")
	}
	parts := strings.Split(s, ".")
	out := make([]uint32, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("bad oid %q", s)
		}
		out[i] = uint32(n)
	}
	return out, nil
}

func cmpOID(a, b []uint32) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return len(a) - len(b)
}

// Put добавляет или заменяет объект MIB (например, растущие счётчики интерфейсов).
func (a *Agent) Put(v Var) error {
	o, err := parseOID(v.OID)
	if err != nil {
		return fmt.Errorf("snmplab: %w", err)
	}
	name := "." + strings.TrimPrefix(v.OID, ".")
	a.mu.Lock()
	defer a.mu.Unlock()
	i := sort.Search(len(a.mib), func(i int) bool { return cmpOID(a.mib[i].oid, o) >= 0 })
	e := entry{oid: o, pdu: gosnmp.SnmpPDU{Name: name, Type: v.Type, Value: v.Value}}
	if i < len(a.mib) && cmpOID(a.mib[i].oid, o) == 0 {
		a.mib[i] = e
		return nil
	}
	a.mib = append(a.mib, entry{})
	copy(a.mib[i+1:], a.mib[i:])
	a.mib[i] = e
	return nil
}

// Listen начинает обслуживание UDP-адреса (например, "127.0.0.1:0").
func (a *Agent) Listen(addr string) error {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	c, err := net.ListenUDP("udp", ua)
	if err != nil {
		return err
	}
	a.conn, a.done = c, make(chan struct{})
	go a.serve()
	return nil
}

// Addr — фактический адрес агента.
func (a *Agent) Addr() *net.UDPAddr { return a.conn.LocalAddr().(*net.UDPAddr) }

// Close останавливает агента.
func (a *Agent) Close() error {
	if a.conn == nil {
		return nil
	}
	err := a.conn.Close()
	<-a.done
	return err
}

// SetSilent — агент перестаёт отвечать (недоступность, фильтрация ACL).
func (a *Agent) SetSilent(v bool) { a.silent.Store(v) }

// Requests — число принятых аутентифицированных PDU по типам (GetRequest, GetNextRequest, GetBulkRequest,
// SetRequest ...) и отказов (report:<oid>).
func (a *Agent) Requests() map[string]int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make(map[string]int, len(a.reqs))
	for k, v := range a.reqs {
		out[k] = v
	}
	return out
}

func (a *Agent) count(k string) {
	a.mu.Lock()
	a.reqs[k]++
	a.mu.Unlock()
}

func (a *Agent) serve() {
	defer close(a.done)
	buf := make([]byte, rxBufSize)
	for {
		n, from, err := a.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if a.silent.Load() {
			continue
		}
		msg := append([]byte(nil), buf[:n]...)
		if out := a.handle(msg); out != nil {
			_, _ = a.conn.WriteToUDP(out, from)
		}
	}
}

func (a *Agent) engineTime() uint32 { return uint32(time.Since(a.start) / time.Second) }

// handle — один входящий пакет; nil — пакет отброшен.
func (a *Agent) handle(raw []byte) (out []byte) {
	defer func() {
		if recover() != nil {
			out = nil // повреждённый пакет не роняет агента
		}
	}()
	// Заголовок без ключей: версия, msgID, флаги, параметры USM (engine ID, пользователь, MAC).
	peek := &gosnmp.GoSNMP{Version: gosnmp.Version3, SecurityModel: gosnmp.UserSecurityModel, MsgFlags: gosnmp.NoAuthNoPriv,
		SecurityParameters: &gosnmp.UsmSecurityParameters{UserName: "peek"}}
	hdr, perr := peek.SnmpDecodePacket(append([]byte(nil), raw...))
	if hdr == nil || hdr.Version != gosnmp.Version3 || hdr.SecurityModel != gosnmp.UserSecurityModel {
		return nil // только SNMPv3 USM
	}
	hsp, ok := hdr.SecurityParameters.(*gosnmp.UsmSecurityParameters)
	if !ok || hsp == nil {
		return nil
	}
	if hsp.AuthoritativeEngineID != a.engineID {
		// Обнаружение engine ID (RFC 3414 §4): ответ — неаутентифицированный отчёт с параметрами агента.
		if perr != nil {
			return nil
		}
		return a.report(hdr.MsgID, hdr.RequestID, hsp.UserName, oidUnknownEngineIDs, nil)
	}
	user := a.users[hsp.UserName]
	switch {
	case user == nil:
		return a.report(hdr.MsgID, 0, hsp.UserName, oidUnknownUserNames, nil)
	case hdr.MsgFlags&gosnmp.AuthPriv != gosnmp.AuthPriv:
		return a.report(hdr.MsgID, 0, hsp.UserName, oidUnsupportedSecLevels, nil)
	case len(hsp.AuthenticationParameters) != a.macLen[hsp.UserName]:
		return a.report(hdr.MsgID, 0, hsp.UserName, oidWrongDigests, nil) // другой протокол аутентификации
	}
	full := &gosnmp.GoSNMP{Version: gosnmp.Version3, SecurityModel: gosnmp.UserSecurityModel, MsgFlags: gosnmp.AuthPriv,
		SecurityParameters: user.Copy()}
	req, err := full.UnmarshalTrap(append([]byte(nil), raw...), false)
	if err != nil {
		if strings.Contains(err.Error(), "not authentic") {
			return a.report(hdr.MsgID, 0, hsp.UserName, oidWrongDigests, nil)
		}
		// HMAC верен, но scopedPDU не расшифровывается: неверный пароль или протокол шифрования.
		return a.report(hdr.MsgID, 0, hsp.UserName, oidDecryptionErrors, user)
	}
	a.count(req.PDUType.String())
	resp := &gosnmp.SnmpPacket{PDUType: gosnmp.GetResponse, RequestID: req.RequestID, ContextName: req.ContextName}
	switch req.PDUType {
	case gosnmp.GetRequest:
		for _, v := range req.Variables {
			resp.Variables = append(resp.Variables, a.get(v.Name))
		}
	case gosnmp.GetNextRequest:
		for _, v := range req.Variables {
			resp.Variables = append(resp.Variables, a.next(v.Name))
		}
	case gosnmp.GetBulkRequest:
		resp.Variables = a.bulk(req.Variables, int(req.NonRepeaters), int(req.MaxRepetitions))
	case gosnmp.SetRequest:
		// Агент read-only: запись запрещена (коннектор SET не отправляет — это проверяют тесты).
		resp.Error, resp.ErrorIndex, resp.Variables = gosnmp.NoAccess, 1, req.Variables
	default:
		return nil
	}
	if len(resp.Variables) == 0 {
		resp.Variables = []gosnmp.SnmpPDU{}
	}
	return a.seal(hdr.MsgID, user, gosnmp.AuthPriv, resp)
}

func (a *Agent) lookup(name string, next bool) (gosnmp.SnmpPDU, bool) {
	o, err := parseOID(name)
	if err != nil {
		return gosnmp.SnmpPDU{}, false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	i := sort.Search(len(a.mib), func(i int) bool { return cmpOID(a.mib[i].oid, o) >= 0 })
	if !next {
		if i < len(a.mib) && cmpOID(a.mib[i].oid, o) == 0 {
			return a.mib[i].pdu, true
		}
		return gosnmp.SnmpPDU{}, false
	}
	if i < len(a.mib) && cmpOID(a.mib[i].oid, o) == 0 {
		i++
	}
	if i < len(a.mib) {
		return a.mib[i].pdu, true
	}
	return gosnmp.SnmpPDU{}, false
}

func (a *Agent) get(name string) gosnmp.SnmpPDU {
	if p, ok := a.lookup(name, false); ok {
		return p
	}
	return gosnmp.SnmpPDU{Name: name, Type: gosnmp.NoSuchObject}
}

func (a *Agent) next(name string) gosnmp.SnmpPDU {
	if p, ok := a.lookup(name, true); ok {
		return p
	}
	return gosnmp.SnmpPDU{Name: name, Type: gosnmp.EndOfMibView}
}

// bulk — GETBULK (RFC 3416 §4.2.3).
func (a *Agent) bulk(vars []gosnmp.SnmpPDU, nonRep, maxRep int) []gosnmp.SnmpPDU {
	nonRep = max(0, min(nonRep, len(vars)))
	maxRep = max(0, min(maxRep, maxBulkRepetitions))
	out := make([]gosnmp.SnmpPDU, 0, nonRep+maxRep*(len(vars)-nonRep))
	for _, v := range vars[:nonRep] {
		out = append(out, a.next(v.Name))
	}
	cur := make([]string, 0, len(vars)-nonRep)
	for _, v := range vars[nonRep:] {
		cur = append(cur, v.Name)
	}
	for r := 0; r < maxRep && len(cur) > 0 && len(out) < maxResponseVars; r++ {
		allEnd := true
		for i, n := range cur {
			p := a.next(n)
			out = append(out, p)
			if p.Type != gosnmp.EndOfMibView {
				allEnd = false
			}
			cur[i] = p.Name
		}
		if allEnd {
			break
		}
	}
	return out
}

// report — отчёт USM. user == nil — без аутентификации (noAuthNoPriv), иначе authNoPriv.
func (a *Agent) report(msgID, reqID uint32, userName, oid string, user *gosnmp.UsmSecurityParameters) []byte {
	a.count("report:" + oid)
	p := &gosnmp.SnmpPacket{PDUType: gosnmp.Report, RequestID: reqID,
		Variables: []gosnmp.SnmpPDU{{Name: oid, Type: gosnmp.Counter32, Value: uint32(a.Requests()["report:"+oid])}}}
	if user == nil {
		sp := &gosnmp.UsmSecurityParameters{UserName: userName}
		return a.sealWith(msgID, sp, gosnmp.NoAuthNoPriv, p)
	}
	return a.seal(msgID, user, gosnmp.AuthNoPriv, p)
}

func (a *Agent) seal(msgID uint32, user *gosnmp.UsmSecurityParameters, flags gosnmp.SnmpV3MsgFlags, p *gosnmp.SnmpPacket) []byte {
	sp := user.Copy().(*gosnmp.UsmSecurityParameters)
	return a.sealWith(msgID, sp, flags, p, user)
}

// sealWith — сборка сообщения: параметры USM агента, шифрование (authPriv) и HMAC (authNoPriv/authPriv).
// base — исходные параметры пользователя: счётчик соли AES ведётся на нём, чтобы IV не повторялся.
func (a *Agent) sealWith(msgID uint32, sp *gosnmp.UsmSecurityParameters, flags gosnmp.SnmpV3MsgFlags, p *gosnmp.SnmpPacket, base ...*gosnmp.UsmSecurityParameters) []byte {
	sp.AuthoritativeEngineID = a.engineID
	sp.AuthoritativeEngineBoots = a.boots
	sp.AuthoritativeEngineTime = a.engineTime()
	p.Version, p.SecurityModel, p.MsgFlags, p.MsgID, p.MsgMaxSize = gosnmp.Version3, gosnmp.UserSecurityModel, flags, msgID, rxBufSize
	p.SecurityParameters, p.ContextEngineID = sp, a.engineID
	if flags&gosnmp.AuthPriv == gosnmp.AuthPriv && len(base) > 0 {
		if err := base[0].InitPacket(p); err != nil {
			return nil
		}
	}
	b, err := p.MarshalMsg()
	if err != nil {
		return nil
	}
	return b
}
