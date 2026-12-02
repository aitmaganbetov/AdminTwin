// Package pvelab — эмулятор Proxmox VE REST API (/api2/json) для тестов и лабораторного стенда.
// HTTPS с собственным CA (как у узла Proxmox «из коробки»), API-токены PVEAPIToken с разными правами,
// узлы кластера, ВМ/контейнеры и ответы qemu-guest-agent.
//
// Запись (только для роли admin) — подмножество, нужное runbook proxmox.vm.create: /cluster/nextid,
// clone шаблона асинхронной задачей (UPID) и статус задач, создание пустой ВМ с ISO (POST /nodes/{n}/qemu),
// config, resize, start/stop, удаление с purge.
// Ёмкость узлов, хранилища, мосты и ISO задаются в Cluster. Отказы внедряются флагами Fail*.
package pvelab

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Guest — ВМ (qemu) или контейнер (lxc).
type Guest struct {
	VMID    int
	Name    string
	Node    string
	Kind    string // qemu | lxc
	Running bool
	CPUs    int
	MemMB   int64
	// GuestIPs — адреса, которые сообщает qemu-guest-agent; пусто — агент не установлен.
	GuestIPs []string
	// Template — шаблон ВМ (template=1): клонируется, не запускается и не попадает в discovery.
	Template bool
	// DiskGB — размер загрузочного диска scsi0 (по умолчанию 32).
	DiskGB int64
	// Storage — хранилище дисков (по умолчанию local-lvm).
	Storage string
	// CloudInit — у ВМ есть диск cloud-init (ide2).
	CloudInit bool
	// Config — дополнительные ключи конфигурации (перекрывают сгенерированные).
	Config map[string]string

	lock string
}

// NodeCapacity — ресурсы узла.
type NodeCapacity struct {
	MemTotalMB int64
	MemFreeMB  int64
}

// Storage — хранилище узла.
type Storage struct {
	ID      string
	Content string // images,rootdir,iso,...
	TotalGB int64
	AvailGB int64
}

// Cluster — состояние эмулятора.
type Cluster struct {
	Version string
	Local   string   // узел, к которому подключается клиент
	Nodes   []string // имена узлов
	Guests  []Guest
	// Tokens — "user@realm!tokenid=secret" → роль: "admin" (чтение и запись) | "auditor" (видит всё) |
	// "none" (видит пустые списки).
	Tokens map[string]string
	// Users — "user@realm" → пароль и роль (вход по логину и паролю: POST /access/ticket).
	Users map[string]User
	// Capacity — память узлов; по умолчанию 64 ГиБ, свободно 48 ГиБ.
	Capacity map[string]NodeCapacity
	// Storages — хранилища каждого узла; по умолчанию local-lvm (images, 500/400 ГБ) и local (iso).
	Storages map[string][]Storage
	// Bridges — мосты Linux bridge узлов; по умолчанию vmbr0.
	Bridges map[string][]string
	// ISOs — volid установочных образов по узлам ("local:iso/x.iso"); по умолчанию DefaultISOs.
	// Образ виден, только если его хранилище есть на узле и содержит iso.
	ISOs map[string][]string
	// Внедрение отказов: задача клонирования / запуска завершается ошибкой (ВМ клона при этом остаётся).
	FailClone bool
	FailStart bool
}

// User — учётная запись эмулятора.
type User struct {
	Password string
	Role     string // admin | auditor | none
	TFA      bool   // включена 2FA: тикет выдаётся только с NeedTFA
}

type task struct {
	node       string
	polls      int // сколько опросов статуса задача ещё «выполняется»
	exitStatus string
	done       func() // эффект по завершении задачи
}

type session struct {
	role string
	csrf string
}

// Request — запрос записи, полученный эмулятором (для проверок в тестах).
type Request struct {
	Method string
	Path   string
	Form   url.Values
}

// Server — HTTPS-сервер эмулятора.
type Server struct {
	mu     sync.Mutex
	c      Cluster
	caPEM  []byte
	tlsCfg *tls.Config
	ln     net.Listener
	srv    *http.Server
	// tickets — выданные тикеты → роль и CSRF-токен.
	tickets map[string]session
	tasks   map[string]*task
	seq     int
	writes  []Request
}

// New создаёт эмулятор с сертификатом на 127.0.0.1/localhost, подписанным собственным CA.
func New(c Cluster) (*Server, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "AdminTwin lab Proxmox CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: c.Local},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		DNSNames: []string{"localhost", c.Local}, IPAddresses: labIPs(),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	pair, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}))
	if err != nil {
		return nil, err
	}
	if c.Version == "" {
		c.Version = "8.2.4"
	}
	for i := range c.Guests {
		c.Guests[i].fill()
	}
	return &Server{c: c, caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		tlsCfg:  &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12},
		tickets: map[string]session{}, tasks: map[string]*task{}}, nil
}

// fill — значения по умолчанию и сгенерированная конфигурация qemu.
func (g *Guest) fill() {
	if g.DiskGB == 0 {
		g.DiskGB = 32
	}
	if g.Storage == "" {
		g.Storage = "local-lvm"
	}
	if g.Kind != "qemu" {
		return
	}
	cfg := map[string]string{
		"name":    g.Name,
		"cores":   strconv.Itoa(max(g.CPUs, 1)),
		"memory":  strconv.FormatInt(max(g.MemMB, 512), 10),
		"boot":    "order=scsi0;ide2;net0",
		"scsihw":  "virtio-scsi-single",
		"ostype":  "l26",
		"agent":   "1",
		"net0":    fmt.Sprintf("virtio=BC:24:11:00:%02X:%02X,bridge=vmbr0,firewall=1", (g.VMID>>8)&0xff, g.VMID&0xff),
		"scsi0":   fmt.Sprintf("%s:%s-%d-disk-0,iothread=1,size=%dG", g.Storage, diskPrefix(g.Template), g.VMID, g.DiskGB),
		"vmgenid": "00000000-0000-4000-8000-000000000000",
	}
	if g.CloudInit {
		cfg["ide2"] = fmt.Sprintf("%s:vm-%d-cloudinit,media=cdrom", g.Storage, g.VMID)
	}
	if g.Template {
		cfg["template"] = "1"
	}
	for k, v := range g.Config {
		cfg[k] = v
	}
	g.Config = cfg
}

func diskPrefix(template bool) string {
	if template {
		return "base"
	}
	return "vm"
}

// labIPs — адреса сертификата стенда: loopback 127.0.0.1–127.0.0.20 и ::1 (стенд раздаёт объектам
// разные loopback-адреса, чтобы сопоставление по адресу было однозначным).
func labIPs() []net.IP {
	out := []net.IP{net.ParseIP("::1")}
	for i := 1; i <= 20; i++ {
		out = append(out, net.IPv4(127, 0, 0, byte(i)))
	}
	return out
}

// CACert — PEM CA (указывается в профиле доступа, поле ca_cert).
func (s *Server) CACert() []byte { return s.caPEM }

// Addr — адрес прослушивания.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// SetRunning меняет состояние питания ВМ.
func (s *Server) SetRunning(vmid int, running bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.c.Guests {
		if s.c.Guests[i].VMID == vmid {
			s.c.Guests[i].Running = running
		}
	}
}

// SetFault включает или выключает внедрённые отказы задач clone/start.
func (s *Server) SetFault(failClone, failStart bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.c.FailClone, s.c.FailStart = failClone, failStart
}

// SetGuestIPs задаёт адреса, которые сообщает qemu-guest-agent ВМ.
func (s *Server) SetGuestIPs(vmid int, ips ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if g := s.guest(vmid); g != nil {
		g.GuestIPs = ips
	}
}

// Guests — копия списка гостевых систем.
func (s *Server) Guests() []Guest {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Guest, len(s.c.Guests))
	for i, g := range s.c.Guests {
		g.Config = cloneMap(g.Config)
		out[i] = g
	}
	return out
}

// Guest — копия гостевой системы по vmid.
func (s *Server) Guest(vmid int) (Guest, bool) {
	for _, g := range s.Guests() {
		if g.VMID == vmid {
			return g, true
		}
	}
	return Guest{}, false
}

// Writes — полученные запросы записи (кроме входа POST /access/ticket).
func (s *Server) Writes() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.writes...)
}

// Listen начинает обслуживание HTTPS на addr.
func (s *Server) Listen(addr string) error {
	ln, err := tls.Listen("tcp", addr, s.tlsCfg)
	if err != nil {
		return err
	}
	s.ln = ln
	s.srv = &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = s.srv.Serve(ln) }()
	return nil
}

// Close останавливает сервер.
func (s *Server) Close() error {
	if s.srv == nil {
		return nil
	}
	return s.srv.Close()
}

// ticket — вход по логину и паролю (form: username, password).
func (s *Server) ticket(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		write(w, http.StatusBadRequest, nil)
		return
	}
	u, ok := s.c.Users[r.PostForm.Get("username")]
	if !ok || u.Password == "" || subtle.ConstantTimeCompare([]byte(u.Password), []byte(r.PostForm.Get("password"))) != 1 {
		fail(w, http.StatusUnauthorized, "authentication failure")
		return
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	t := "PVE:" + r.PostForm.Get("username") + ":" + hex.EncodeToString(b)
	if u.TFA {
		write(w, 200, map[string]any{"ticket": "PVE:!tfa!" + hex.EncodeToString(b), "username": r.PostForm.Get("username"), "NeedTFA": 1})
		return
	}
	csrf := hex.EncodeToString(b[:8])
	s.tickets[t] = session{role: u.Role, csrf: csrf}
	write(w, 200, map[string]any{"ticket": t, "CSRFPreventionToken": csrf, "username": r.PostForm.Get("username")})
}

func write(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
}

// fail — ошибка в формате Proxmox: {"data":null,"message":"..."}.
func fail(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"data": nil, "message": msg})
}

// ServeHTTP — подмножество API Proxmox VE 8.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Method == http.MethodPost && r.URL.Path == "/api2/json/access/ticket" {
		s.ticket(w, r)
		return
	}
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "PVEAPIToken=")
	role, ok := s.c.Tokens[tok]

	if tok == r.Header.Get("Authorization") {
		ok = false
		if ck, err := r.Cookie("PVEAuthCookie"); err == nil {
			var ss session
			ss, ok = s.tickets[ck.Value]
			role = ss.role
			// Запись по тикету требует CSRF-токен (как в Proxmox).
			if ok && r.Method != http.MethodGet && r.Header.Get("CSRFPreventionToken") != ss.csrf {
				fail(w, http.StatusUnauthorized, "Permission check failed (invalid CSRF token)")
				return
			}
		}
	}
	if !ok {
		fail(w, http.StatusUnauthorized, "authentication failure")
		return
	}
	audit := role == "auditor" || role == "admin"
	p := strings.TrimPrefix(r.URL.Path, "/api2/json")
	if r.Method != http.MethodGet {
		if err := r.ParseForm(); err != nil {
			fail(w, http.StatusBadRequest, "malformed form")
			return
		}
		form := r.PostForm
		if r.Method == http.MethodDelete {
			form = r.URL.Query()
		}
		s.writes = append(s.writes, Request{Method: r.Method, Path: p, Form: cloneValues(form)})
		if role != "admin" {
			fail(w, http.StatusForbidden, "Permission check failed ("+p+", VM.Allocate)")
			return
		}
		s.serveWrite(w, r.Method, p, form)
		return
	}
	switch {
	case p == "/version":
		write(w, 200, map[string]any{"version": s.c.Version, "release": strings.Join(strings.Split(s.c.Version, ".")[:2], "."), "repoid": "lab"})
	case p == "/nodes":
		out := []map[string]any{}
		if audit {
			for _, n := range s.c.Nodes {
				out = append(out, map[string]any{"node": n, "status": "online", "maxcpu": 16, "maxmem": int64(64) << 30, "uptime": 86400, "level": ""})
			}
		}
		write(w, 200, out)
	case p == "/cluster/status":
		if !audit {
			fail(w, http.StatusForbidden, "Permission check failed (/, Sys.Audit)")
			return
		}
		out := []map[string]any{{"type": "cluster", "name": "lab", "nodes": len(s.c.Nodes)}}
		for i, n := range s.c.Nodes {
			local := 0
			if n == s.c.Local {
				local = 1
			}
			out = append(out, map[string]any{"type": "node", "name": n, "ip": "10.0.0." + strconv.Itoa(10+i), "local": local, "online": 1})
		}
		write(w, 200, out)
	case p == "/cluster/resources":
		out := []map[string]any{}
		if audit {
			for _, g := range s.c.Guests {
				st := "stopped"
				if g.Running {
					st = "running"
				}
				tpl := 0
				if g.Template {
					tpl = 1
				}
				out = append(out, map[string]any{"id": g.Kind + "/" + strconv.Itoa(g.VMID), "type": g.Kind, "vmid": g.VMID, "name": g.Name,
					"node": g.Node, "status": st, "maxcpu": g.CPUs, "maxmem": g.MemMB << 20, "maxdisk": g.DiskGB << 30, "template": tpl})
			}
		}
		write(w, 200, out)
	case p == "/cluster/nextid":
		if !audit {
			fail(w, http.StatusForbidden, "Permission check failed")
			return
		}
		write(w, 200, strconv.Itoa(s.nextID()))
	case strings.HasSuffix(p, "/agent/network-get-interfaces"):
		parts := strings.Split(p, "/") // /nodes/<node>/qemu/<vmid>/agent/...
		if len(parts) < 5 || !audit {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		vmid, _ := strconv.Atoi(parts[4])
		for _, g := range s.c.Guests {
			if g.VMID == vmid && g.Running && len(g.GuestIPs) > 0 {
				ifs := []map[string]any{{"name": "lo", "ip-addresses": []map[string]any{{"ip-address": "127.0.0.1", "ip-address-type": "ipv4"}}}}
				var ips []map[string]any
				for _, ip := range g.GuestIPs {
					ips = append(ips, map[string]any{"ip-address": ip, "ip-address-type": "ipv4", "prefix": 24})
				}
				ifs = append(ifs, map[string]any{"name": "eth0", "ip-addresses": ips})
				write(w, 200, map[string]any{"result": ifs})
				return
			}
		}
		fail(w, http.StatusInternalServerError, "QEMU guest agent is not running")
	default:
		if !audit {
			fail(w, http.StatusForbidden, "Permission check failed")
			return
		}
		s.serveNodeGet(w, p, r.URL.Query())
	}
}

var (
	reNodeStatus = regexp.MustCompile(`^/nodes/([^/]+)/status$`)
	reStorage    = regexp.MustCompile(`^/nodes/([^/]+)/storage/([^/]+)/status$`)
	reStorageAll = regexp.MustCompile(`^/nodes/([^/]+)/storage$`)
	reContent    = regexp.MustCompile(`^/nodes/([^/]+)/storage/([^/]+)/content$`)
	reQemu       = regexp.MustCompile(`^/nodes/([^/]+)/qemu$`)
	reNetwork    = regexp.MustCompile(`^/nodes/([^/]+)/network$`)
	reTask       = regexp.MustCompile(`^/nodes/([^/]+)/tasks/([^/]+)/status$`)
	reVM         = regexp.MustCompile(`^/nodes/([^/]+)/qemu/(\d+)(/.*)?$`)
)

func (s *Server) hasNode(n string) bool {
	for _, x := range s.c.Nodes {
		if x == n {
			return true
		}
	}
	return false
}

func (s *Server) capacity(n string) NodeCapacity {
	if c, ok := s.c.Capacity[n]; ok {
		return c
	}
	return NodeCapacity{MemTotalMB: 64 << 10, MemFreeMB: 48 << 10}
}

func (s *Server) storages(n string) []Storage {
	if st, ok := s.c.Storages[n]; ok {
		return st
	}
	return []Storage{{ID: "local-lvm", Content: "images,rootdir", TotalGB: 500, AvailGB: 400}, {ID: "local", Content: "iso,vztmpl,backup", TotalGB: 100, AvailGB: 80}}
}

// DefaultISOs — образы узла по умолчанию (хранилище local).
var DefaultISOs = []string{"local:iso/ubuntu-24.04-live-server-amd64.iso", "local:iso/Win11_x64.iso"}

func (s *Server) isos(n string) []string {
	if v, ok := s.c.ISOs[n]; ok {
		return v
	}
	return DefaultISOs
}

// storageOf — хранилище узла по ID.
func (s *Server) storageOf(node, id string) (Storage, bool) {
	for _, st := range s.storages(node) {
		if st.ID == id {
			return st, true
		}
	}
	return Storage{}, false
}

func hasContent(st Storage, c string) bool {
	return strings.Contains(","+st.Content+",", ","+c+",")
}

func (s *Server) bridges(n string) []string {
	if b, ok := s.c.Bridges[n]; ok {
		return b
	}
	return []string{"vmbr0"}
}

func (s *Server) guest(vmid int) *Guest {
	for i := range s.c.Guests {
		if s.c.Guests[i].VMID == vmid {
			return &s.c.Guests[i]
		}
	}
	return nil
}

func (s *Server) nextID() int {
	for id := 100; ; id++ {
		if s.guest(id) == nil {
			return id
		}
	}
}

// vmOn — ВМ qemu на узле; иначе ответ как у Proxmox (конфигурация не найдена).
func (s *Server) vmOn(w http.ResponseWriter, node string, vmid int) *Guest {
	g := s.guest(vmid)
	if !s.hasNode(node) {
		fail(w, http.StatusInternalServerError, "hostname lookup '"+node+"' failed")
		return nil
	}
	if g == nil || g.Node != node || g.Kind != "qemu" {
		fail(w, http.StatusInternalServerError, fmt.Sprintf("Configuration file 'nodes/%s/qemu-server/%d.conf' does not exist", node, vmid))
		return nil
	}
	return g
}

func (s *Server) serveNodeGet(w http.ResponseWriter, p string, q url.Values) {
	if m := reNodeStatus.FindStringSubmatch(p); m != nil {
		if !s.hasNode(m[1]) {
			fail(w, http.StatusInternalServerError, "hostname lookup '"+m[1]+"' failed")
			return
		}
		c := s.capacity(m[1])
		write(w, 200, map[string]any{"memory": map[string]any{"total": c.MemTotalMB << 20, "free": c.MemFreeMB << 20, "used": (c.MemTotalMB - c.MemFreeMB) << 20},
			"cpuinfo": map[string]any{"cpus": 16}, "uptime": 86400})
		return
	}
	if m := reStorage.FindStringSubmatch(p); m != nil {
		for _, st := range s.storages(m[1]) {
			if st.ID == m[2] {
				write(w, 200, map[string]any{"storage": st.ID, "type": "lvmthin", "content": st.Content, "active": 1, "enabled": 1,
					"total": st.TotalGB << 30, "avail": st.AvailGB << 30, "used": (st.TotalGB - st.AvailGB) << 30})
				return
			}
		}
		fail(w, http.StatusInternalServerError, "storage '"+m[2]+"' does not exist")
		return
	}
	if m := reStorageAll.FindStringSubmatch(p); m != nil {
		// Список хранилищ узла (GET /nodes/{node}/storage?content=images): Proxmox фильтрует по content.
		out := []map[string]any{}
		for _, st := range s.storages(m[1]) {
			if c := q.Get("content"); c != "" && !hasContent(st, c) {
				continue
			}
			out = append(out, map[string]any{"storage": st.ID, "type": "lvmthin", "content": st.Content, "active": 1, "enabled": 1,
				"total": st.TotalGB << 30, "avail": st.AvailGB << 30})
		}
		write(w, 200, out)
		return
	}
	if m := reContent.FindStringSubmatch(p); m != nil {
		// Содержимое хранилища (GET /nodes/{node}/storage/{storage}/content?content=iso).
		st, ok := s.storageOf(m[1], m[2])
		if !ok || !s.hasNode(m[1]) {
			fail(w, http.StatusInternalServerError, "storage '"+m[2]+"' does not exist")
			return
		}
		out := []map[string]any{}
		if c := q.Get("content"); (c == "" || c == "iso") && hasContent(st, "iso") {
			for _, v := range s.isos(m[1]) {
				if strings.HasPrefix(v, st.ID+":iso/") {
					out = append(out, map[string]any{"volid": v, "content": "iso", "format": "iso", "size": int64(3) << 30, "ctime": 1700000000})
				}
			}
		}
		write(w, 200, out)
		return
	}
	if m := reNetwork.FindStringSubmatch(p); m != nil {
		out := []map[string]any{}
		for _, b := range s.bridges(m[1]) {
			out = append(out, map[string]any{"iface": b, "type": "bridge", "active": 1, "autostart": 1})
		}
		write(w, 200, out)
		return
	}
	if m := reTask.FindStringSubmatch(p); m != nil {
		upid, _ := url.PathUnescape(m[2])
		t, ok := s.tasks[upid]
		if !ok || t.node != m[1] {
			fail(w, http.StatusInternalServerError, "no such task")
			return
		}
		if t.polls > 0 {
			t.polls--
			write(w, 200, map[string]any{"upid": upid, "node": t.node, "status": "running"})
			return
		}
		if t.done != nil {
			t.done()
			t.done = nil
		}
		write(w, 200, map[string]any{"upid": upid, "node": t.node, "status": "stopped", "exitstatus": t.exitStatus})
		return
	}
	if m := reVM.FindStringSubmatch(p); m != nil {
		vmid, _ := strconv.Atoi(m[2])
		g := s.vmOn(w, m[1], vmid)
		if g == nil {
			return
		}
		switch m[3] {
		case "/config":
			out := map[string]any{}
			for k, v := range g.Config {
				out[k] = v
			}
			out["digest"] = "lab"
			if g.lock != "" {
				out["lock"] = g.lock
			}
			write(w, 200, out)
		case "/status/current":
			st := "stopped"
			if g.Running {
				st = "running"
			}
			write(w, 200, map[string]any{"vmid": g.VMID, "name": g.Name, "status": st, "qmpstatus": st, "cpus": g.CPUs, "maxmem": g.MemMB << 20, "agent": 1})
		default:
			write(w, http.StatusNotImplemented, nil)
		}
		return
	}
	write(w, http.StatusNotImplemented, nil)
}

// startTask регистрирует задачу; она «выполняется» один опрос статуса и затем завершается.
func (s *Server) startTask(w http.ResponseWriter, node, typ string, vmid int, exit string, done func()) {
	s.seq++
	upid := fmt.Sprintf("UPID:%s:%08X:%08X:%08X:%s:%d:admintwin@pve!lab:", node, 4000+s.seq, 100000+s.seq, time.Now().Unix(), typ, vmid)
	s.tasks[upid] = &task{node: node, polls: 1, exitStatus: exit, done: done}
	write(w, 200, upid)
}

var (
	reSize      = regexp.MustCompile(`(^|,)size=(\d+)G(,|$)`)
	reURLEnc    = regexp.MustCompile(`^[A-Za-z0-9%._~-]*$`)
	reBridgeArg = regexp.MustCompile(`(^|,)bridge=([^,]+)`)
	configKeys  = map[string]bool{"cores": true, "memory": true, "net0": true, "ipconfig0": true, "ciuser": true, "sshkeys": true, "cipassword": true, "nameserver": true, "name": true, "description": true}
)

func (s *Server) serveWrite(w http.ResponseWriter, method, p string, f url.Values) {
	if m := reQemu.FindStringSubmatch(p); m != nil && method == http.MethodPost {
		s.create(w, m[1], f)
		return
	}
	m := reVM.FindStringSubmatch(p)
	if m == nil {
		write(w, http.StatusNotImplemented, nil)
		return
	}
	node, op := m[1], m[3]
	vmid, _ := strconv.Atoi(m[2])
	g := s.vmOn(w, node, vmid)
	if g == nil {
		return
	}
	switch {
	case method == http.MethodPost && op == "/clone":
		s.clone(w, g, node, f)
	case method == http.MethodPost && op == "/config":
		if g.Template || g.lock != "" {
			fail(w, http.StatusInternalServerError, fmt.Sprintf("VM %d is locked or a template", vmid))
			return
		}
		next := cloneMap(g.Config)
		for k := range f {
			if !configKeys[k] {
				fail(w, http.StatusBadRequest, "parameter verification failed")
				return
			}
			v := f.Get(k)
			if k == "sshkeys" {
				// Proxmox требует URL-кодированный список ключей (пробел — %20).
				if !reURLEnc.MatchString(v) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{"data": nil, "errors": map[string]string{"sshkeys": "invalid urlencoded string"}})
					return
				}
				dec, err := url.PathUnescape(v)
				if err != nil {
					fail(w, http.StatusBadRequest, "invalid urlencoded string")
					return
				}
				v = dec
			}
			if k == "net0" {
				bm := reBridgeArg.FindStringSubmatch(v)
				if bm == nil || !contains(s.bridges(node), bm[2]) {
					fail(w, http.StatusBadRequest, "bridge does not exist")
					return
				}
			}
			next[k] = v
		}
		g.Config = next
		if c, err := strconv.Atoi(next["cores"]); err == nil {
			g.CPUs = c
		}
		if mem, err := strconv.ParseInt(next["memory"], 10, 64); err == nil {
			g.MemMB = mem
		}
		s.startTask(w, node, "qmconfig", vmid, "OK", nil)
	case method == http.MethodPut && op == "/resize":
		disk := f.Get("disk")
		cur, ok := g.Config[disk]
		sm := reSize.FindStringSubmatch(cur)
		if !ok || sm == nil {
			fail(w, http.StatusBadRequest, "disk '"+disk+"' does not exist")
			return
		}
		have, _ := strconv.ParseInt(sm[2], 10, 64)
		size := f.Get("size")
		var want int64
		if strings.HasPrefix(size, "+") {
			d, err := strconv.ParseInt(strings.TrimSuffix(size[1:], "G"), 10, 64)
			if err != nil {
				fail(w, http.StatusBadRequest, "invalid size")
				return
			}
			want = have + d
		} else {
			d, err := strconv.ParseInt(strings.TrimSuffix(size, "G"), 10, 64)
			if err != nil {
				fail(w, http.StatusBadRequest, "invalid size")
				return
			}
			want = d
		}
		if want < have {
			fail(w, http.StatusInternalServerError, "shrinking disks is not supported")
			return
		}
		g.Config[disk] = reSize.ReplaceAllString(cur, fmt.Sprintf("${1}size=%dG${3}", want))
		g.DiskGB = want
		s.startTask(w, node, "resize", vmid, "OK", nil)
	case method == http.MethodPost && op == "/status/start":
		if g.Template {
			fail(w, http.StatusInternalServerError, "you can't start a vm if it's a template")
			return
		}
		if s.c.FailStart {
			s.startTask(w, node, "qmstart", vmid, "start failed: QEMU exited with code 1", nil)
			return
		}
		s.startTask(w, node, "qmstart", vmid, "OK", func() {
			if x := s.guest(vmid); x != nil {
				x.Running = true
			}
		})
	case method == http.MethodPost && op == "/status/stop":
		s.startTask(w, node, "qmstop", vmid, "OK", func() {
			if x := s.guest(vmid); x != nil {
				x.Running = false
			}
		})
	case method == http.MethodDelete && op == "":
		if g.Running {
			fail(w, http.StatusInternalServerError, fmt.Sprintf("VM %d is running - destroy failed", vmid))
			return
		}
		if g.lock != "" {
			fail(w, http.StatusInternalServerError, fmt.Sprintf("VM is locked (%s)", g.lock))
			return
		}
		s.startTask(w, node, "qmdestroy", vmid, "OK", func() {
			for i := range s.c.Guests {
				if s.c.Guests[i].VMID == vmid {
					s.c.Guests = append(s.c.Guests[:i], s.c.Guests[i+1:]...)
					return
				}
			}
		})
	default:
		write(w, http.StatusNotImplemented, nil)
	}
}

// clone — полный клон шаблона: ВМ создаётся сразу (с блокировкой clone), задача снимает блокировку.
func (s *Server) clone(w http.ResponseWriter, src *Guest, node string, f url.Values) {
	newid, err := strconv.Atoi(f.Get("newid"))
	if err != nil || newid < 100 {
		fail(w, http.StatusBadRequest, "invalid newid")
		return
	}
	if s.guest(newid) != nil {
		fail(w, http.StatusInternalServerError, fmt.Sprintf("unable to create VM %d: config file already exists", newid))
		return
	}
	target := node
	if t := f.Get("target"); t != "" {
		if !s.hasNode(t) {
			fail(w, http.StatusBadRequest, "target node does not exist")
			return
		}
		target = t
	}
	storage := src.Storage
	if st := f.Get("storage"); st != "" {
		storage = st
	}
	found := false
	for _, st := range s.storages(target) {
		if st.ID == storage && strings.Contains(st.Content, "images") {
			found = true
		}
	}
	if !found {
		fail(w, http.StatusInternalServerError, "storage '"+storage+"' does not exist on node "+target)
		return
	}
	g := Guest{VMID: newid, Name: f.Get("name"), Node: target, Kind: "qemu", CPUs: src.CPUs, MemMB: src.MemMB, DiskGB: src.DiskGB,
		Storage: storage, CloudInit: src.CloudInit, lock: "clone"}
	cfg := cloneMap(src.Config)
	delete(cfg, "template")
	cfg["name"] = g.Name
	for k, v := range cfg {
		if strings.Contains(v, fmt.Sprintf("-%d-", src.VMID)) {
			v = strings.Replace(v, fmt.Sprintf("base-%d-", src.VMID), fmt.Sprintf("vm-%d-", newid), 1)
			v = strings.Replace(v, fmt.Sprintf("vm-%d-", src.VMID), fmt.Sprintf("vm-%d-", newid), 1)
			if i := strings.Index(v, ":"); i > 0 {
				v = storage + v[i:]
			}
			cfg[k] = v
		}
	}
	if n0, ok := cfg["net0"]; ok {
		if i := strings.Index(n0, "="); i > 0 {
			if j := strings.Index(n0, ","); j > i {
				cfg["net0"] = n0[:i+1] + fmt.Sprintf("BC:24:11:%02X:%02X:%02X", newid>>16&0xff, newid>>8&0xff, newid&0xff) + n0[j:]
			}
		}
	}
	g.Config = cfg
	s.c.Guests = append(s.c.Guests, g)
	exit := "OK"
	if s.c.FailClone {
		exit = "clone failed: storage migration failed: lab fault"
	}
	s.startTask(w, node, "qmclone", newid, exit, func() {
		if x := s.guest(newid); x != nil {
			x.lock = ""
		}
	})
}

var (
	createKeys = map[string]bool{"vmid": true, "name": true, "cores": true, "sockets": true, "cpu": true, "memory": true, "ostype": true,
		"scsihw": true, "net0": true, "ide2": true, "boot": true, "agent": true, "scsi0": true, "sata0": true,
		"machine": true, "bios": true, "efidisk0": true, "tpmstate0": true}
	reNewDisk = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_.-]*):(\d+)(,.*)?$`)
	reCDROM   = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_.-]*:iso/[^,]+),media=cdrom$`)
	reNetNew  = regexp.MustCompile(`^(virtio|e1000|rtl8139|vmxnet3),bridge=([^,]+)(,firewall=[01])?$`)
)

// create — POST /nodes/{node}/qemu: новая выключенная ВМ; диски выделяются в хранилище образов
// ("storage:размер_ГБ"), ISO в ide2 должен быть в содержимом хранилища узла. Ответ — UPID задачи.
func (s *Server) create(w http.ResponseWriter, node string, f url.Values) {
	if !s.hasNode(node) {
		fail(w, http.StatusInternalServerError, "hostname lookup '"+node+"' failed")
		return
	}
	for k := range f {
		if !createKeys[k] {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": nil, "errors": map[string]string{k: "property is not defined in schema and the schema does not allow additional properties"}})
			return
		}
	}
	vmid, err := strconv.Atoi(f.Get("vmid"))
	if err != nil || vmid < 100 {
		fail(w, http.StatusBadRequest, "invalid vmid")
		return
	}
	if s.guest(vmid) != nil {
		fail(w, http.StatusInternalServerError, fmt.Sprintf("unable to create VM %d - VM %d already exists on node '%s'", vmid, vmid, node))
		return
	}
	cores, _ := strconv.Atoi(f.Get("cores"))
	mem, _ := strconv.ParseInt(f.Get("memory"), 10, 64)
	if f.Get("name") == "" || cores < 1 || mem < 16 {
		fail(w, http.StatusBadRequest, "parameter verification failed")
		return
	}
	cfg := map[string]string{"vmgenid": "00000000-0000-4000-8000-000000000000"}
	for _, k := range []string{"name", "cores", "sockets", "cpu", "memory", "ostype", "scsihw", "boot", "agent", "machine", "bios"} {
		if v := f.Get(k); v != "" {
			cfg[k] = v
		}
	}
	nm := reNetNew.FindStringSubmatch(f.Get("net0"))
	if nm == nil || !contains(s.bridges(node), nm[2]) {
		fail(w, http.StatusBadRequest, "bridge does not exist")
		return
	}
	cfg["net0"] = fmt.Sprintf("%s=BC:24:11:%02X:%02X:%02X,bridge=%s%s", nm[1], vmid>>16&0xff, vmid>>8&0xff, vmid&0xff, nm[2], nm[3])
	if v := f.Get("ide2"); v != "" {
		cm := reCDROM.FindStringSubmatch(v)
		if cm == nil || !contains(s.isos(node), cm[1]) {
			fail(w, http.StatusInternalServerError, "volume '"+strings.SplitN(v, ",", 2)[0]+"' does not exist")
			return
		}
		if st, ok := s.storageOf(node, strings.SplitN(cm[1], ":", 2)[0]); !ok || !hasContent(st, "iso") {
			fail(w, http.StatusInternalServerError, "storage of the ISO does not exist on node "+node)
			return
		}
		cfg["ide2"] = v
	}
	g := Guest{VMID: vmid, Name: f.Get("name"), Node: node, Kind: "qemu", CPUs: cores, MemMB: mem}
	n := 0
	for _, k := range []string{"scsi0", "sata0", "efidisk0", "tpmstate0"} {
		v := f.Get(k)
		if v == "" {
			continue
		}
		dm := reNewDisk.FindStringSubmatch(v)
		if dm == nil {
			fail(w, http.StatusBadRequest, "invalid disk specification for "+k)
			return
		}
		st, ok := s.storageOf(node, dm[1])
		if !ok || !hasContent(st, "images") {
			fail(w, http.StatusInternalServerError, "storage '"+dm[1]+"' does not exist on node "+node)
			return
		}
		size, _ := strconv.ParseInt(dm[2], 10, 64)
		if k == "scsi0" || k == "sata0" {
			if size < 1 || size > st.AvailGB {
				fail(w, http.StatusInternalServerError, "not enough free space in storage '"+dm[1]+"'")
				return
			}
			g.DiskGB, g.Storage = size, dm[1]
			cfg[k] = fmt.Sprintf("%s:vm-%d-disk-%d%s,size=%dG", dm[1], vmid, n, dm[3], size)
		} else {
			cfg[k] = fmt.Sprintf("%s:vm-%d-disk-%d%s,size=4M", dm[1], vmid, n, dm[3])
		}
		n++
	}
	if g.DiskGB == 0 {
		fail(w, http.StatusBadRequest, "no boot disk")
		return
	}
	g.Config = cfg
	g.lock = "create"
	s.c.Guests = append(s.c.Guests, g)
	s.startTask(w, node, "qmcreate", vmid, "OK", func() {
		if x := s.guest(vmid); x != nil {
			x.lock = ""
		}
	})
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func cloneMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneValues(v url.Values) url.Values {
	out := url.Values{}
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out[k] = append([]string(nil), v[k]...)
	}
	return out
}
