// Package hypervisor — коннектор гипервизора Proxmox VE (REST API /api2/json).
//
// Что делает: discovery узлов кластера и размещённых на них ВМ (QEMU) и контейнеров (LXC) — имя, vmid,
// узел, состояние питания, vCPU, память, диск, IP гостевой ОС от qemu-guest-agent (если установлен).
// Связь «ВМ runs_on узел» передаётся в CMDB. Discovery, факты и инструменты — только GET. Запись есть
// только в движке исполнения runbook proxmox.vm.create (provision.go): его вызывает Execution Gateway
// после согласования ChangeRequest человеком.
//
// Аутентификация: API-токен (PVEAPIToken) или логин и пароль пользователя (POST /access/ticket →
// cookie PVEAuthCookie; для записи по тикету передаётся заголовок CSRFPreventionToken). Учётные данные — из Vault; TLS с обязательной проверкой сертификата (CA узла —
// из профиля доступа, поле ca_cert), перенаправления не выполняются, ответ ограничен по размеру.
// Права токена: роль PVEAuditor (Sys.Audit + VM.Audit) достаточно; 401 — токен отклонён, 403 или пустой
// список узлов — недостаточно прав (различаются для мастера подключения).
package hypervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aitmaganbetov/admintwin/connectors/internal/common"
	"github.com/aitmaganbetov/admintwin/services/discovery"
	gateway "github.com/aitmaganbetov/admintwin/services/execution-gateway"
	"github.com/aitmaganbetov/admintwin/services/inventory"
)

// Method — значение Connection.Method.
const Method = "proxmox_api"

const (
	defaultPort  = 8006
	maxBody      = 4 << 20
	maxGuests    = 2000
	maxAgentCall = 64 // опрос qemu-guest-agent — не более стольких ВМ за один сбор
)

// Ошибки коннектора (без секретов и без тел ответов).
var (
	ErrAuth       = errors.New("proxmox: API token rejected (authentication failed)")
	ErrLogin      = errors.New("proxmox: login failed (check user, realm and password)")
	ErrTFA        = errors.New("proxmox: the user has two-factor authentication enabled; use an API token instead")
	ErrPermission = errors.New("proxmox: permission check failed (user or token needs PVEAuditor: Sys.Audit, VM.Audit)")
	ErrNoToken    = errors.New("proxmox: neither API token nor password is configured in vault")
)

// Options — параметры коннектора.
type Options struct {
	Timeout time.Duration
	Logger  *slog.Logger
	// TaskPoll — интервал опроса задач (UPID) движка исполнения; по умолчанию 1 с.
	TaskPoll time.Duration
}

// Connector — Proxmox VE API.
type Connector struct{ o Options }

// New создаёт коннектор.
func New(o Options) *Connector {
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	if o.TaskPoll <= 0 {
		o.TaskPoll = time.Second
	}
	o.Logger = common.Logger(o.Logger)
	return &Connector{o: o}
}

// Collector — read-only сборщик discovery.
func (c *Connector) Collector() discovery.Collector { return collector{c} }

type client struct {
	hc    *http.Client
	base  string
	token string // заголовок Authorization (API-токен)
	// Вход по логину и паролю: тикет получается при первом запросе.
	user, pass string
	ticket     string
	csrf       string // CSRFPreventionToken для записи по тикету
}

// loginUser — "user@realm"; без realm подставляется pam (как в форме входа Proxmox).
func loginUser(u string) string {
	u = strings.TrimSpace(u)
	if u != "" && !strings.Contains(u, "@") {
		u += "@pam"
	}
	return u
}

// tokenHeader — "PVEAPIToken=user@realm!tokenid=secret". В Vault допускаются оба вида:
// token = полная строка "user@realm!tokenid=secret" или username = "user@realm!tokenid", token = secret.
func tokenHeader(cred gateway.Credential) (string, error) {
	t := strings.TrimSpace(cred.Token)
	if t == "" {
		return "", ErrNoToken
	}
	if strings.Contains(t, "!") && strings.Contains(t, "=") {
		return "PVEAPIToken=" + t, nil
	}
	u := strings.TrimSpace(cred.Username)
	if u == "" || !strings.Contains(u, "!") {
		return "", errors.New("proxmox: token id (user@realm!tokenid) is not configured in vault")
	}
	return "PVEAPIToken=" + u + "=" + t, nil
}

func (c *Connector) client(conn *inventory.Connection, cred gateway.Credential) (*client, error) {
	if conn == nil || conn.Address == "" {
		return nil, errors.New("proxmox: no connection address")
	}
	var hdr, user string
	if strings.TrimSpace(cred.Token) == "" && cred.Password != "" {
		// Логин и пароль (профиль proxmox_password).
		user = loginUser(cred.Username)
		if user == "" || strings.ContainsAny(user, "!\r\n") {
			return nil, errors.New("proxmox: user (user@realm) is not configured in vault")
		}
	} else {
		h, err := tokenHeader(cred)
		if err != nil {
			return nil, err
		}
		hdr = h
	}
	host := strings.TrimPrefix(conn.Address, "https://")
	if strings.HasPrefix(conn.Address, "http://") || host == "" || strings.ContainsAny(host, "/?#@ ") {
		return nil, errors.New("proxmox: address must be a host name or IP (https only)")
	}
	sn := conn.TLSServerName
	if sn == "" {
		sn = host
	}
	tc, err := common.TLSConfig(common.TLSOptions{ServerName: sn, SkipVerify: conn.TLSSkipVerify, PinSHA256: conn.TLSFingerprint, Component: "proxmox", Address: host}, cred, c.o.Logger)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{TLSClientConfig: tc, DialContext: (&net.Dialer{Timeout: c.o.Timeout}).DialContext,
		TLSHandshakeTimeout: c.o.Timeout, ResponseHeaderTimeout: c.o.Timeout, MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second}
	return &client{
		hc:   &http.Client{Transport: tr, Timeout: c.o.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		base: "https://" + common.HostPort(host, conn.Port, defaultPort) + "/api2/json", token: hdr,
		user: user, pass: cred.Password,
	}, nil
}

func (cl *client) close() {
	cl.hc.CloseIdleConnections()
	cl.pass, cl.ticket, cl.csrf = "", "", ""
}

func reqErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err // без URL в тексте
	}
	return fmt.Errorf("proxmox: request failed: %w", err)
}

// login — POST /access/ticket (application/x-www-form-urlencoded). Пароль и тикет не логируются.
func (cl *client) login(ctx context.Context) error {
	form := url.Values{"username": {cl.user}, "password": {cl.pass}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cl.base+"/access/ticket", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := cl.hc.Do(req)
	if err != nil {
		return reqErr(err)
	}
	defer resp.Body.Close()
	body, err := common.ReadLimited(resp.Body, 64<<10)
	if err != nil {
		return fmt.Errorf("proxmox: %w", err)
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return &discovery.ConnError{Class: inventory.ConnAuth, Err: ErrLogin}
	case resp.StatusCode >= 300:
		return fmt.Errorf("proxmox: unexpected status %d on login", resp.StatusCode)
	}
	var env struct {
		Data *struct {
			Ticket  string `json:"ticket"`
			CSRF    string `json:"CSRFPreventionToken"`
			NeedTFA int    `json:"NeedTFA"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil || env.Data == nil {
		return &discovery.ConnError{Class: inventory.ConnAuth, Err: ErrLogin}
	}
	if env.Data.NeedTFA == 1 {
		return &discovery.ConnError{Class: inventory.ConnAuth, Err: ErrTFA}
	}
	if env.Data.Ticket == "" || strings.ContainsAny(env.Data.Ticket, "\r\n;") {
		return &discovery.ConnError{Class: inventory.ConnAuth, Err: ErrLogin}
	}
	cl.ticket = env.Data.Ticket
	if !strings.ContainsAny(env.Data.CSRF, "\r\n") {
		cl.csrf = env.Data.CSRF
	}
	return nil
}

// get — GET /api2/json<path>; результат — поле data.
func (cl *client) get(ctx context.Context, path string, out any) error {
	return cl.do(ctx, http.MethodGet, path, nil, out)
}

// do — запрос к /api2/json<path>; form — тело application/x-www-form-urlencoded (POST/PUT) или
// параметры запроса (DELETE). Результат — поле data. Секреты (токен, тикет) в ошибки не попадают;
// текст ошибки Proxmox (поле message) усечён и очищен от переводов строк.
func (cl *client) do(ctx context.Context, method, path string, form url.Values, out any) error {
	if cl.token == "" && cl.ticket == "" {
		if err := cl.login(ctx); err != nil {
			return err
		}
	}
	u := cl.base + path
	var body *strings.Reader
	if form != nil && (method == http.MethodPost || method == http.MethodPut) {
		body = strings.NewReader(form.Encode())
	} else {
		if len(form) > 0 {
			u += "?" + form.Encode()
		}
		body = strings.NewReader("")
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	if method == http.MethodPost || method == http.MethodPut {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cl.token != "" {
		req.Header.Set("Authorization", cl.token)
	} else {
		req.AddCookie(&http.Cookie{Name: "PVEAuthCookie", Value: cl.ticket})
		if method != http.MethodGet && cl.csrf != "" {
			req.Header.Set("CSRFPreventionToken", cl.csrf)
		}
	}
	req.Header.Set("Accept", "application/json")
	resp, err := cl.hc.Do(req)
	if err != nil {
		return reqErr(err)
	}
	defer resp.Body.Close()
	raw, err := common.ReadLimited(resp.Body, maxBody)
	if err != nil {
		return fmt.Errorf("proxmox: %w", err)
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		if cl.token == "" {
			return &discovery.ConnError{Class: inventory.ConnAuth, Err: ErrLogin}
		}
		return &discovery.ConnError{Class: inventory.ConnAuth, Err: ErrAuth}
	case resp.StatusCode == http.StatusForbidden:
		if method == http.MethodGet {
			return &discovery.ConnError{Class: inventory.ConnPermission, Err: ErrPermission}
		}
		return &discovery.ConnError{Class: inventory.ConnPermission, Err: &APIError{Status: resp.StatusCode, Message: apiMessage(raw)}}
	case resp.StatusCode >= 300:
		if method == http.MethodGet {
			return fmt.Errorf("proxmox: unexpected status %d", resp.StatusCode)
		}
		return &APIError{Status: resp.StatusCode, Message: apiMessage(raw)}
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return errors.New("proxmox: malformed response")
	}
	if out != nil && len(env.Data) > 0 && string(env.Data) != "null" {
		if err := json.Unmarshal(env.Data, out); err != nil {
			return errors.New("proxmox: malformed response data")
		}
	}
	return nil
}

// APIError — отказ Proxmox на запрос записи: код и сообщение API (без секретов запроса).
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("proxmox: request rejected with status %d", e.Status)
	}
	return fmt.Sprintf("proxmox: request rejected with status %d: %s", e.Status, e.Message)
}

// apiMessage — поле message ответа Proxmox и ошибки параметров (errors), усечённые до 300 символов.
func apiMessage(raw []byte) string {
	var env struct {
		Message string            `json:"message"`
		Errors  map[string]string `json:"errors"`
	}
	if json.Unmarshal(raw, &env) != nil {
		return ""
	}
	msg := strings.TrimSpace(env.Message)
	keys := make([]string, 0, len(env.Errors))
	for k := range env.Errors {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		msg += fmt.Sprintf(" [%s: %s]", k, strings.TrimSpace(env.Errors[k]))
	}
	msg = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		return r
	}, msg)
	return common.Truncate(strings.TrimSpace(msg), 300)
}

type node struct {
	Node    string  `json:"node"`
	Status  string  `json:"status"`
	MaxCPU  int     `json:"maxcpu"`
	MaxMem  int64   `json:"maxmem"`
	Uptime  int64   `json:"uptime"`
	CPU     float64 `json:"cpu"`
	Mem     int64   `json:"mem"`
	Level   string  `json:"level"`
	SSLFing string  `json:"ssl_fingerprint"`
}

type clusterEntry struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	IP    string `json:"ip"`
	Local int    `json:"local"`
}

type guest struct {
	ID       string `json:"id"`
	Type     string `json:"type"` // qemu | lxc
	VMID     int    `json:"vmid"`
	Name     string `json:"name"`
	Node     string `json:"node"`
	Status   string `json:"status"`
	MaxCPU   int    `json:"maxcpu"`
	MaxMem   int64  `json:"maxmem"`
	MaxDisk  int64  `json:"maxdisk"`
	Template int    `json:"template"`
}

// Inventory — сведения гипервизора (для discovery и проверок).
type Inventory struct {
	Version string
	Local   string // имя узла, к которому подключились
	Nodes   []node
	Guests  []guest
	IPs     map[int][]string // vmid → IP гостевой ОС (qemu-guest-agent)
	Agent   map[int]string   // vmid → ok | unavailable | not_checked
	// Справочники для создания ВМ (proxmox.vm.create): мосты и хранилища образов дисков по узлам.
	// Недоступные (нет прав Sys.Audit / Datastore.Audit) — пустые: это не ошибка сбора.
	Bridges  map[string][]string
	Storages map[string][]string
	// ISOs — volid установочных образов по узлам ("local:iso/x.iso") для создания ВМ с ISO.
	ISOs map[string][]string
}

// Read выполняет read-only опрос API.
func (c *Connector) Read(ctx context.Context, conn *inventory.Connection, cred gateway.Credential) (*Inventory, error) {
	cl, err := c.client(conn, cred)
	if err != nil {
		return nil, err
	}
	defer cl.close()
	inv := &Inventory{IPs: map[int][]string{}, Agent: map[int]string{}}
	var ver struct {
		Version string `json:"version"`
		Release string `json:"release"`
	}
	if err := cl.get(ctx, "/version", &ver); err != nil {
		return nil, err
	}
	inv.Version = common.Truncate(ver.Version, 32)
	if err := cl.get(ctx, "/nodes", &inv.Nodes); err != nil {
		return nil, err
	}
	if len(inv.Nodes) == 0 {
		// Proxmox не отвечает 403 на списки — он отфильтровывает недоступные объекты.
		return nil, &discovery.ConnError{Class: inventory.ConnPermission, Err: ErrPermission}
	}
	var cs []clusterEntry
	if err := cl.get(ctx, "/cluster/status", &cs); err == nil {
		for _, e := range cs {
			if e.Type == "node" && e.Local == 1 {
				inv.Local = e.Name
			}
		}
	}
	if err := cl.get(ctx, "/cluster/resources?type=vm", &inv.Guests); err != nil {
		return nil, err
	}
	if len(inv.Guests) > maxGuests {
		inv.Guests = inv.Guests[:maxGuests]
	}
	polled := 0
	for _, g := range inv.Guests {
		if g.Type != "qemu" || g.Status != "running" || g.Template == 1 {
			inv.Agent[g.VMID] = "not_checked"
			continue
		}
		if polled >= maxAgentCall {
			inv.Agent[g.VMID] = "not_checked"
			continue
		}
		polled++
		var res struct {
			Result []struct {
				Name string `json:"name"`
				IPs  []struct {
					Addr string `json:"ip-address"`
					Type string `json:"ip-address-type"`
				} `json:"ip-addresses"`
			} `json:"result"`
		}
		path := fmt.Sprintf("/nodes/%s/qemu/%d/agent/network-get-interfaces", url.PathEscape(g.Node), g.VMID)
		if err := cl.get(ctx, path, &res); err != nil {
			inv.Agent[g.VMID] = "unavailable" // агент не установлен или выключен — это не ошибка сбора
			continue
		}
		inv.Agent[g.VMID] = "ok"
		for _, ifc := range res.Result {
			if ifc.Name == "lo" {
				continue
			}
			for _, ip := range ifc.IPs {
				// Интерфейс lo пропущен выше; отбрасываются адреса «сам на себя» и link-local.
				if a := net.ParseIP(ip.Addr); a != nil && !a.Equal(net.IPv4(127, 0, 0, 1)) && !a.Equal(net.IPv6loopback) && !a.IsLinkLocalUnicast() {
					inv.IPs[g.VMID] = append(inv.IPs[g.VMID], a.String())
				}
			}
		}
	}
	inv.Bridges, inv.Storages, inv.ISOs = map[string][]string{}, map[string][]string{}, map[string][]string{}
	for i, n := range inv.Nodes {
		if i >= maxRefNodes || n.Status == "offline" {
			continue
		}
		nodePath := "/nodes/" + url.PathEscape(n.Node)
		var ifs []struct {
			Iface string `json:"iface"`
			Type  string `json:"type"`
		}
		if err := cl.get(ctx, nodePath+"/network?type=any_bridge", &ifs); err == nil {
			for _, f := range ifs {
				if strings.Contains(strings.ToLower(f.Type), "bridge") && f.Iface != "" {
					inv.Bridges[n.Node] = append(inv.Bridges[n.Node], common.Truncate(f.Iface, 64))
				}
			}
		}
		var sts []struct {
			Storage string `json:"storage"`
			Content string `json:"content"`
			Active  int    `json:"active"`
			Enabled *int   `json:"enabled"`
		}
		if err := cl.get(ctx, nodePath+"/storage?content=images", &sts); err == nil {
			for _, s := range sts {
				enabled := s.Enabled == nil || *s.Enabled == 1
				if s.Storage != "" && s.Active == 1 && enabled && strings.Contains(s.Content, "images") {
					inv.Storages[n.Node] = append(inv.Storages[n.Node], common.Truncate(s.Storage, 64))
				}
			}
		}
		inv.ISOs[n.Node] = readISOs(ctx, cl, nodePath)
	}
	return inv, nil
}

// Пределы опроса установочных образов: хранилищ с ISO на узел и образов на узел.
const (
	maxISOStorages = 8
	maxISOs        = 500
)

// readISOs — volid образов ISO узла: GET /nodes/{n}/storage?content=iso, затем содержимое каждого
// такого хранилища. Ошибки (нет Datastore.Audit, хранилище недоступно) не прерывают сбор.
func readISOs(ctx context.Context, cl *client, nodePath string) []string {
	var sts []struct {
		Storage string `json:"storage"`
		Content string `json:"content"`
		Active  *int   `json:"active"`
		Enabled *int   `json:"enabled"`
	}
	if err := cl.get(ctx, nodePath+"/storage?content=iso", &sts); err != nil {
		return nil
	}
	var out []string
	polled := 0
	for _, s := range sts {
		usable := (s.Active == nil || *s.Active == 1) && (s.Enabled == nil || *s.Enabled != 0) &&
			strings.Contains(","+s.Content+",", ",iso,") && reStorage.MatchString(s.Storage)
		if !usable || polled >= maxISOStorages {
			continue
		}
		polled++
		var items []struct {
			VolID   string `json:"volid"`
			Content string `json:"content"`
		}
		if err := cl.get(ctx, nodePath+"/storage/"+url.PathEscape(s.Storage)+"/content?content=iso", &items); err != nil {
			continue
		}
		for _, it := range items {
			if len(out) >= maxISOs {
				return out
			}
			if (it.Content == "" || it.Content == "iso") && ValidISO(it.VolID) {
				out = append(out, it.VolID)
			}
		}
	}
	return out
}

// maxRefNodes — сколько узлов опрашивать за справочниками мостов и хранилищ за один сбор.
const maxRefNodes = 32

// refObjects — справочники узла для формы и параметров proxmox.vm.create: шаблоны ВМ (имя или
// vmid), мосты, хранилища образов, установочные ISO (вид iso, volid), узлы кластера. Шаблоны не
// становятся активами типа vm.
func refObjects(inv *Inventory, nodeName string) map[string][]string {
	uniq := func(v []string) []string {
		v = slices.Clone(v)
		sort.Strings(v)
		return slices.Compact(v)
	}
	var tpl, nodes []string
	for _, g := range inv.Guests {
		if g.Template != 1 || g.Node != nodeName {
			continue
		}
		if name := strings.TrimSpace(g.Name); name != "" {
			tpl = append(tpl, common.Truncate(name, 120))
		} else {
			tpl = append(tpl, strconv.Itoa(g.VMID))
		}
	}
	for _, n := range inv.Nodes {
		nodes = append(nodes, common.Truncate(n.Node, 128))
	}
	var isos []string
	for _, v := range inv.ISOs[nodeName] {
		if ValidISO(v) {
			isos = append(isos, v)
		}
	}
	out := map[string][]string{"node": uniq(nodes)}
	for kind, v := range map[string][]string{"vm_template": tpl, "bridge": inv.Bridges[nodeName], "storage": inv.Storages[nodeName], "iso": isos} {
		if len(v) > 0 {
			out[kind] = uniq(v)
		}
	}
	return out
}

type collector struct{ c *Connector }

func (collector) Method() string { return Method }

// Collect — узлы (тип hypervisor) и гостевые системы (тип vm) со связью runs_on. Первый объект —
// узел, к которому подключились (он получает подключение из задания).
func (k collector) Collect(ctx context.Context, t discovery.Target, cred discovery.Credential) (discovery.Observation, error) {
	conn := &inventory.Connection{Method: Method, Address: t.Address, Port: t.Port, CredentialRef: t.CredentialRef, TLSServerName: t.TLSServerName, TLSFingerprint: t.TLSFingerprint}
	inv, err := k.c.Read(ctx, conn, common.FromDiscovery(cred))
	if err != nil {
		return discovery.Observation{}, err
	}
	obs := discovery.Observation{Confidence: 0.95}
	nodes := append([]node(nil), inv.Nodes...)
	sort.SliceStable(nodes, func(i, j int) bool {
		if (nodes[i].Node == inv.Local) != (nodes[j].Node == inv.Local) {
			return nodes[i].Node == inv.Local
		}
		return nodes[i].Node < nodes[j].Node
	})
	if inv.Local == "" && len(nodes) > 1 {
		obs.Warnings = append(obs.Warnings, "cluster status is not readable: the connected node is assumed to be the first one")
	}
	for _, n := range nodes {
		obs.Assets = append(obs.Assets, inventory.Asset{TenantID: t.TenantID, Name: common.Truncate(n.Node, 128), Type: "hypervisor", Source: "discovery",
			Attributes: map[string]string{
				"platform": "proxmox_ve", "version": inv.Version, "node_status": common.Truncate(n.Status, 16),
				"cpus": strconv.Itoa(n.MaxCPU), "memory_mb": strconv.FormatInt(n.MaxMem>>20, 10),
			},
			Objects: refObjects(inv, n.Node)})
	}
	names := map[string]int{}
	for _, g := range inv.Guests {
		if g.Template == 1 {
			continue
		}
		name := strings.TrimSpace(common.Truncate(g.Name, 120))
		if name == "" {
			name = fmt.Sprintf("vm-%d", g.VMID)
		}
		names[strings.ToLower(name)]++
		if names[strings.ToLower(name)] > 1 {
			name = fmt.Sprintf("%s (vmid %d)", name, g.VMID) // одинаковые имена ВМ в кластере различаются по vmid
		}
		kind := "qemu"
		if g.Type == "lxc" {
			kind = "lxc"
		}
		attrs := map[string]string{
			"platform": "proxmox_ve", "vmid": strconv.Itoa(g.VMID), "node": common.Truncate(g.Node, 128), "kind": kind,
			"power_state": common.Truncate(g.Status, 16), "cpus": strconv.Itoa(g.MaxCPU),
			"memory_mb": strconv.FormatInt(g.MaxMem>>20, 10), "disk_gb": strconv.FormatInt(g.MaxDisk>>30, 10),
			"guest_agent": inv.Agent[g.VMID],
		}
		if ips := inv.IPs[g.VMID]; len(ips) > 0 {
			if len(ips) > 8 {
				ips = ips[:8]
			}
			attrs["guest_ip"] = strings.Join(ips, ",")
		}
		obs.Assets = append(obs.Assets, inventory.Asset{TenantID: t.TenantID, Name: name, Type: "vm", Source: "discovery", Attributes: attrs})
		obs.Dependencies = append(obs.Dependencies, discovery.ObservedDependency{SourceName: name, TargetName: g.Node, RelationType: inventory.RelationRunsOn, Confidence: 1})
	}
	return obs, nil
}

// Check — лёгкая проверка связи (версия API и список узлов).
func (c *Connector) Check(ctx context.Context, conn *inventory.Connection, cred gateway.Credential) error {
	cl, err := c.client(conn, cred)
	if err != nil {
		return err
	}
	defer cl.close()
	var nodes []node
	if err := cl.get(ctx, "/nodes", &nodes); err != nil {
		return err
	}
	if len(nodes) == 0 {
		return &discovery.ConnError{Class: inventory.ConnPermission, Err: ErrPermission}
	}
	return nil
}
