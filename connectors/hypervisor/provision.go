package hypervisor

// Движок исполнения proxmox_api: runbook proxmox.vm.create — создание ВМ одним из двух способов:
//   - template: клонирование шаблона с настройкой через cloud-init;
//   - iso: пустая ВМ с новым диском и установочным ISO, уже лежащим в хранилище Proxmox
//     (cloud-init не применяется: ОС ставит человек через консоль).
// Вызывается только Execution Gateway после согласования ChangeRequest человеком; учётные данные —
// из Lease (Vault), в результат, ошибки и журнал не попадают.
//
// Порядок (template): проверки (всегда, и в dry-run, и перед записью) → GET /cluster/nextid →
// POST /nodes/{узел шаблона}/qemu/{шаблон}/clone (full=1) → ожидание задачи UPID →
// POST .../config (cores, memory, net0, ipconfig0, ciuser, sshkeys) → PUT .../resize (только рост) →
// POST .../status/start → ожидание состояния running.
//
// Порядок (iso): проверки (узел, имя, мост, хранилище образов и место, ISO в содержимом хранилища) →
// GET /cluster/nextid → POST /nodes/{node}/qemu (диск, ide2=ISO как cdrom, boot order) → ожидание
// задачи UPID → POST .../status/start → ожидание running. Для Windows диск на sata0 и сеть e1000
// (у установщика нет драйверов VirtIO); для win11 дополнительно q35, OVMF, efidisk0 и tpmstate0.
//
// Компенсация: если после создания клона (этим запуском) шаг завершился ошибкой, движок удаляет
// именно эту ВМ (DELETE ?purge=1&destroy-unreferenced-disks=1). Принадлежность подтверждается по
// vmid, выданному этому запуску, и имени ВМ (имя заранее проверено на уникальность в кластере);
// без подтверждения ВМ не удаляется. Другие ВМ движок не изменяет.
//
// Минимальные права пользователя или токена Proxmox (дополнительно к PVEAuditor для чтения):
//   - VM.Clone на шаблоне (/vms/{template}) — только template;
//   - VM.Allocate на новой ВМ (/vms или пул) — создание и удаление ВМ при компенсации;
//   - VM.Config.CPU, VM.Config.Memory, VM.Config.Network, VM.Config.Cloudinit, VM.Config.Disk на новой ВМ;
//     для iso также VM.Config.CDROM, VM.Config.Options (ostype, boot, agent), VM.Config.HWType (scsihw,
//     machine, bios);
//   - Datastore.Audit (или Datastore.AllocateSpace) на хранилище с ISO — только iso;
//   - VM.PowerMgmt на новой ВМ (запуск; остановка перед удалением при компенсации);
//   - Datastore.AllocateSpace и Datastore.Audit на целевом хранилище (/storage/{storage});
//   - SDN.Use на мосте (/sdn/zones/localnetwork/{bridge}) — Proxmox VE 8 проверяет его при смене net0;
//   - Sys.Audit на узле (/nodes/{node}) — свободная память и список мостов;
//   - VM.Monitor (PVE 8) или VM.GuestAgent.Audit (PVE 9) — IP от qemu-guest-agent (необязательно).
// Sys.Modify не требуется.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aitmaganbetov/admintwin/services/discovery"
	gateway "github.com/aitmaganbetov/admintwin/services/execution-gateway"
	"github.com/aitmaganbetov/admintwin/services/inventory"
)

// ActionVMCreate — действие движка proxmox_api для runbook proxmox.vm.create.
const ActionVMCreate = "vm_create"

const (
	maxTaskWait  = 15 * time.Minute // предел ожидания одной задачи сверх контекста Gateway
	maxStartWait = 3 * time.Minute  // ожидание состояния running после задачи запуска
	purgeTimeout = 3 * time.Minute  // компенсация выполняется даже после отмены контекста
)

// Ограничения параметров — те же, что в runbook (повторная проверка в движке: защита в глубину).
var (
	reVMName   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reNodeName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	reTemplate = regexp.MustCompile(`^([1-9][0-9]{2,8}|[A-Za-z0-9]([A-Za-z0-9.-]{0,61}[A-Za-z0-9])?)$`)
	reVMID     = regexp.MustCompile(`^[1-9][0-9]{2,8}$`)
	reBridge   = regexp.MustCompile(`^vmbr[0-9]{1,4}$`)
	reStorage  = regexp.MustCompile(`^[A-Za-z]([A-Za-z0-9_.-]{0,62}[A-Za-z0-9])?$`)
	reCIUser   = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	rePassHash = regexp.MustCompile(`^\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$`)
	reSSHKey   = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521) ([A-Za-z0-9+/]{16,}={0,3})( [A-Za-z0-9@._+-]{1,128})?$`)
	reISO      = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,63}:iso/[A-Za-z0-9_.+()-]{1,200}\.iso$`)
	reDiskKey  = regexp.MustCompile(`^(scsi|virtio|sata|ide)[0-9]{1,2}$`)
	reDiskSize = regexp.MustCompile(`(?:^|,)size=([0-9]+(?:\.[0-9]+)?)([KMGT]?)(?:,|$)`)
	reUPID     = regexp.MustCompile(`^UPID:[A-Za-z0-9.-]+:[0-9A-Fa-f]{8}:[0-9A-Fa-f]{8}:[0-9A-Fa-f]{8,}:[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]*:[^/\s]+:$`)
)

// osTypes — допустимые значения ostype Proxmox для установки с ISO.
var osTypes = map[string]bool{"l26": true, "win11": true, "win10": true, "win8": true, "win7": true, "wvista": true, "wxp": true, "w2k": true, "solaris": true, "other": true}

// ValidISO — volid ISO в хранилище Proxmox ("local:iso/имя.iso") без пробелов, запятых и '='
// (значение попадает в строки свойств Proxmox).
func ValidISO(v string) bool { return len(v) <= 270 && reISO.MatchString(v) }

// VMSpec — параметры создания ВМ (после проверки).
type VMSpec struct {
	Name     string
	Node     string // пусто — узел целевого актива
	Template string // имя шаблона или vmid; ровно одно из Template / ISO
	ISO      string // volid установочного ISO ("local:iso/x.iso")
	OSType   string // ostype Proxmox (только с ISO; по умолчанию l26)
	Cores    int64
	MemoryMB int64
	DiskGB   int64 // 0 — размер диска шаблона
	Bridge   string
	IP       string // dhcp | адрес/префикс IPv4
	Gateway  string
	SSHKey   string
	CIUser   string
	PassHash string // хэш SHA-512 crypt пароля cloud-init ($6$…); открытый пароль сюда не попадает
	DNS      string // DNS-серверы через пробел (nameserver); пусто — как у узла Proxmox
	Storage  string // пусто — хранилище диска шаблона (iso: local-lvm или первое хранилище образов узла)
	Start    bool
}

// windows — ostype семейства Windows (установщику нужны sata и e1000 вместо VirtIO).
func (s VMSpec) windows() bool { return strings.HasPrefix(s.OSType, "w") }

// ParseVMSpec проверяет параметры runbook proxmox.vm.create, включая перекрёстные правила
// (ровно одно из template / iso; статический адрес требует gateway из той же подсети; формат и тип
// ключа SSH; с iso — обязателен disk_gb, параметры cloud-init запрещены).
func ParseVMSpec(p map[string]any) (VMSpec, error) {
	var errs []string
	bad := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	str := func(k string, re *regexp.Regexp, required bool) string {
		v, ok := p[k]
		if !ok || v == nil {
			if required {
				bad("%s is required", k)
			}
			return ""
		}
		s, ok := v.(string)
		if !ok || (re != nil && !re.MatchString(s)) {
			bad("%s has an invalid format", k)
			return ""
		}
		return s
	}
	num := func(k string, lo, hi int64, required bool) int64 {
		v, ok := p[k]
		if !ok || v == nil {
			if required {
				bad("%s is required", k)
			}
			return 0
		}
		n, ok := toInt(v)
		if !ok || n < lo || n > hi {
			bad("%s must be an integer in %d..%d", k, lo, hi)
			return 0
		}
		return n
	}
	s := VMSpec{
		Name:     str("name", reVMName, true),
		Node:     str("node", reNodeName, false),
		Template: str("template", reTemplate, false),
		ISO:      str("iso", reISO, false),
		OSType:   str("os_type", nil, false),
		Cores:    num("cores", 1, 64, true),
		MemoryMB: num("memory_mb", 512, 262144, true),
		DiskGB:   num("disk_gb", 1, 4096, false),
		Bridge:   str("bridge", reBridge, true),
		IP:       str("ip", nil, false),
		Gateway:  str("gateway", nil, false),
		SSHKey:   str("ssh_public_key", nil, false),
		CIUser:   str("ci_user", reCIUser, false),
		PassHash: str("ci_password_hash", rePassHash, false),
		DNS:      str("dns", nil, false),
		Storage:  str("storage", reStorage, false),
		Start:    true,
	}
	if v, ok := p["start"]; ok && v != nil {
		b, ok := v.(bool)
		if !ok {
			bad("start must be a boolean")
		}
		s.Start = b
	}
	switch {
	case s.Template != "" && s.ISO != "":
		bad("exactly one of template or iso is required (both are set)")
	case s.Template == "" && s.ISO == "" && p["template"] == nil && p["iso"] == nil:
		bad("exactly one of template or iso is required")
	}
	if s.ISO != "" && len(s.ISO) > 270 {
		bad("iso is too long")
	}
	if s.OSType != "" && !osTypes[s.OSType] {
		bad("os_type must be one of l26, win11, win10, win8, win7, wvista, wxp, w2k, solaris, other")
	}
	if _, set := p["iso"]; set && p["iso"] != nil {
		// Установка с ISO: cloud-init не применяется, адрес гостя назначит установщик (DHCP).
		if p["disk_gb"] == nil {
			bad("disk_gb is required with iso")
		}
		if s.IP != "" && s.IP != "dhcp" {
			bad(`ip must be absent or "dhcp" with iso (cloud-init does not apply)`)
		}
		for _, k := range []string{"gateway", "dns", "ci_user", "ssh_public_key", "ci_password_hash"} {
			if v, ok := p[k]; ok && v != nil {
				bad("%s is not allowed with iso (cloud-init does not apply)", k)
			}
		}
		if s.OSType == "" {
			s.OSType = "l26"
		}
	} else if v, ok := p["os_type"]; ok && v != nil {
		bad("os_type is allowed only with iso")
	}
	if s.IP == "" {
		s.IP = "dhcp"
	}
	if s.IP == "dhcp" {
		if s.Gateway != "" {
			bad("gateway is allowed only with a static ip (CIDR)")
		}
	} else {
		ip, nw, err := net.ParseCIDR(s.IP)
		switch {
		case err != nil || ip.To4() == nil || strings.Contains(s.IP, ":"):
			bad(`ip must be "dhcp" or an IPv4 address with prefix (CIDR), e.g. 10.0.0.15/24`)
		default:
			ones, _ := nw.Mask.Size()
			gw := net.ParseIP(s.Gateway)
			if s.Gateway == "" {
				bad("gateway is required with a static ip")
			} else if gw == nil || gw.To4() == nil || strings.Contains(s.Gateway, ":") {
				bad("gateway must be an IPv4 address")
			} else if !nw.Contains(gw) {
				bad("gateway must be inside the ip subnet")
			} else if gw.Equal(ip) {
				bad("gateway must differ from the VM address")
			}
			if ones < 31 && (ip.Equal(nw.IP) || ip.Equal(broadcast(nw))) {
				bad("ip must not be the network or broadcast address")
			}
		}
	}
	if s.SSHKey != "" {
		if _, err := sshFingerprint(s.SSHKey); err != nil {
			bad("ssh_public_key: %v", err)
		}
	}
	if s.DNS != "" {
		list := strings.Fields(s.DNS)
		if len(list) > 3 || strings.Join(list, " ") != s.DNS {
			bad("dns must be 1-3 IPv4 addresses separated by single spaces")
		} else {
			for _, a := range list {
				if ip := net.ParseIP(a); ip == nil || ip.To4() == nil || strings.Contains(a, ":") {
					bad("dns must contain IPv4 addresses only")
					break
				}
			}
		}
	}
	if len(errs) > 0 {
		return VMSpec{}, fmt.Errorf("invalid parameters: %s", strings.Join(errs, "; "))
	}
	return s, nil
}

func broadcast(n *net.IPNet) net.IP {
	ip := n.IP.To4()
	out := make(net.IP, 4)
	for i := range out {
		out[i] = ip[i] | ^n.Mask[len(n.Mask)-4+i]
	}
	return out
}

func toInt(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int64:
		return x, true
	case float64:
		if x != float64(int64(x)) {
			return 0, false
		}
		return int64(x), true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	}
	return 0, false
}

// sshFingerprint проверяет открытый ключ OpenSSH (тип в тексте совпадает с типом в теле ключа)
// и возвращает «тип SHA256:отпечаток» для отчёта (сам ключ в отчёт не копируется).
func sshFingerprint(key string) (string, error) {
	m := reSSHKey.FindStringSubmatch(key)
	if m == nil {
		return "", errors.New("must be one OpenSSH public key: ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256/384/521 <base64> [comment]")
	}
	blob, err := base64.StdEncoding.DecodeString(m[2])
	if err != nil || len(blob) < 4 {
		return "", errors.New("key body is not valid base64")
	}
	n := binary.BigEndian.Uint32(blob[:4])
	if uint64(n) > uint64(len(blob)-4) || string(blob[4:4+n]) != m[1] {
		return "", errors.New("key type does not match the key body")
	}
	if m[1] == "ssh-ed25519" && len(blob) != 51 {
		return "", errors.New("ed25519 key has a wrong length")
	}
	if m[1] == "ssh-rsa" && len(blob) < 260 {
		return "", errors.New("rsa key is shorter than 2048 bits")
	}
	sum := sha256.Sum256(blob)
	return m[1] + " SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(sum[:]), "="), nil
}

// encodeSSHKeys — значение sshkeys так, как требует API Proxmox: строка URL-кодирована
// (пробел — %20, «+» — %2B), затем ещё раз кодируется формой запроса.
func encodeSSHKeys(keys string) string {
	return strings.ReplaceAll(url.QueryEscape(keys), "+", "%20")
}

// ProvisionEngine — движок исполнения proxmox_api (gateway.Engine).
func (c *Connector) ProvisionEngine() gateway.Engine { return provisionEngine{c} }

type provisionEngine struct{ c *Connector }

// PlanCheck — результат одной проверки.
type PlanCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// TemplateRef — шаблон-источник.
type TemplateRef struct {
	VMID int    `json:"vmid"`
	Name string `json:"name"`
	Node string `json:"node"`
}

// VMPlan — план (dry-run) или итог создания ВМ; это stdout движка и evidence исполнения.
type VMPlan struct {
	Action       string      `json:"action"`
	DryRun       bool        `json:"dry_run"`
	Node         string      `json:"node"`
	Name         string      `json:"name"`
	VMID         int         `json:"vmid,omitempty"`
	Template     TemplateRef `json:"template"`
	Source       string      `json:"source,omitempty"`  // template | iso
	ISO          string      `json:"iso,omitempty"`     // volid установочного ISO
	OSType       string      `json:"os_type,omitempty"` // ostype Proxmox (iso)
	Storage      string      `json:"storage,omitempty"`
	Disk         string      `json:"disk,omitempty"`
	TemplateGB   int64       `json:"template_disk_gb,omitempty"`
	DiskGB       int64       `json:"disk_gb,omitempty"`
	Cores        int64       `json:"cores"`
	MemoryMB     int64       `json:"memory_mb"`
	Bridge       string      `json:"bridge"`
	NetModel     string      `json:"net_model,omitempty"`
	IPConfig     string      `json:"ipconfig0"`
	CIUser       string      `json:"ci_user,omitempty"`
	SSHKey       string      `json:"ssh_key_fingerprint,omitempty"`
	Password     bool        `json:"ci_password_set,omitempty"` // сам хэш в план и evidence не копируется
	DNS          string      `json:"nameserver,omitempty"`
	Start        bool        `json:"start"`
	Checks       []PlanCheck `json:"checks"`
	Steps        []string    `json:"steps,omitempty"`
	Status       string      `json:"status,omitempty"`
	Compensation string      `json:"compensation,omitempty"`
}

func (p *VMPlan) check(name string, ok bool, detail string) bool {
	p.Checks = append(p.Checks, PlanCheck{Name: name, OK: ok, Detail: detail})
	return ok
}

func (p *VMPlan) failed() []string {
	var out []string
	for _, c := range p.Checks {
		if !c.OK {
			out = append(out, c.Name+": "+c.Detail)
		}
	}
	return out
}

func (p *VMPlan) result() gateway.EngineResult {
	b, _ := json.MarshalIndent(p, "", "  ")
	return gateway.EngineResult{Stdout: string(b)}
}

// Execute — gateway.Engine.
func (e provisionEngine) Execute(ctx context.Context, req gateway.EngineRequest) (gateway.EngineResult, error) {
	if req.Action != ActionVMCreate {
		return gateway.EngineResult{}, fmt.Errorf("proxmox_api: unsupported action %q", req.Action)
	}
	spec, err := ParseVMSpec(req.Params)
	if err != nil {
		return gateway.EngineResult{ExitCode: 2}, err
	}
	if req.Asset.Connection == nil || req.Asset.Connection.Method != Method {
		return gateway.EngineResult{}, errors.New("proxmox_api: asset has no proxmox_api connection")
	}
	cl, err := e.c.client(req.Asset.Connection, req.Lease.Credential)
	if err != nil {
		return gateway.EngineResult{}, err
	}
	defer cl.close()
	if spec.Node == "" {
		spec.Node = assetNode(req.Asset)
	}
	r := &run{c: e.c, cl: cl, spec: spec, plan: &VMPlan{Action: ActionVMCreate, DryRun: req.DryRun, Node: spec.Node, Name: spec.Name,
		Cores: spec.Cores, MemoryMB: spec.MemoryMB, Bridge: spec.Bridge, CIUser: spec.CIUser, Start: spec.Start,
		Password: spec.PassHash != "", DNS: spec.DNS, Source: "template", ISO: spec.ISO, OSType: spec.OSType}}
	if spec.ISO != "" {
		r.plan.Source = "iso"
	}
	if err := r.validate(ctx); err != nil {
		r.plan.Status = "validation_failed"
		res := r.plan.result()
		res.ExitCode = 1
		return res, err
	}
	if req.DryRun {
		r.plan.Status = "planned"
		return r.plan.result(), nil
	}
	if err := r.create(ctx); err != nil {
		res := r.plan.result()
		res.ExitCode = 1
		return res, err
	}
	return r.plan.result(), nil
}

// assetNode — узел Proxmox целевого актива: атрибут node, иначе имя актива (discovery называет
// актив-узел именем узла).
func assetNode(a inventory.Asset) string {
	if n := strings.TrimSpace(a.Attributes["node"]); n != "" {
		return n
	}
	return a.Name
}

type run struct {
	c    *Connector
	cl   *client
	spec VMSpec
	plan *VMPlan

	tpl      guest
	diskKey  string
	tplBytes int64
	created  bool // клон создан этим запуском (получен UPID задачи клонирования)
	newID    int
}

type pveConfig map[string]any

func (c pveConfig) str(k string) string {
	v, ok := c[k]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

// validate — проверки без записи: узел, шаблон, уникальность имени, хранилище, память, мост, cloud-init.
func (r *run) validate(ctx context.Context) error {
	s, p := r.spec, r.plan
	if !reNodeName.MatchString(s.Node) {
		p.check("node_exists", false, "target node is not known: set the node parameter")
		return fmt.Errorf("proxmox: validation failed: %s", strings.Join(p.failed(), "; "))
	}
	var nodes []node
	if err := r.cl.get(ctx, "/nodes", &nodes); err != nil {
		return err
	}
	online := false
	for _, n := range nodes {
		if n.Node == s.Node {
			online = n.Status == "online"
			p.check("node_exists", online, map[bool]string{true: "", false: "node " + s.Node + " is " + n.Status}[online])
		}
	}
	if !online && len(p.Checks) == 0 {
		p.check("node_exists", false, "node "+s.Node+" is not in the cluster")
	}

	var guests []guest
	if err := r.cl.get(ctx, "/cluster/resources?type=vm", &guests); err != nil {
		return err
	}
	var matches []guest
	for _, g := range guests {
		if g.Type != "qemu" || s.ISO != "" {
			continue
		}
		if (reVMID.MatchString(s.Template) && strconv.Itoa(g.VMID) == s.Template) || (!reVMID.MatchString(s.Template) && strings.EqualFold(g.Name, s.Template)) {
			matches = append(matches, g)
		}
	}
	tplOK := false
	switch {
	case s.ISO != "":
		// Установка с ISO: шаблон не используется.
	case len(matches) == 0:
		p.check("template_exists", false, "template "+s.Template+" not found in the cluster")
	case len(matches) > 1:
		p.check("template_exists", false, "template name "+s.Template+" is ambiguous: use the vmid")
	case matches[0].Template != 1:
		p.check("template_exists", false, fmt.Sprintf("VM %d (%s) is not a template", matches[0].VMID, matches[0].Name))
	default:
		r.tpl = matches[0]
		p.Template = TemplateRef{VMID: r.tpl.VMID, Name: r.tpl.Name, Node: r.tpl.Node}
		tplOK = p.check("template_exists", true, fmt.Sprintf("vmid %d on %s", r.tpl.VMID, r.tpl.Node))
	}

	dup := ""
	for _, g := range guests {
		if strings.EqualFold(strings.TrimSpace(g.Name), s.Name) {
			dup = fmt.Sprintf("name %s is already used by %s %d on %s", s.Name, g.Type, g.VMID, g.Node)
			break
		}
	}
	p.check("name_unique", dup == "", dup)

	storage := s.Storage
	if tplOK {
		var cfg pveConfig
		if err := r.cl.get(ctx, fmt.Sprintf("/nodes/%s/qemu/%d/config", url.PathEscape(r.tpl.Node), r.tpl.VMID), &cfg); err != nil {
			return err
		}
		if cfg.str("template") != "1" {
			p.check("template_config", false, "template flag is not set in the VM config")
		}
		key, val := bootDisk(cfg)
		size := diskBytes(val)
		if key == "" || size <= 0 {
			p.check("template_disk", false, "template has no boot disk with a known size")
		} else {
			r.diskKey, r.tplBytes = key, size
			p.Disk, p.TemplateGB = key, ceilGB(size)
			if storage == "" {
				storage = strings.SplitN(val, ":", 2)[0]
			}
			final := p.TemplateGB
			if s.DiskGB > 0 && s.DiskGB < p.TemplateGB {
				p.check("disk_grow_only", false, fmt.Sprintf("disk_gb %d is smaller than the template disk %d GB (only growing is allowed)", s.DiskGB, p.TemplateGB))
			} else if s.DiskGB > final {
				final = s.DiskGB
			}
			p.DiskGB = final
		}
		ci := false
		for k := range cfg {
			if reDiskKey.MatchString(k) && strings.Contains(cfg.str(k), "cloudinit") {
				ci = true
			}
		}
		p.check("template_cloud_init", ci, map[bool]string{true: "", false: "template has no cloud-init drive"}[ci])
		p.NetModel = netModel(cfg.str("net0"))
		if p.NetModel == "" {
			p.check("template_network", false, "template has no net0 interface")
		}
	}
	if s.ISO != "" {
		r.diskKey = "scsi0"
		p.NetModel = "virtio"
		if s.windows() {
			r.diskKey, p.NetModel = "sata0", "e1000"
		}
		p.Disk, p.DiskGB = r.diskKey, s.DiskGB
	}

	if online {
		nodePath := "/nodes/" + url.PathEscape(s.Node)
		if s.ISO != "" {
			if storage == "" {
				st, err := r.pickImageStorage(ctx, nodePath)
				if err != nil {
					return err
				}
				storage = st
			}
			if err := r.checkISO(ctx, nodePath); err != nil {
				return err
			}
		}
		p.Storage = storage
		if storage != "" && reStorage.MatchString(storage) {
			var st struct {
				Active  *int   `json:"active"`
				Enabled *int   `json:"enabled"`
				Content string `json:"content"`
				Avail   int64  `json:"avail"`
			}
			if err := r.cl.get(ctx, nodePath+"/storage/"+url.PathEscape(storage)+"/status", &st); err != nil {
				var ae *APIError
				if errors.As(err, &ae) || strings.Contains(err.Error(), "unexpected status") {
					p.check("storage_capacity", false, "storage "+storage+" is not available on node "+s.Node)
				} else {
					return err
				}
			} else {
				need := p.DiskGB << 30
				switch {
				case (st.Active != nil && *st.Active != 1) || (st.Enabled != nil && *st.Enabled == 0):
					p.check("storage_capacity", false, "storage "+storage+" is not active")
				case !strings.Contains(","+st.Content+",", ",images,"):
					p.check("storage_capacity", false, "storage "+storage+" does not hold VM images")
				case st.Avail < need:
					p.check("storage_capacity", false, fmt.Sprintf("storage %s has %d GB free, %d GB required", storage, st.Avail>>30, p.DiskGB))
				default:
					p.check("storage_capacity", true, fmt.Sprintf("%s: %d GB free, %d GB required", storage, st.Avail>>30, p.DiskGB))
				}
			}
		} else if tplOK {
			p.check("storage_capacity", false, "target storage is not known")
		} else if s.ISO != "" {
			p.check("storage_capacity", false, "node "+s.Node+" has no active storage for VM images: set the storage parameter")
		}

		if s.Start {
			var ns struct {
				Memory struct {
					Free  int64 `json:"free"`
					Total int64 `json:"total"`
				} `json:"memory"`
			}
			if err := r.cl.get(ctx, nodePath+"/status", &ns); err != nil {
				return err
			}
			ok := ns.Memory.Free >= s.MemoryMB<<20
			p.check("node_memory", ok, fmt.Sprintf("node %s: %d MB free, %d MB required", s.Node, ns.Memory.Free>>20, s.MemoryMB))
		}

		var ifs []struct {
			Iface string `json:"iface"`
			Type  string `json:"type"`
		}
		if err := r.cl.get(ctx, nodePath+"/network?type=any_bridge", &ifs); err != nil {
			return err
		}
		found := false
		for _, i := range ifs {
			if i.Iface == s.Bridge && strings.Contains(i.Type, "bridge") {
				found = true
			}
		}
		p.check("bridge_exists", found, map[bool]string{true: "", false: "bridge " + s.Bridge + " does not exist on node " + s.Node}[found])
	}

	p.Storage = storage
	if s.ISO == "" {
		p.IPConfig = ipConfig(s)
	}
	if s.SSHKey != "" {
		p.SSHKey, _ = sshFingerprint(s.SSHKey)
	}
	if f := p.failed(); len(f) > 0 {
		return fmt.Errorf("proxmox: validation failed: %s", strings.Join(f, "; "))
	}
	return nil
}

// pickImageStorage — хранилище для диска ВМ с ISO, если storage не задан: local-lvm, если это активное
// хранилище образов узла, иначе первое такое хранилище. Пусто — подходящего нет (проверка не пройдёт).
func (r *run) pickImageStorage(ctx context.Context, nodePath string) (string, error) {
	var sts []struct {
		Storage string `json:"storage"`
		Content string `json:"content"`
		Active  *int   `json:"active"`
		Enabled *int   `json:"enabled"`
	}
	if err := r.cl.get(ctx, nodePath+"/storage?content=images", &sts); err != nil {
		if readRefused(err) {
			return "", nil // нет прав или список недоступен — проверка storage_capacity не пройдёт
		}
		return "", err
	}
	var first string
	for _, st := range sts {
		usable := (st.Active == nil || *st.Active == 1) && (st.Enabled == nil || *st.Enabled != 0) &&
			strings.Contains(","+st.Content+",", ",images,") && reStorage.MatchString(st.Storage)
		if !usable {
			continue
		}
		if st.Storage == "local-lvm" {
			return st.Storage, nil
		}
		if first == "" {
			first = st.Storage
		}
	}
	return first, nil
}

// checkISO — volid ISO есть в содержимом своего хранилища на узле (GET .../storage/{s}/content?content=iso).
func (r *run) checkISO(ctx context.Context, nodePath string) error {
	iso := r.spec.ISO
	sid := strings.SplitN(iso, ":", 2)[0]
	var items []struct {
		VolID   string `json:"volid"`
		Content string `json:"content"`
	}
	if err := r.cl.get(ctx, nodePath+"/storage/"+url.PathEscape(sid)+"/content?content=iso", &items); err != nil {
		if readRefused(err) {
			r.plan.check("iso_exists", false, "storage "+sid+" with ISO images is not available on node "+r.spec.Node)
			return nil
		}
		return err
	}
	for _, it := range items {
		if it.VolID == iso && (it.Content == "" || it.Content == "iso") {
			r.plan.check("iso_exists", true, iso)
			return nil
		}
	}
	r.plan.check("iso_exists", false, "ISO "+iso+" not found in storage "+sid+" on node "+r.spec.Node)
	return nil
}

// readRefused — Proxmox отказал в чтении (нет объекта или прав): это провал проверки, а не сбой связи.
func readRefused(err error) bool {
	var ae *APIError
	var ce *discovery.ConnError
	return errors.As(err, &ae) || (errors.As(err, &ce) && ce.Class == inventory.ConnPermission) || strings.Contains(err.Error(), "unexpected status")
}

func ipConfig(s VMSpec) string {
	if s.IP == "dhcp" {
		return "ip=dhcp"
	}
	return "ip=" + s.IP + ",gw=" + s.Gateway
}

// bootDisk — ключ и значение загрузочного диска: первый диск из boot order, иначе bootdisk,
// иначе первый из scsi0/virtio0/sata0/ide0. Приводы CD-ROM и cloud-init не считаются.
func bootDisk(cfg pveConfig) (string, string) {
	isDisk := func(k string) bool {
		v := cfg.str(k)
		return reDiskKey.MatchString(k) && v != "" && !strings.Contains(v, "media=cdrom") && !strings.Contains(v, "cloudinit")
	}
	if b := cfg.str("boot"); strings.HasPrefix(b, "order=") {
		for _, k := range strings.Split(strings.TrimPrefix(b, "order="), ";") {
			if isDisk(k) {
				return k, cfg.str(k)
			}
		}
	}
	if k := cfg.str("bootdisk"); isDisk(k) {
		return k, cfg.str(k)
	}
	keys := make([]string, 0, len(cfg))
	for k := range cfg {
		if isDisk(k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, pref := range []string{"scsi", "virtio", "sata", "ide"} {
		for _, k := range keys {
			if strings.HasPrefix(k, pref) {
				return k, cfg.str(k)
			}
		}
	}
	return "", ""
}

// diskBytes — размер из «...,size=32G».
func diskBytes(v string) int64 {
	m := reDiskSize.FindStringSubmatch(v)
	if m == nil {
		return 0
	}
	f, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0
	}
	mul := map[string]float64{"": 1, "K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}[m[2]]
	return int64(f * mul)
}

func ceilGB(b int64) int64 { return (b + (1 << 30) - 1) >> 30 }

// netModel — модель сетевого адаптера из «virtio=BC:24:11:..,bridge=vmbr0».
func netModel(v string) string {
	first := strings.SplitN(v, ",", 2)[0]
	if i := strings.Index(first, "="); i > 0 {
		first = first[:i]
	}
	if first == "" || strings.Contains(first, "bridge") {
		return ""
	}
	return first
}

// withBridge — net0 с заменой моста; модель, MAC и прочие опции сохраняются.
func withBridge(net0, bridge string) string {
	parts := strings.Split(net0, ",")
	done := false
	for i, p := range parts {
		if strings.HasPrefix(p, "bridge=") {
			parts[i] = "bridge=" + bridge
			done = true
		}
	}
	if !done {
		parts = append(parts, "bridge="+bridge)
	}
	return strings.Join(parts, ",")
}

// create — запись. Любая ошибка после создания ВМ (клона или пустой ВМ с ISO) ведёт к удалению
// именно этой ВМ (compensate).
func (r *run) create(ctx context.Context) (err error) {
	s, p := r.spec, r.plan
	defer func() {
		if err != nil {
			p.Status = "failed"
			if r.newID != 0 {
				p.Compensation = r.compensate(ctx)
				err = fmt.Errorf("%w (compensation: %s)", err, p.Compensation)
			}
		}
	}()
	var raw json.RawMessage
	if err := r.cl.get(ctx, "/cluster/nextid", &raw); err != nil {
		return err
	}
	id, err := strconv.Atoi(strings.Trim(string(raw), `"`))
	if err != nil || id < 100 {
		return errors.New("proxmox: malformed /cluster/nextid response")
	}
	vmPath := fmt.Sprintf("/nodes/%s/qemu/%d", url.PathEscape(s.Node), id)
	if s.ISO != "" {
		if err := r.createFromISO(ctx, id, vmPath); err != nil {
			return err
		}
		return r.startVM(ctx, vmPath)
	}
	form := url.Values{"newid": {strconv.Itoa(id)}, "name": {s.Name}, "full": {"1"}}
	if s.Node != r.tpl.Node {
		form.Set("target", s.Node)
	}
	if s.Storage != "" {
		form.Set("storage", s.Storage)
	}
	var upid string
	cloneErr := r.cl.do(ctx, http.MethodPost, fmt.Sprintf("/nodes/%s/qemu/%d/clone", url.PathEscape(r.tpl.Node), r.tpl.VMID), form, &upid)
	var ae *APIError
	if cloneErr != nil && errors.As(cloneErr, &ae) {
		// Proxmox отказал синхронно (например, vmid занят): клон не создан, удалять нечего.
		return fmt.Errorf("clone: %w", cloneErr)
	}
	// С этого момента клон мог быть создан (в том числе при обрыве связи): компенсация проверит
	// принадлежность по vmid и имени.
	r.newID, p.VMID = id, id
	if cloneErr != nil {
		return fmt.Errorf("clone: %w", cloneErr)
	}
	r.created = true
	if err := r.waitTask(ctx, r.tpl.Node, upid); err != nil {
		return fmt.Errorf("clone: %w", err)
	}
	p.Steps = append(p.Steps, fmt.Sprintf("cloned template %d to vmid %d", r.tpl.VMID, id))

	var cfg pveConfig
	if err := r.cl.get(ctx, vmPath+"/config", &cfg); err != nil {
		return fmt.Errorf("read clone config: %w", err)
	}
	if cfg.str("name") != s.Name {
		return errors.New("proxmox: the clone does not carry the requested name")
	}
	net0 := cfg.str("net0")
	if net0 == "" {
		return errors.New("proxmox: the clone has no net0 interface")
	}
	cf := url.Values{
		"cores":     {strconv.FormatInt(s.Cores, 10)},
		"memory":    {strconv.FormatInt(s.MemoryMB, 10)},
		"net0":      {withBridge(net0, s.Bridge)},
		"ipconfig0": {p.IPConfig},
	}
	if s.CIUser != "" {
		cf.Set("ciuser", s.CIUser)
	}
	if s.SSHKey != "" {
		cf.Set("sshkeys", encodeSSHKeys(s.SSHKey))
	}
	if s.PassHash != "" {
		cf.Set("cipassword", s.PassHash) // Proxmox хранит уже хэшированный пароль как есть
	}
	if s.DNS != "" {
		cf.Set("nameserver", s.DNS)
	}
	if err := r.writeMaybeTask(ctx, http.MethodPost, vmPath+"/config", cf); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	p.Steps = append(p.Steps, "applied cores, memory, net0, cloud-init settings")

	if p.DiskGB > p.TemplateGB || (p.DiskGB<<30) > r.tplBytes {
		if err := r.writeMaybeTask(ctx, http.MethodPut, vmPath+"/resize", url.Values{"disk": {r.diskKey}, "size": {fmt.Sprintf("%dG", p.DiskGB)}}); err != nil {
			return fmt.Errorf("resize: %w", err)
		}
		p.Steps = append(p.Steps, fmt.Sprintf("resized %s to %d GB", r.diskKey, p.DiskGB))
	}
	return r.startVM(ctx, vmPath)
}

// isoCreateForm — параметры POST /nodes/{node}/qemu для пустой ВМ с установочным ISO.
func isoCreateForm(s VMSpec, id int, storage, diskKey, model string) url.Values {
	disk := fmt.Sprintf("%s:%d", storage, s.DiskGB)
	if diskKey == "scsi0" {
		disk += ",iothread=1"
	}
	f := url.Values{
		"vmid":    {strconv.Itoa(id)},
		"name":    {s.Name},
		"cores":   {strconv.FormatInt(s.Cores, 10)},
		"sockets": {"1"},
		"cpu":     {"x86-64-v2-AES"},
		"memory":  {strconv.FormatInt(s.MemoryMB, 10)},
		"ostype":  {s.OSType},
		"scsihw":  {"virtio-scsi-single"},
		"net0":    {model + ",bridge=" + s.Bridge + ",firewall=1"},
		"ide2":    {s.ISO + ",media=cdrom"},
		"boot":    {"order=" + diskKey + ";ide2;net0"},
		"agent":   {"enabled=1"},
		diskKey:   {disk},
	}
	if s.OSType == "win11" {
		// Windows 11 требует UEFI (Secure Boot) и TPM 2.0.
		f.Set("machine", "q35")
		f.Set("bios", "ovmf")
		f.Set("efidisk0", storage+":1,efitype=4m,pre-enrolled-keys=1")
		f.Set("tpmstate0", storage+":1,version=v2.0")
	}
	return f
}

// createFromISO — POST /nodes/{node}/qemu: пустая ВМ с новым диском и ISO в ide2 (cdrom).
func (r *run) createFromISO(ctx context.Context, id int, vmPath string) error {
	s, p := r.spec, r.plan
	form := isoCreateForm(s, id, p.Storage, r.diskKey, p.NetModel)
	var raw json.RawMessage
	createErr := r.cl.do(ctx, http.MethodPost, "/nodes/"+url.PathEscape(s.Node)+"/qemu", form, &raw)
	var ae *APIError
	if createErr != nil && errors.As(createErr, &ae) {
		// Proxmox отказал синхронно (нет прав, vmid занят, неверный параметр): ВМ не создана.
		return fmt.Errorf("create: %w", createErr)
	}
	// С этого момента ВМ могла быть создана: компенсация проверит принадлежность по vmid и имени.
	r.newID, p.VMID = id, id
	if createErr != nil {
		return fmt.Errorf("create: %w", createErr)
	}
	r.created = true
	var upid string
	if json.Unmarshal(raw, &upid) == nil && strings.HasPrefix(upid, "UPID:") {
		if err := r.waitTask(ctx, s.Node, upid); err != nil {
			return fmt.Errorf("create: %w", err)
		}
	}
	var cfg pveConfig
	if err := r.cl.get(ctx, vmPath+"/config", &cfg); err != nil {
		return fmt.Errorf("read VM config: %w", err)
	}
	if cfg.str("name") != s.Name {
		return errors.New("proxmox: the new VM does not carry the requested name")
	}
	p.Steps = append(p.Steps, fmt.Sprintf("created vmid %d (%s %d GB on %s, ostype %s) with ISO %s", id, r.diskKey, s.DiskGB, p.Storage, s.OSType, s.ISO))
	return nil
}

// startVM — запуск (если start=true) и ожидание running; иначе ВМ остаётся выключенной.
func (r *run) startVM(ctx context.Context, vmPath string) error {
	s, p := r.spec, r.plan
	if !s.Start {
		p.Status = "stopped"
		return nil
	}
	if err := r.writeMaybeTask(ctx, http.MethodPost, vmPath+"/status/start", url.Values{}); err != nil {
		return fmt.Errorf("start: %w", err)
	}
	if err := r.waitRunning(ctx, vmPath); err != nil {
		return err
	}
	p.Steps = append(p.Steps, "started")
	p.Status = "running"
	return nil
}

// writeMaybeTask — запрос записи; если Proxmox вернул UPID (асинхронная операция), ждёт задачу.
func (r *run) writeMaybeTask(ctx context.Context, method, path string, form url.Values) error {
	var raw json.RawMessage
	if err := r.cl.do(ctx, method, path, form, &raw); err != nil {
		return err
	}
	var upid string
	if json.Unmarshal(raw, &upid) == nil && strings.HasPrefix(upid, "UPID:") {
		return r.waitTask(ctx, r.spec.Node, upid)
	}
	return nil
}

// waitTask — ограниченный опрос /nodes/{node}/tasks/{upid}/status до завершения; учитывает ctx.
func (r *run) waitTask(ctx context.Context, node, upid string) error {
	if !reUPID.MatchString(upid) {
		return errors.New("proxmox: malformed task id (UPID)")
	}
	if parts := strings.Split(upid, ":"); len(parts) > 1 && reNodeName.MatchString(parts[1]) {
		node = parts[1] // задача выполняется на узле из UPID
	}
	deadline := time.Now().Add(maxTaskWait)
	path := "/nodes/" + url.PathEscape(node) + "/tasks/" + url.PathEscape(upid) + "/status"
	for {
		var st struct {
			Status     string `json:"status"`
			ExitStatus string `json:"exitstatus"`
		}
		if err := r.cl.get(ctx, path, &st); err != nil {
			return err
		}
		if st.Status == "stopped" {
			if st.ExitStatus == "OK" || strings.HasPrefix(st.ExitStatus, "WARNINGS") {
				return nil
			}
			return fmt.Errorf("proxmox task failed: %s", sanitize(st.ExitStatus))
		}
		if time.Now().After(deadline) {
			return errors.New("proxmox: task did not finish in time")
		}
		if err := sleep(ctx, r.c.o.TaskPoll); err != nil {
			return err
		}
	}
}

// waitRunning — ожидание status=running после запуска (ограничено maxStartWait и ctx).
func (r *run) waitRunning(ctx context.Context, vmPath string) error {
	deadline := time.Now().Add(maxStartWait)
	for {
		var st struct {
			Status string `json:"status"`
		}
		if err := r.cl.get(ctx, vmPath+"/status/current", &st); err != nil {
			return err
		}
		if st.Status == "running" {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("proxmox: VM did not reach the running state in time")
		}
		if err := sleep(ctx, r.c.o.TaskPoll); err != nil {
			return err
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func sanitize(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 {
			return ' '
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// compensate удаляет ВМ, созданную этим запуском. Выполняется и после отмены контекста Gateway
// (с собственным пределом времени). ВМ удаляется только если её vmid выдан этому запуску, имя
// совпадает с запрошенным и это не шаблон; иначе — отказ с требованием ручной проверки.
func (r *run) compensate(parent context.Context) string {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), purgeTimeout)
	defer cancel()
	id := r.newID
	vmPath := fmt.Sprintf("/nodes/%s/qemu/%d", url.PathEscape(r.spec.Node), id)
	var cfg pveConfig
	if err := r.cl.get(ctx, vmPath+"/config", &cfg); err != nil {
		var guests []guest
		if gerr := r.cl.get(ctx, "/cluster/resources?type=vm", &guests); gerr == nil {
			for _, g := range guests {
				if g.VMID == id {
					return fmt.Sprintf("vmid %d exists but its config is not readable: manual review required", id)
				}
			}
			return fmt.Sprintf("vmid %d was not created: nothing to remove", id)
		}
		return fmt.Sprintf("state of vmid %d is unknown: manual review required", id)
	}
	if cfg.str("name") != r.spec.Name || cfg.str("template") == "1" {
		return fmt.Sprintf("vmid %d is not the VM created by this run: left untouched, manual review required", id)
	}
	var st struct {
		Status string `json:"status"`
	}
	if err := r.cl.get(ctx, vmPath+"/status/current", &st); err != nil {
		return fmt.Sprintf("purge of vmid %d failed (status unknown): manual review required", id)
	}
	if st.Status == "running" {
		if err := r.writeMaybeTask(ctx, http.MethodPost, vmPath+"/status/stop", url.Values{}); err != nil {
			return fmt.Sprintf("purge of vmid %d failed (stop: %s): manual review required", id, sanitize(err.Error()))
		}
	}
	if err := r.writeMaybeTask(ctx, http.MethodDelete, vmPath, url.Values{"purge": {"1"}, "destroy-unreferenced-disks": {"1"}}); err != nil {
		return fmt.Sprintf("purge of vmid %d failed (%s): manual review required", id, sanitize(err.Error()))
	}
	r.plan.Steps = append(r.plan.Steps, fmt.Sprintf("compensation: destroyed vmid %d with purge", id))
	return fmt.Sprintf("vmid %d created by this run was destroyed (purge)", id)
}

// VMState — состояние ВМ по имени (post_check runbook proxmox.vm.create; read-only учётка).
func (c *Connector) VMState(ctx context.Context, conn *inventory.Connection, cred gateway.Credential, name string) (gateway.VMState, error) {
	cl, err := c.client(conn, cred)
	if err != nil {
		return gateway.VMState{}, err
	}
	defer cl.close()
	var guests []guest
	if err := cl.get(ctx, "/cluster/resources?type=vm", &guests); err != nil {
		return gateway.VMState{}, err
	}
	var found []guest
	for _, g := range guests {
		if g.Type == "qemu" && strings.EqualFold(strings.TrimSpace(g.Name), name) {
			found = append(found, g)
		}
	}
	if len(found) == 0 {
		return gateway.VMState{}, nil
	}
	if len(found) > 1 {
		return gateway.VMState{}, fmt.Errorf("proxmox: %d VMs are named %s", len(found), name)
	}
	g := found[0]
	st := gateway.VMState{Exists: true, VMID: g.VMID, Node: g.Node, Status: g.Status, Template: g.Template == 1, GuestAgent: "not_checked"}
	// /cluster/resources — кэш pvestatd (обновляется раз в ~10 с): сразу после запуска там ещё
	// stopped. Точный статус — status/current самой ВМ.
	if g.Template != 1 {
		var cur struct {
			Status string `json:"status"`
		}
		if err := cl.get(ctx, fmt.Sprintf("/nodes/%s/qemu/%d/status/current", url.PathEscape(g.Node), g.VMID), &cur); err == nil && cur.Status != "" {
			st.Status = cur.Status
		}
	}
	if st.Status != "running" || g.Template == 1 {
		return st, nil
	}
	var res struct {
		Result []struct {
			Name string `json:"name"`
			IPs  []struct {
				Addr string `json:"ip-address"`
			} `json:"ip-addresses"`
		} `json:"result"`
	}
	if err := cl.get(ctx, fmt.Sprintf("/nodes/%s/qemu/%d/agent/network-get-interfaces", url.PathEscape(g.Node), g.VMID), &res); err != nil {
		st.GuestAgent = "unavailable"
		return st, nil
	}
	st.GuestAgent = "ok"
	for _, ifc := range res.Result {
		if ifc.Name == "lo" {
			continue
		}
		for _, ip := range ifc.IPs {
			if a := net.ParseIP(ip.Addr); a != nil && !a.IsLoopback() && !a.IsLinkLocalUnicast() && len(st.GuestIPs) < 8 {
				st.GuestIPs = append(st.GuestIPs, a.String())
			}
		}
	}
	return st, nil
}
