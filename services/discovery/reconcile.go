package discovery

import (
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/aitmaganbetov/admintwin/services/inventory"
)

func assetKey(typ, name string) string { return typ + "|" + strings.ToLower(strings.TrimSpace(name)) }

func addrKey(typ, addr string) string { return typ + "|" + addr }

func round3(f float64) float64 { return math.Round(f*1000) / 1000 }

// normalize приводит наблюдение к виду CMDB: tenant, источник discovery, без атрибутов классификации.
// Discovery никогда не выставляет environment/criticality/owner/data_class — это решение человека (§8.3).
func normalize(tenantID string, t TargetInput, idx int, a inventory.Asset, sc *Scope) (inventory.Asset, []string) {
	var warns []string
	out := inventory.Asset{
		TenantID: tenantID, Name: strings.TrimSpace(a.Name), Type: strings.TrimSpace(a.Type), Objects: a.Objects,
		Reachability: "reachable", Source: "discovery", HealthEndpoint: "", Attributes: cleanAttributes(a.Attributes),
	}
	if a.Connection != nil {
		c := *a.Connection
		out.Connection = &c
	}
	if idx == 0 {
		// Основной объект цели: подключение — из задания (адрес уже проверен по scope).
		out.Connection = &inventory.Connection{Method: t.Method, Address: t.Address, Port: t.Port, CredentialRef: t.CredentialRef, HostKey: t.HostKey, TLSServerName: t.TLSServerName, TLSFingerprint: t.TLSFingerprint}
	} else if out.Connection != nil {
		ip, err := netip.ParseAddr(out.Connection.Address)
		if err != nil || sc == nil || !sc.Contains(ip) {
			warns = append(warns, "connection address outside scope dropped")
			out.Connection = nil
		} else if out.Connection.CredentialRef != t.CredentialRef {
			out.Connection.CredentialRef = "" // ссылку на учётку задаёт только задание
		}
	}
	if out.Connection != nil {
		out.Connection.TLSSkipVerify = false
	}
	return out, warns
}

// cleanAttributes — атрибуты источника — недоверенные данные: ограниченное число и длина, без управляющих символов.
func cleanAttributes(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := map[string]string{}
	keys := slices.Sorted(maps.Keys(in))
	for _, k := range keys {
		if len(out) >= 32 || !attrKeyRe.MatchString(k) {
			continue
		}
		v := strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, strings.ToValidUTF8(in[k], "?"))
		out[k] = truncate(v, 256)
	}
	return out
}

// hostAddrs — адреса, по которым объект может быть сопоставлен: подключения и IP гостевой ОС.
func hostAddrs(a inventory.Asset) []string {
	var out []string
	for _, c := range a.Connections() {
		if c.Address != "" {
			out = append(out, c.Address)
		}
	}
	for _, ip := range strings.Split(a.Attributes["guest_ip"], ",") {
		if ip = strings.TrimSpace(ip); ip != "" {
			out = append(out, ip)
		}
	}
	return out
}

func shortName(n string) string {
	n = strings.ToLower(strings.TrimSpace(n))
	if i := strings.IndexByte(n, '.'); i > 0 {
		if _, err := netip.ParseAddr(n); err != nil {
			n = n[:i]
		}
	}
	return n
}

// matchHost — сопоставление объекта с записью CMDB ДРУГОГО типа, описывающей ту же машину: ВМ из
// гипервизора ↔ Linux-хост по SSH ↔ узел агента сбора. Сначала по адресу (однозначно), затем по
// короткому имени (только единственный кандидат). Возвращает правило: "address" | "name".
func matchHost(existing []inventory.Asset, obs inventory.Asset, claimed map[string]bool) (inventory.Asset, string, bool) {
	if !inventory.HostLike(obs.Type) {
		return inventory.Asset{}, "", false
	}
	oAddrs := hostAddrs(obs)
	var byAddr, byName []inventory.Asset
	for _, e := range existing {
		if !inventory.HostLike(e.Type) || claimed[e.ID] || e.Type == obs.Type && strings.EqualFold(e.Name, obs.Name) {
			continue
		}
		eAddrs := hostAddrs(e)
		hit := false
		for _, x := range oAddrs {
			if slices.Contains(eAddrs, x) {
				hit = true
			}
		}
		if hit {
			byAddr = append(byAddr, e)
		} else if obs.Name != "" && shortName(e.Name) == shortName(obs.Name) {
			byName = append(byName, e)
		}
	}
	if len(byAddr) == 1 {
		return byAddr[0], "address", true
	}
	if len(byAddr) == 0 && len(byName) == 1 {
		return byName[0], "name", true
	}
	return inventory.Asset{}, "", false
}

// mergedType — тип объединённой записи: гипервизор и ВМ точнее, чем «Linux-хост».
func mergedType(cur, obs string) string {
	rank := func(t string) int {
		switch t {
		case "hypervisor":
			return 3
		case "vm":
			return 2
		}
		return 1
	}
	if rank(obs) > rank(cur) {
		return obs
	}
	return cur
}

// reconcile сопоставляет наблюдения с CMDB: new / changed / missing / unchanged, с оценкой confidence.
func (s *Service) reconcile(sc *Scope, results []collected) []Finding {
	tenantID := sc.TenantID
	existing := s.inv.List(tenantID)
	byKey, byAddr := map[string]inventory.Asset{}, map[string]inventory.Asset{}
	for _, a := range existing {
		byKey[assetKey(a.Type, a.Name)] = a
		for _, c := range a.Connections() {
			if c.Address != "" {
				if _, dup := byAddr[addrKey(a.Type, c.Address)]; !dup {
					byAddr[addrKey(a.Type, c.Address)] = a
				}
			}
		}
	}
	var findings []Finding
	seen := map[string]bool{}    // ключи наблюдений
	matched := map[string]bool{} // id активов CMDB, сопоставленных в этом задании
	for _, r := range results {
		if r.err != nil {
			continue
		}
		for i, raw := range r.obs.Assets {
			a, warns := normalize(tenantID, r.target, i, raw, sc)
			conf := r.obs.Confidence
			if a.Type == "" {
				continue // объект без типа не сопоставляется
			}
			if a.Name == "" {
				a.Name = r.target.Address
				conf *= 0.5
				warns = append(warns, "name not reported; address used")
			}
			conf -= 0.05 * float64(len(r.obs.Warnings)+len(warns))
			conf = round3(math.Max(0, math.Min(1, conf)))
			key := assetKey(a.Type, a.Name)
			if seen[key] {
				continue
			}
			seen[key] = true
			f := Finding{Key: key, Name: a.Name, Type: a.Type, Method: r.target.Method, Confidence: conf, Warnings: append(append([]string(nil), r.obs.Warnings...), warns...),
				primary: i == 0, via: r.target.Address, Attributes: a.Attributes, rawName: a.Name}
			if a.Connection != nil {
				f.Address = a.Connection.Address
			} else if ip := strings.TrimSpace(strings.Split(a.Attributes["guest_ip"], ",")[0]); ip != "" {
				f.Address = ip
			}
			for _, d := range r.obs.Dependencies {
				if d.SourceName == raw.Name && d.RelationType == inventory.RelationRunsOn {
					f.HostedOn = d.TargetName
				}
			}
			var cur inventory.Asset
			found, byName := false, false
			if a.Connection != nil {
				cur, found = byAddr[addrKey(a.Type, a.Connection.Address)]
			}
			if !found {
				cur, found = byKey[key]
				byName = found
			}
			if !found {
				// Тот же сервер из другого источника (ВМ гипервизора ↔ хост по SSH): одна запись, не дубль.
				if m, rule, ok := matchHost(existing, a, matched); ok {
					cur, found, byName = m, true, rule == "name"
					f.MergedInto = rule
					a.Name = cur.Name // имя существующей записи не меняется при объединении источников
					f.Name = cur.Name
					if t := mergedType(cur.Type, a.Type); t != cur.Type {
						f.mergeType = t
					}
				}
			}
			var curConn *inventory.Connection
			if found && a.Connection != nil {
				curConn = cur.ConnectionFor(a.Connection.Method)
			}
			if found {
				matched[cur.ID] = true
				f.AssetID = cur.ID
				f.Diff = diff(cur, a, curConn)
				if f.mergeType != "" {
					f.Diff = append(f.Diff, fmt.Sprintf("type: %s -> %s", cur.Type, f.mergeType))
				}
				if len(f.Diff) == 0 {
					f.Change = FindingUnchanged
				} else {
					f.Change = FindingChanged
				}
				f.ClassificationIncomplete = len(cur.ClassificationComplete()) > 0
			} else {
				f.Change = FindingNew
				f.ClassificationIncomplete = true
			}
			f.NeedsConfirmation = (f.Change == FindingNew || f.Change == FindingChanged) && conf < s.cfg.ConfirmThreshold
			if f.MergedInto == "name" && f.Change == FindingChanged {
				// Объединение разных типов только по имени — решение человека (могут быть разные машины).
				f.NeedsConfirmation = true
				f.Warnings = append(f.Warnings, "matched an existing record of another type by name only: confirm that it is the same machine")
			}
			if found && (connectionDiffers(curConn, a.Connection) || (byName && a.Connection != nil)) {
				// Имя сообщает сам сканируемый хост; адрес/учётные данные существующего актива меняет только
				// Tenant Admin (не автор задания) — иначе можно перенаправить production-актив на подставной хост.
				f.ConnectionChange, f.RequiresAdmin, f.NeedsConfirmation = true, true, true
				if f.Change == FindingUnchanged {
					f.Change = FindingChanged
				}
				f.Diff = append(f.Diff, "connection")
				f.Warnings = append(f.Warnings, "connection parameters of an existing asset differ or asset matched by self-reported name only")
			}
			for _, d := range r.obs.Dependencies {
				if d.SourceName == raw.Name {
					f.deps = append(f.deps, d)
				}
			}
			f.observed = a
			findings = append(findings, f)
		}
	}
	// missing: активы CMDB с подключением к успешно опрошенной цели (тем же методом), не найденные в задании.
	for _, r := range results {
		if r.err != nil {
			continue
		}
		for _, a := range existing {
			c := a.ConnectionFor(r.target.Method)
			if matched[a.ID] || c == nil || c.Address != r.target.Address {
				continue
			}
			key := assetKey(a.Type, a.Name)
			if seen[key] {
				continue
			}
			seen[key] = true
			findings = append(findings, Finding{Key: key, Change: FindingMissing, AssetID: a.ID, Name: a.Name, Type: a.Type, Address: c.Address, Method: c.Method, Confidence: round3(r.obs.Confidence), ClassificationIncomplete: len(a.ClassificationComplete()) > 0})
		}
	}
	if findings == nil {
		findings = []Finding{}
	}
	sortFindings(findings)
	return findings
}

func diff(cur, obs inventory.Asset, cc *inventory.Connection) []string {
	var d []string
	if cur.Name != obs.Name {
		d = append(d, fmt.Sprintf("name: %q -> %q", cur.Name, obs.Name))
	}
	if obs.Objects != nil && !objectsEqual(cur.Objects, obs.Objects) {
		d = append(d, "objects changed")
	}
	for k, v := range obs.Attributes {
		if cur.Attributes[k] != v {
			d = append(d, "attributes changed")
			break
		}
	}
	oc := obs.Connection
	switch {
	case cc == nil && oc != nil:
		d = append(d, "connection added")
	case cc != nil && oc != nil:
		if cc.Method != oc.Method || cc.Address != oc.Address || (oc.Port != 0 && cc.Port != oc.Port) {
			d = append(d, fmt.Sprintf("connection: %s://%s:%d -> %s://%s:%d", cc.Method, cc.Address, cc.Port, oc.Method, oc.Address, oc.Port))
		}
		if oc.HostKey != "" && cc.HostKey != oc.HostKey {
			d = append(d, "host key changed")
		}
		if cc.CredentialRef == "" && oc.CredentialRef != "" {
			d = append(d, "credential set") // учётка снята при удалении подключения и задаётся заново
		}
	}
	if cur.Reachability == "unreachable" {
		d = append(d, "reachability: unreachable -> reachable")
	}
	return d
}

func objectsEqual(a, b map[string][]string) bool {
	norm := func(m map[string][]string) map[string][]string {
		out := map[string][]string{}
		for k, v := range m {
			if len(v) == 0 {
				continue
			}
			cp := append([]string(nil), v...)
			sort.Strings(cp)
			out[k] = cp
		}
		return out
	}
	na, nb := norm(a), norm(b)
	if len(na) != len(nb) {
		return false
	}
	for k, v := range na {
		if !slices.Equal(v, nb[k]) {
			return false
		}
	}
	return true
}

// applyConfident применяет к CMDB находки с достаточным confidence.
func (s *Service) applyConfident(job *Job) {
	changed := false
	for i := range job.Findings {
		f := &job.Findings[i]
		if f.NeedsConfirmation || (f.Change != FindingNew && f.Change != FindingChanged) {
			continue
		}
		if err := s.apply(job.TenantID, f, false); err != nil { // автоприменение никогда не меняет подключение
			f.Warnings = append(f.Warnings, "apply failed: "+truncate(err.Error(), 200))
			continue
		}
		changed = true
	}
	// Связи — после записи всех объектов (оба конца должны существовать в CMDB).
	s.applyAllDeps(job)
	if changed && s.OnCMDBChange != nil {
		s.OnCMDBChange()
	}
}

// apply записывает находку в CMDB, сохраняя атрибуты классификации существующего актива.
func (s *Service) apply(tenantID string, f *Finding, allowConnection bool) error {
	obs := f.observed
	switch f.Change {
	case FindingNew:
		obs.ID = newID()
		if err := s.inv.Put(obs); err != nil {
			return err
		}
		f.AssetID = obs.ID
	case FindingChanged:
		cur, ok := s.inv.Get(tenantID, f.AssetID)
		if !ok {
			return fmt.Errorf("asset disappeared from CMDB")
		}
		upd := *cur
		upd.Name = obs.Name
		if f.mergeType != "" {
			upd.Type = f.mergeType
		}
		if obs.Objects != nil {
			upd.Objects = obs.Objects
		}
		if len(obs.Attributes) > 0 {
			if upd.Attributes == nil {
				upd.Attributes = map[string]string{}
			}
			maps.Copy(upd.Attributes, obs.Attributes)
		}
		if obs.Connection != nil {
			c := *obs.Connection
			existing := cur.ConnectionFor(c.Method)
			if c.CredentialRef == "" && existing != nil {
				c.CredentialRef = existing.CredentialRef
			}
			if c.HostKey == "" && existing != nil {
				c.HostKey = existing.HostKey
			}
			if c.TLSFingerprint == "" && existing != nil {
				c.TLSFingerprint = existing.TLSFingerprint
			}
			switch {
			case cur.Connection == nil:
				upd.Connection = &c // первое подключение задаётся при первом обнаружении
			case cur.Connection.Method == c.Method:
				if allowConnection || (cur.Connection.CredentialRef == "" && !connectionDiffers(cur.Connection, &c)) {
					upd.Connection = &c
				}
			case existing == nil || allowConnection:
				// Другой метод к той же машине (SSH к ОС узла гипервизора): дополнительный способ доступа.
				upd.SetAccess(c)
			}
		}
		upd.Reachability = "reachable"
		// Environment, Criticality, DataClass, Owner, LegalHold, Verified — не меняются discovery.
		if err := s.inv.Put(upd); err != nil {
			return err
		}
	default:
		return nil
	}
	f.Applied = true
	return nil
}

// stamp отмечает у объектов CMDB источник обнаружения и состояние связи: успешно опрошенные цели — ok
// (в том числе без изменений), неуспешные — класс ошибки у записей с подключением к этой цели.
// Находки, ожидающие подтверждения человеком, не отмечаются.
func (s *Service) stamp(job *Job, results []collected) {
	now := s.now().UTC()
	for i := range job.Findings {
		f := &job.Findings[i]
		if f.AssetID == "" || f.Change == FindingMissing || !(f.Applied || f.Change == FindingUnchanged) {
			continue
		}
		cur, ok := s.inv.Get(job.TenantID, f.AssetID)
		if !ok {
			continue
		}
		cur.AddSource(inventory.SourceRef{Method: f.Method, Via: f.via, ConnectionID: job.ConnectionID, SeenAt: now})
		if f.primary {
			cur.MarkCheck(inventory.ConnOK, "", now)
		}
		_ = s.inv.Put(*cur)
	}
	for _, r := range results {
		if r.err == nil {
			continue
		}
		class := Classify(r.err)
		for _, a := range s.inv.List(job.TenantID) {
			if c := a.ConnectionFor(r.target.Method); c != nil && c.Address == r.target.Address {
				a.MarkCheck(class, truncate(r.err.Error(), 300), now)
				_ = s.inv.Put(a)
			}
		}
	}
}

func (s *Service) applyAllDeps(job *Job) {
	// Имена, сообщённые источником, → id записей CMDB этого задания (запись могла сохранить своё имя
	// при объединении источников, а связи источник описывает своими именами).
	jobNames := map[string]string{}
	for _, f := range job.Findings {
		if f.AssetID != "" && f.rawName != "" && (f.Applied || f.Change == FindingUnchanged) {
			jobNames[strings.ToLower(f.rawName)] = f.AssetID
		}
	}
	for i := range job.Findings {
		if job.Findings[i].Applied || job.Findings[i].Change == FindingUnchanged {
			s.applyDeps(job.TenantID, &job.Findings[i], jobNames)
		}
	}
}

func (s *Service) applyDeps(tenantID string, f *Finding, jobNames map[string]string) {
	if len(f.deps) == 0 {
		return
	}
	byName := map[string]string{}
	for _, a := range s.inv.List(tenantID) {
		byName[strings.ToLower(a.Name)] = a.ID
	}
	for k, v := range jobNames {
		byName[k] = v
	}
	have := map[string]bool{}
	for _, d := range s.inv.Dependencies(tenantID) {
		have[d.Source+"|"+d.Target+"|"+d.RelationType] = true
	}
	for _, d := range f.deps {
		src, dst := byName[strings.ToLower(d.SourceName)], byName[strings.ToLower(d.TargetName)]
		if strings.EqualFold(d.SourceName, f.rawName) {
			src = f.AssetID // источник связи — сама находка (её имя могло смениться при объединении)
		}
		if src == "" || dst == "" || src == dst || d.RelationType == "" {
			continue
		}
		if have[src+"|"+dst+"|"+d.RelationType] {
			continue
		}
		conf := d.Confidence
		if conf <= 0 || conf > 1 {
			conf = 0.5
		}
		_ = s.inv.AddDependency(inventory.Dependency{TenantID: tenantID, Source: src, Target: dst, RelationType: d.RelationType, Confidence: round3(conf), VerifiedBy: "discovery", DiscoveredAt: time.Now().UTC()})
		have[src+"|"+dst+"|"+d.RelationType] = true
	}
}

// connectionDiffers — изменились ли параметры подключения существующего актива (того же метода).
func connectionDiffers(cur, obs *inventory.Connection) bool {
	if obs == nil {
		return false
	}
	if cur == nil {
		return false // у актива ещё не было подключения этого метода: задаётся при первом обнаружении
	}
	// Учётка, снятая с актива при удалении подключения (CredentialRef пуст), задаётся заново как при
	// первом обнаружении: адрес обязан совпасть, перенаправить актив на другой хост так нельзя.
	return cur.Address != obs.Address || (obs.Port != 0 && cur.Port != obs.Port) ||
		(obs.CredentialRef != "" && cur.CredentialRef != "" && cur.CredentialRef != obs.CredentialRef) ||
		(obs.HostKey != "" && cur.HostKey != obs.HostKey) ||
		(obs.TLSServerName != "" && cur.TLSServerName != obs.TLSServerName) ||
		(obs.TLSFingerprint != "" && cur.TLSFingerprint != obs.TLSFingerprint) || cur.Method != obs.Method
}
