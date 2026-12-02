package gateway

import (
	"fmt"
	"strings"
)

// VMState — состояние ВМ гипервизора по имени (post_check runbook proxmox.vm.create).
type VMState struct {
	Exists     bool
	VMID       int
	Node       string
	Status     string // running | stopped | ...
	Template   bool
	GuestAgent string // ok | unavailable | not_checked
	GuestIPs   []string
}

// VMFacts — факты о ВМ гипервизора. Необязательное расширение Facts: если источник фактов его не
// реализует, проверки proxmox_vm_* проваливаются (fail closed). Факты читаются read-only учёткой актива.
type VMFacts interface {
	VMState(tenantID, assetID, name string) (VMState, error)
}

// checkStep — проверка шага preflight/post_check: сначала проверки ВМ гипервизора (этот файл),
// затем общие проверки (checks.go). Неизвестная проверка — провал (fail closed) в checks.go.
func (g *Gateway) checkStep(req Request, c runbookCheck) (bool, bool, string) {
	if ok, skipped, detail, handled := g.vmCheck(req, c); handled {
		return ok, skipped, detail
	}
	return g.check(req, c)
}

// vmCheck — проверки proxmox_vm_present и proxmox_vm_guest_ip. handled=false — проверка не отсюда.
func (g *Gateway) vmCheck(req Request, c runbookCheck) (ok, skipped bool, detail string, handled bool) {
	switch c.Check {
	case "proxmox_vm_present", "proxmox_vm_guest_ip":
	default:
		return false, false, "", false
	}
	vf, _ := g.Facts.(VMFacts)
	if vf == nil {
		return false, false, "facts provider unavailable", true
	}
	name, _ := req.Params["name"].(string)
	if name == "" {
		return false, false, "parameter name is missing", true
	}
	st, err := vf.VMState(req.TenantID, req.Asset.ID, name)
	if err != nil {
		return false, false, err.Error(), true
	}
	switch c.Check {
	case "proxmox_vm_present":
		if !st.Exists || st.Template {
			return false, false, "VM " + name + " not found on the hypervisor", true
		}
		want := "running"
		if start, ok := req.Params["start"].(bool); ok && !start {
			want = ""
		}
		if want != "" && st.Status != want {
			return false, false, fmt.Sprintf("VM %s (vmid %d) is %s, expected running", name, st.VMID, st.Status), true
		}
		return true, false, fmt.Sprintf("VM %s: vmid %d on %s, %s", name, st.VMID, st.Node, st.Status), true
	default: // proxmox_vm_guest_ip — по возможности: отсутствие данных агента не является ошибкой
		if !st.Exists || st.GuestAgent != "ok" || len(st.GuestIPs) == 0 {
			if c.IfDefined {
				return true, true, "qemu guest agent has not reported addresses yet", true
			}
			return false, false, "qemu guest agent has not reported addresses", true
		}
		detail := "guest addresses: " + strings.Join(st.GuestIPs, ", ")
		if ip, _ := req.Params["ip"].(string); ip != "" && ip != "dhcp" {
			want := strings.SplitN(ip, "/", 2)[0]
			found := false
			for _, a := range st.GuestIPs {
				if a == want {
					found = true
				}
			}
			if !found {
				detail += " (expected " + want + " is not reported yet)"
			}
		}
		return true, false, detail, true
	}
}
