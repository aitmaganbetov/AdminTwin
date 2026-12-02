package connectors

import (
	"github.com/aitmaganbetov/admintwin/connectors/hypervisor"
	gateway "github.com/aitmaganbetov/admintwin/services/execution-gateway"
)

// Факты о ВМ гипервизора (post_check runbook proxmox.vm.create): читаются read-only учёткой
// актива-узла Proxmox, независимо от движка исполнения.
var _ gateway.VMFacts = facts{}

// VMState — состояние ВМ по имени в кластере Proxmox целевого актива.
func (f facts) VMState(tenantID, assetID, name string) (gateway.VMState, error) {
	ctx, cancel := f.ctx()
	defer cancel()
	a, cred, err := f.resolve(ctx, tenantID, assetID, hypervisor.Method)
	if err != nil {
		return gateway.VMState{}, err
	}
	return f.s.pve.VMState(ctx, a.Connection, cred, name)
}
