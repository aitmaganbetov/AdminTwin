package inventory

import "github.com/aitmaganbetov/admintwin/pkg/identity"

// EngineerScopeTypes — типы активов в области Engineer по scope-атрибуту (§2.1, §2.2 «Просмотр ✓ scope»).
// security и sre — вся инфраструктура tenant (расследования и надёжность требуют полного обзора).
var EngineerScopeTypes = map[string][]string{
	"sysadmin": {"linux_host", "windows_host", "server", "physical_server", "vm", "hypervisor", "docker_host"},
	"devops":   {"docker_host", "kubernetes_cluster", "linux_host", "vm", "application", "service", "web_app", "container"},
	"network":  {"firewall", "wifi_controller", "fortigate", "switch", "router", "load_balancer", "access_point", "network_device", "reverse_proxy"},
	"dba":      {"database", "postgres", "mysql"},
}

// VisibleTo — видит ли субъект актив. Чужой tenant — никогда. Роли просмотра без scope-ограничений
// (Tenant Admin, IT Manager, Compliance Manager, Auditor, Viewer, Super Admin) — все активы tenant.
// Engineer/Operator со scope-атрибутами — только активы своей области; без атрибутов — без ограничения
// (совместимость с IdP, не передающими scopes). Остальные — нет.
func VisibleTo(a identity.Actor, as *Asset) bool {
	if as == nil || as.TenantID != a.TenantID {
		return false
	}
	if a.HasAny(identity.RoleSuperAdmin, identity.RoleTenantAdmin, identity.RoleITManager, identity.RoleComplianceManager,
		identity.RoleAuditor, identity.RoleViewer) {
		return true
	}
	if !a.HasAny(identity.RoleEngineer, identity.RoleOperator) {
		return false
	}
	restricted := false
	for _, sc := range a.Scopes {
		switch sc {
		case "security", "sre":
			return true
		}
		types, ok := EngineerScopeTypes[sc]
		if !ok {
			continue
		}
		restricted = true
		for _, t := range types {
			if t == as.Type {
				return true
			}
		}
	}
	return !restricted
}
