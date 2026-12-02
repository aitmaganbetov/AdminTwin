package agentdesk

import (
	"testing"

	"github.com/aitmaganbetov/admintwin/services/execution-gateway/runbook"
)

func TestApprovalHintMatchesPolicy(t *testing.T) {
	low := &runbook.Spec{Risk: runbook.RiskLow, ChangeTypeDefault: "standard", ModesAllowed: []runbook.Mode{runbook.ModeOperator, runbook.ModeAutonomous}}
	medium := &runbook.Spec{Risk: runbook.RiskMedium, ChangeTypeDefault: "normal", ModesAllowed: []runbook.Mode{runbook.ModeOperator, runbook.ModeAutonomous}}
	cases := []struct {
		mode string
		rb   *runbook.Spec
		want string
	}{
		{"advisor", low, "proposal_only"},
		{"observer", low, "proposal_only"},
		{"operator", low, "policy_decides"},
		{"operator", medium, "requires_approval"},
		{"autonomous", medium, "requires_approval"},
		{"", low, "requires_approval"},
	}
	for _, c := range cases {
		if got := approvalHint(c.mode, c.rb); got != c.want {
			t.Errorf("%s/%s: %s, want %s", c.mode, c.rb.Risk, got, c.want)
		}
	}
}
