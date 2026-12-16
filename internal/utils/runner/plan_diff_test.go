package runner

import (
	"testing"

	tfjson "github.com/hashicorp/terraform-json"
)

func TestPlanSummaryStatus(t *testing.T) {
	_, empty := GetDiff(&tfjson.Plan{})
	_, changed := GetDiff(&tfjson.Plan{ResourceChanges: []*tfjson.ResourceChange{
		{Change: &tfjson.Change{Actions: tfjson.Actions{tfjson.ActionUpdate}}},
	}})
	for _, tt := range []struct{ summary, want string }{
		{empty, "success"},
		{changed, "warning"},
		{"", "error"},
		{"Error getting last Result", "error"},
		{"Plan: incomplete", "error"},
	} {
		if got := PlanSummaryStatus(tt.summary); got != tt.want {
			t.Errorf("PlanSummaryStatus(%q) = %q, want %q", tt.summary, got, tt.want)
		}
	}
}
