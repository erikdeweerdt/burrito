package runner

import (
	"fmt"
	"regexp"

	tfjson "github.com/hashicorp/terraform-json"
)

// Produces a diff summary from the given plan
func GetDiff(plan *tfjson.Plan) (bool, string) {
	delete := 0
	create := 0
	update := 0
	for _, res := range plan.ResourceChanges {
		if res.Change.Actions.Create() {
			create++
		}
		if res.Change.Actions.Delete() {
			delete++
		}
		if res.Change.Actions.Update() {
			update++
		}
		if res.Change.Actions.Replace() {
			create++
			delete++
		}
	}
	diff := false
	if create+delete+update > 0 {
		diff = true
	}
	return diff, fmt.Sprintf("Plan: %d to create, %d to update, %d to delete", create, update, delete)
}

var planSummary = regexp.MustCompile(`^Plan: [0-9]+ to create, [0-9]+ to update, [0-9]+ to delete$`)

// PlanSummaryStatus classifies a short plan result for the dashboard and metrics.
func PlanSummaryStatus(summary string) string {
	if summary == "Plan: 0 to create, 0 to update, 0 to delete" {
		return "success"
	}
	if !planSummary.MatchString(summary) {
		return "error"
	}
	return "warning"
}
