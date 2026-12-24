package pkgcatalogue_test

import (
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupprogress"
)

// A definitions package carries files for App Auto-Patch, not an app: it has
// no bundle and no app status. Reads that list app deliveries must pass it by.
func TestDefinitionDeliveryIsNotAnAppDelivery(t *testing.T) {
	f := newDefinitionEvidenceFixture(t)

	t.Run("setup progress", func(t *testing.T) {
		setup, err := setupprogress.NewService(f.h.ApplicationPool(), f.service)
		if err != nil {
			t.Fatal(err)
		}
		progress, err := setup.ForEnrolment(f.ctx, f.auditor, f.enrolment.String())
		if err != nil {
			t.Fatalf("setup progress of a Mac with a definitions package: %v", err)
		}
		index := slices.IndexFunc(progress.Tasks, func(task setupprogress.Task) bool { return task.Task == setupprogress.TaskSoftware })
		if index < 0 || progress.Tasks[index].Reason != setupprogress.ReasonSoftwareNotAssigned {
			t.Fatalf("software task = %+v, want none assigned", progress.Tasks)
		}
	})

	t.Run("rollout choices", func(t *testing.T) {
		rollouts, err := cohort.NewService(f.h.ApplicationPool())
		if err != nil {
			t.Fatal(err)
		}
		choices, err := rollouts.Choices(f.ctx, f.owner)
		if err != nil {
			t.Fatalf("rollout choices with a definitions package: %v", err)
		}
		if slices.ContainsFunc(choices.Sources, func(choice cohort.Choice) bool { return choice.ID == f.attempt.String() }) {
			t.Fatal("a definitions package is offered as an app to roll out")
		}
	})
}
