package statusfacts

import (
	"encoding/json"
	"errors"
	"time"
)

// SecurityBaseline is a versioned native-observation seam for posture consumers.
// It makes no freshness, compliance, exception or policy-enforcement decision.
type SecurityBaseline struct {
	SchemaVersion int                          `json:"schemaVersion"`
	Controls      []SecurityControlObservation `json:"controls"`
}
type SecurityControlObservation struct {
	Control      string                         `json:"control"`
	Source       string                         `json:"source"`
	Availability string                         `json:"availability"`
	Reason       *string                        `json:"reason"`
	Provenance   *SecurityObservationProvenance `json:"provenance"`
	Value        *SecurityControlValue          `json:"value"`
}
type SecurityObservationProvenance struct {
	Path       string    `json:"path"`
	ObservedAt time.Time `json:"observedAt"`
	ReportID   *string   `json:"reportId"`
}
type SecurityControlValue struct {
	Registrations *[]BackgroundTask `json:"registrations,omitempty"`
	Firewall      *FirewallSettings `json:"firewall,omitempty"`
}

// InventoryWitness must come from an already-authorized, enrolment-owned read.
// Command custody is retained by the inventory row, not relabelled as a DDM ID.
type InventoryWitness struct {
	Path       string
	Source     string
	ObservedAt time.Time
	Value      json.RawMessage
}

var securityControlNames = []string{"passcode", "disk-management", "background-tasks", "firewall", "gatekeeper", "system-extension", "managed-login-item", "notifications"}

func BuildSecurityBaseline(document DeviceFacts, inventory []InventoryWitness) (SecurityBaseline, error) {
	upgraded, err := Upgrade(document)
	if err != nil {
		return SecurityBaseline{}, err
	}
	result := SecurityBaseline{SchemaVersion: 1, Controls: make([]SecurityControlObservation, 0, 8)}
	for _, name := range securityControlNames {
		reason := "unsupported-apple-resulting-state"
		observation := SecurityControlObservation{Control: name, Source: "none", Availability: "unavailable", Reason: &reason}
		switch name {
		case "background-tasks", "managed-login-item":
			observation.Source = "ddm"
			observation.Availability = "unreported"
			absent := "no-resulting-observation"
			observation.Reason = &absent
			for _, status := range upgraded.Items {
				if status.StatusItem != "services.background-task" || status.State == "unreported" {
					continue
				}
				observation.Availability = status.State
				observation.Provenance = &SecurityObservationProvenance{Path: status.StatusItem, ObservedAt: *status.ObservedAt, ReportID: status.ReportID}
				observation.Reason = nil
				if status.State == "invalid" {
					reason := "invalid-resulting-observation"
					observation.Reason = &reason
				}
				if status.State == "partial" {
					reason := "incomplete-registration-observation"
					observation.Reason = &reason
				}
				var tasks []BackgroundTask
				if json.Unmarshal(status.Value, &tasks) != nil || tasks == nil {
					return SecurityBaseline{}, errors.New("invalid background registrations")
				}
				registrations := make([]BackgroundTask, 0, len(tasks))
				for _, task := range tasks {
					if name == "background-tasks" || task.Type == "login-item" {
						registrations = append(registrations, task)
					}
				}
				observation.Value = &SecurityControlValue{Registrations: &registrations}
			}
		case "firewall":
			observation.Source = "inventory"
			observation.Availability = "unreported"
			absent := "no-resulting-observation"
			observation.Reason = &absent
			seen := false
			for _, witness := range inventory {
				if witness.Path != FirewallInventoryPath {
					continue
				}
				if seen || witness.Source != "SecurityInfo" || witness.ObservedAt.IsZero() {
					return SecurityBaseline{}, errors.New("invalid firewall inventory provenance")
				}
				seen = true
				firewall, err := DecodeFirewall(witness.Value)
				if err != nil {
					return SecurityBaseline{}, err
				}
				observation.Availability = firewall.State
				observation.Reason = nil
				observation.Provenance = &SecurityObservationProvenance{Path: witness.Path, ObservedAt: witness.ObservedAt.UTC(), ReportID: nil}
				if firewall.State == "invalid" {
					reason := "invalid-resulting-observation"
					observation.Reason = &reason
				} else {
					observation.Value = &SecurityControlValue{Firewall: firewall.Settings}
				}
			}
		}
		result.Controls = append(result.Controls, observation)
	}
	return result, nil
}
