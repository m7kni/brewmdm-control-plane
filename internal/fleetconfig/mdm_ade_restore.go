package fleetconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

// ADEBackupReview describes the exact fleet resource reviewed, without
// returning its source device references or treating them as destinations.
type ADEBackupReview struct {
	Name            string `json:"name"`
	Platform        string `json:"platform"`
	OSMajor         int    `json:"osMajor"`
	OSMinor         int    `json:"osMinor"`
	AssignmentCount int    `json:"assignmentCount"`
	Digest          string `json:"planDigest"`
	Status          string `json:"status"`
}

// DecodeADEBackupRestore validates a fleet-v2 resource before projecting it
// into the destination definition writer. There is no assignment projection.
// A source snapshot without explicit retirement state cannot be restored.
func DecodeADEBackupRestore(raw []byte, changeID uuid.UUID, destination string) (ADEBackupReview, adeprofile.DefineInput, error) {
	var review ADEBackupReview
	var input adeprofile.DefineInput
	if changeID == uuid.Nil || destination == "" || !boundsAvailable() || uint64(len(raw)) > fleetBounds.ResourceBytes {
		return review, input, invalid()
	}
	resource, err := resourceFromBytes(raw)
	if err != nil || resource.APIVersion != APIVersion || resource.Kind != "ADEProfile" || resource.DesiredState != "present" {
		return review, input, invalid()
	}
	specJSON, err := parseJSON(resource.Spec)
	if err != nil {
		return review, input, err
	}
	value, err := canonicalMDMExportSpec(resource.Kind, resource.Key, specJSON)
	if err != nil {
		return review, input, err
	}
	spec := value.(adeProfileSpec)
	canonical, err := json.Marshal(struct {
		Destination string
		ChangeID    uuid.UUID
		Spec        adeProfileSpec
	}{destination, changeID, spec})
	if err != nil {
		return review, input, invalid()
	}
	digest := sha256.Sum256(canonical)
	review = ADEBackupReview{
		Name: spec.Name, Platform: spec.Platform, OSMajor: spec.OSMajor, OSMinor: spec.OSMinor,
		AssignmentCount: len(spec.AssignedDeviceIDs), Digest: hex.EncodeToString(digest[:]), Status: "definition-ready",
	}
	switch {
	case spec.Retired == nil:
		review.Status = "retirement-unknown"
	case *spec.Retired:
		review.Status = "retired"
	case review.AssignmentCount > 0:
		review.Status = "assignment-restore-blocked"
	}
	if spec.Retired != nil && !*spec.Retired {
		// Contacts intentionally left empty on the source stay empty; no
		// source account, profile ID, URL or selection is passed to Define.
		input = adeprofile.DefineInput{
			ChangeID: changeID, Profile: spec.definition(), BackupDigest: review.Digest, BackupDestination: destination,
			Target:        adesync.Target{Platform: spec.Platform, Major: spec.OSMajor, Minor: spec.OSMinor},
			RequireSignIn: spec.RequireSignIn, PrefillPrimaryAccount: spec.PrefillPrimaryAccount, LockPrimaryAccount: spec.LockPrimaryAccount,
		}
	}
	return review, input, nil
}
