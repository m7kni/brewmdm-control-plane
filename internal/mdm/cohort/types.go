package cohort

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

type Proposal struct {
	Workload
	SourceID string `json:"sourceId"`
}
type Request struct {
	Workloads []Proposal `json:"workloads"`
}

// Body is resolved from existing immutable native source rows at preview. It is
// stored in the accepted workload revision; workers never substitute current UI
// drafts or mutable declaration heads for these exact bytes.
type Body struct {
	Proposal              Proposal          `json:"proposal"`
	ProfileRaw            []byte            `json:"profileRaw,omitempty"`
	DeclarationID         string            `json:"declarationId,omitempty"`
	DeclarationRevisionID string            `json:"declarationRevisionId,omitempty"`
	DeclarationIdentifier string            `json:"declarationIdentifier,omitempty"`
	DeclarationType       string            `json:"declarationType,omitempty"`
	DeclarationClass      string            `json:"declarationClass,omitempty"`
	DeclarationPayload    json.RawMessage   `json:"declarationPayload,omitempty"`
	Application           *appinstall.Input `json:"application,omitempty"`
}
type Counts struct {
	Included    int `json:"included"`
	Excluded    int `json:"excluded"`
	Unknown     int `json:"unknown"`
	Conflicting int `json:"conflicting"`
	Add         int `json:"add"`
	Change      int `json:"change"`
	Withdraw    int `json:"withdraw"`
	Unchanged   int `json:"unchanged"`
}
type Preview struct {
	// SourceRevisionID identifies the frozen library revision for a single
	// configuration. A decision's desiredRevision includes the stage rules.
	SourceRevisionID            string                        `json:"sourceRevisionId,omitempty"`
	DeadlineExtensions          []updateenforcement.Extension `json:"deadlineExtensions,omitempty"`
	DeadlineMutationFingerprint string                        `json:"deadlineMutationFingerprint,omitempty"`
	ID                          string                        `json:"id"`
	AsOf                        time.Time                     `json:"asOf"`
	ExpiresAt                   time.Time                     `json:"expiresAt"`
	Total                       int                           `json:"total"`
	Counts                      Counts                        `json:"counts"`
	Publishable                 bool                          `json:"publishable"`
}
type Page struct {
	Items      []Decision `json:"items"`
	NextCursor string     `json:"nextCursor"`
	Total      int        `json:"total"`
	AsOf       time.Time  `json:"asOf"`
	Complete   bool       `json:"complete"`
}
type Publication struct {
	ID                 string     `json:"id"`
	PreviewID          string     `json:"previewId"`
	AcceptedAt         time.Time  `json:"acceptedAt"`
	Status             string     `json:"status"`
	AsOf               time.Time  `json:"asOf"`
	Complete           bool       `json:"complete"`
	Total              int        `json:"total"`
	Materialised       int        `json:"materialised"`
	Blocked            int        `json:"blocked"`
	Superseded         int        `json:"superseded"`
	Pending            int        `json:"pending"`
	Unchanged          int        `json:"unchanged"`
	Observed           int        `json:"observed"`
	Converged          int        `json:"converged"`
	Queued             int        `json:"queued"`
	Delivered          int        `json:"delivered"`
	DeliveryUnknown    int        `json:"deliveryUnknown"`
	DeliveryFailed     int        `json:"deliveryFailed"`
	ReconciledAt       *time.Time `json:"reconciledAt"`
	ObservationUnknown int        `json:"observationUnknown"`
}

func countDecisions(decisions []Decision) Counts {
	var c Counts
	for _, d := range decisions {
		switch d.Class {
		case Included:
			c.Included++
		case Excluded:
			c.Excluded++
		case Unknown:
			c.Unknown++
		case Conflicting:
			c.Conflicting++
		}
		switch d.Delta {
		case Add:
			c.Add++
		case Change:
			c.Change++
		case Withdraw:
			c.Withdraw++
		case Unchanged:
			c.Unchanged++
		}
	}
	return c
}
func contentRevision(body Body) string {
	body.Proposal.Revision = ""
	raw, _ := json.Marshal(body)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func validateRequest(r Request, l adminapi.CohortLimits) error {
	if len(r.Workloads) == 0 || uint64(len(r.Workloads)) > l.Workloads {
		return ErrInvalid
	}
	seen := map[string]bool{}
	rules := 0
	exceptions := 0
	for _, p := range r.Workloads {
		if !canonicalid.Valid(p.ID) || !canonicalid.Valid(p.SourceID) || seen[p.ID] {
			return ErrInvalid
		}
		seen[p.ID] = true
		if p.Revision != "" {
			return ErrInvalid
		}
		switch p.Kind {
		case ProfileWorkload, DeclarationWorkload, AppWorkload, UpdateWorkload:
		default:
			return ErrInvalid
		}
		if len(p.IncludeGroups) == 0 && len(p.Roles) == 0 {
			// A role-only assignment is explicit too. Exclusions or device
			// exceptions alone must not imply every other device is included.
			return ErrInvalid
		}
		roleSeen := map[string]bool{}
		for _, role := range p.Roles {
			mobileUpdate := role == softwareupdate.LatestIOSRole && p.Kind == UpdateWorkload && len(p.Roles) == 1
			if (!mobileUpdate && role != "laptop" && role != "server") || roleSeen[role] {
				return ErrInvalid
			}
			roleSeen[role] = true
		}
		for _, id := range p.IncludeGroups {
			if !canonicalid.Valid(id) && (id != groups.AllMacOSDevices || len(p.IncludeGroups) != 1) {
				return ErrInvalid
			}
		}
		for _, id := range p.ExcludeGroups {
			if !canonicalid.Valid(id) {
				return ErrInvalid
			}
		}
		rules += len(p.IncludeGroups) + len(p.ExcludeGroups)
		for id := range p.Exceptions {
			if !canonicalid.Valid(id) {
				return ErrInvalid
			}
			exceptions++
		}
	}
	if uint64(rules) > l.Rules || uint64(exceptions) > l.Exceptions {
		return ErrInvalid
	}
	return nil
}
