// Package policyread provides the server-authorized policy console projection.
package policyread

import (
	"errors"
	"time"
)

var (
	ErrForbidden    = errors.New("policy read authority is unavailable")
	ErrInvalidInput = errors.New("policy read input is invalid")
	ErrNotFound     = errors.New("policy revision is not found")
	ErrUnavailable  = errors.New("policy read service is unavailable")
)

type PolicySection struct {
	Admission  string   `json:"admission"`
	Allowed    []string `json:"allowed"`
	Required   []string `json:"required"`
	Prohibited []string `json:"prohibited"`
}

// Policy is the durable console-safe policy document. A zero-value policy is
// the unactivated open baseline returned by Current.
type Policy struct {
	ID                     *string       `json:"id"`
	Revision               uint64        `json:"revision"`
	ActivatedAt            *time.Time    `json:"activatedAt"`
	ActivatedByOwnerUserID *string       `json:"activatedByOwnerUserId"`
	Formulae               PolicySection `json:"formulae"`
	Casks                  PolicySection `json:"casks"`
}

type CurrentResponse struct {
	Policy Policy `json:"policy"`
}

// PolicyRevision combines one immutable, canonical policy document with the
// server-calculated delta it introduced relative to the preceding baseline.
// The console only renders this projection; it does not infer policy history.
type PolicyRevision struct {
	Policy
	ComparedToRevision uint64        `json:"comparedToRevision"`
	Changes            PolicyChanges `json:"changes"`
}

type PolicyChanges struct {
	Formulae PolicySectionChanges `json:"formulae"`
	Casks    PolicySectionChanges `json:"casks"`
}

type PolicySectionChanges struct {
	Admission  *PolicyValueChange `json:"admission"`
	Allowed    PolicySetChange    `json:"allowed"`
	Required   PolicySetChange    `json:"required"`
	Prohibited PolicySetChange    `json:"prohibited"`
}

type PolicyValueChange struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type PolicySetChange struct {
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
}

type RevisionPage struct {
	Items      []PolicyRevision `json:"items"`
	NextCursor *string          `json:"nextCursor"`
}
