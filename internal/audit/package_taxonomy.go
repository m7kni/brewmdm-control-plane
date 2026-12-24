package audit

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// PackageTaxonomyOverrideChanged is one accepted operator change to a package's
// category set: a correction set or a correction cleared. It carries the
// package identity and the effective tag sets before and after, never operator
// text. The actor is the Owner or Admin who made the change; there is no
// subject row, because a package identity is not a UUID.
const PackageTaxonomyOverrideChanged FoundationEventName = "package.taxonomy.override.changed"

// PackageTaxonomyOverrideFact is the closed fact set of one change. Before and
// After are the effective tags (the correction, or the automatic tags when no
// correction applies). Cleared is true when the change removed the correction.
type PackageTaxonomyOverrideFact struct {
	Actor   uuid.UUID
	Kind    string
	TapKey  string
	Token   string
	Before  []string
	After   []string
	Cleared bool
	At      time.Time
}

type packageTaxonomyOverrideEntry struct{ fact PackageTaxonomyOverrideFact }

func (packageTaxonomyOverrideEntry) auditEntry() {}

// NewPackageTaxonomyOverrideChanged validates the closed fact set.
func NewPackageTaxonomyOverrideChanged(fact PackageTaxonomyOverrideFact) (Entry, error) {
	if !validPackageTaxonomyOverride(fact) {
		return nil, errors.New("invalid package taxonomy override audit")
	}
	return packageTaxonomyOverrideEntry{fact}, nil
}

func validPackageTaxonomyTags(tags []string) bool {
	for index, tag := range tags {
		if tag == "" || len(tag) > 64 || tag[0] < 'a' || tag[0] > 'z' || strings.Contains(tag, "--") || tag[len(tag)-1] == '-' {
			return false
		}
		for _, value := range tag {
			if (value < 'a' || value > 'z') && (value < '0' || value > '9') && value != '-' {
				return false
			}
		}
		if index > 0 && tags[index-1] >= tag {
			return false
		}
	}
	return len(tags) <= 256
}

func validPackageTaxonomyOverride(f PackageTaxonomyOverrideFact) bool {
	return f.Actor != uuid.Nil && (f.Kind == "formula" || f.Kind == "cask") &&
		f.Token != "" && !strings.ContainsRune(f.Token, 0) && !strings.ContainsRune(f.TapKey, 0) &&
		len(f.Token) <= 255 && len(f.TapKey) <= 255 &&
		sort.StringsAreSorted(f.Before) && validPackageTaxonomyTags(f.Before) && validPackageTaxonomyTags(f.After) &&
		validAuditOccurredAt(f.At)
}

func (e packageTaxonomyOverrideEntry) record() (postgresAuditRecord, error) {
	f := e.fact
	if !validPackageTaxonomyOverride(f) {
		return postgresAuditRecord{}, errors.New("invalid package taxonomy override audit")
	}
	identity := f.Token
	if f.TapKey != "" {
		identity = f.TapKey + "/" + f.Token
	}
	before, after := f.Before, f.After
	if before == nil {
		before = []string{}
	}
	if after == nil {
		after = []string{}
	}
	data := struct {
		SchemaVersion int      `json:"schemaVersion"`
		Kind          string   `json:"kind"`
		Identity      string   `json:"packageIdentity"`
		BeforeTags    []string `json:"beforeTags"`
		AfterTags     []string `json:"afterTags"`
		Cleared       bool     `json:"cleared"`
	}{1, f.Kind, identity, before, after, f.Cleared}
	encoded, err := json.Marshal(data)
	if err != nil {
		return postgresAuditRecord{}, err
	}
	return postgresAuditRecord{eventType: string(PackageTaxonomyOverrideChanged), actor: pgtype.UUID{Bytes: f.Actor, Valid: true}, occurredAt: f.At, data: encoded}, nil
}
