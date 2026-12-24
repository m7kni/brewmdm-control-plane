package fleetconfig

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
)

// recordOwnership includes explicit present noops: adopting an existing object
// and resuming a suspended object both require a fresh successful apply, even
// when their desired content is unchanged. Omission leaves prior ownership alone.
func recordOwnership(ctx context.Context, tx pgx.Tx, receiptID uuid.UUID, bundle ValidatedBundle, after *Snapshot) error {
	live := map[string]LiveResource{}
	for _, r := range after.Resources {
		live[r.Key] = r
	}
	resources := []codeownership.Adoption{}
	for _, d := range bundle.Documents {
		if d.Resource.DesiredState != "present" {
			continue
		}
		r, ok := live[d.Resource.Key]
		if !ok || r.Kind != d.Resource.Kind {
			return failure("unavailable")
		}
		id, err := canonicalid.Read(r.ID)
		if err != nil {
			return failure("unavailable")
		}
		resources = append(resources, codeownership.Adoption{Key: r.Key, Class: resourceClass(r.Kind), ID: id, Desired: d.Canonical})
	}
	if err := codeownership.RecordApplyTx(ctx, tx, receiptID, resources); err != nil {
		return failure("unavailable")
	}
	return nil
}

// needsOwner returns the refusal of anybody but an Owner when recording this
// apply would give Git something only an Owner may hand over: a platform default
// it does not hold now, or a setting or default an Owner has suspended. An
// unchanged document does this too. It returns nil when anybody may apply.
func needsOwner(bundle ValidatedBundle, live map[string]LiveResource) (refusal, err error) {
	for _, d := range bundle.Documents {
		kind := d.Resource.Kind
		if kind != gitPlatformDefault && kind != gitSetting || d.Resource.DesiredState != "present" {
			continue
		}
		var evidence ownershipEvidence
		if json.Unmarshal(live[d.Resource.Key].OwnershipObservation, &evidence) != nil {
			return nil, failure("unavailable")
		}
		suspended := evidence.State == "suspended"
		if suspended || kind == gitPlatformDefault && evidence.State != "code-owned" {
			return ownerRefusal(d.Resource, suspended), nil
		}
	}
	return nil, nil
}

// OwnerRequired refuses something only an Owner may apply, with a reason that
// names it. It is an ErrForbidden.
type OwnerRequired struct{ cause string }

func (r OwnerRequired) Error() string { return r.cause }

func (OwnerRequired) Is(target error) bool { return target == ErrForbidden }

// ownerRefusal names the setting or platform default that only an Owner may
// apply, and says why.
func ownerRefusal(resource Resource, suspended bool) error {
	var name string
	if resource.Kind == gitPlatformDefault {
		var spec gitDefaultSpec
		if err := decodeSpec(resource, &spec); err != nil {
			return err
		}
		name = "Platform default " + spec.Platform
	} else {
		var spec gitSettingSpec
		if err := decodeSpec(resource, &spec); err != nil {
			return err
		}
		name = "Setting " + spec.Setting
	}
	cause := "only an Owner may change it"
	if suspended {
		cause = "an Owner suspended its management in Git, so only an Owner may resume it"
	}
	return OwnerRequired{cause: name + ": " + cause + ". Plan and apply as an Owner, or with an Owner's credential."}
}

// loadOwnership binds state/version/receipt into observed-state evidence. A
// suspension or re-adoption invalidates a previous plan without changing any
// domain revision or canonical desired bytes.
func loadOwnership(ctx context.Context, q Queryer, snapshot *Snapshot) error {
	var ids []uuid.UUID
	var classes []string
	var indices []int
	for i, r := range snapshot.Resources {
		if mdmExportKind(r.Kind) {
			continue
		}
		id, err := canonicalid.Read(r.ID)
		if err != nil {
			return failure("unavailable")
		}
		ids = append(ids, id)
		classes = append(classes, resourceClass(r.Kind))
		indices = append(indices, i)
	}
	if len(ids) == 0 {
		return nil
	}
	// The projection needs no desired document or user data. Keep one row
	// even for an unmanaged identity so concurrent adoption invalidates the plan.
	rows, err := q.Query(ctx, `SELECT coalesce(o.state,'unmanaged'),coalesce(o.version,0),coalesce(o.receipt_id::text,'')
 FROM unnest($1::text[],$2::uuid[]) WITH ORDINALITY wanted(class,id,position)
 LEFT JOIN fleet_config_resource_keys k ON k.resource_class=wanted.class AND k.resource_id=wanted.id
 LEFT JOIN fleet_config_resource_ownership o USING(resource_key)
 ORDER BY wanted.position`, classes, ids)
	if err != nil {
		return failure("unavailable")
	}
	observations, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ownershipEvidence])
	if err != nil || len(observations) != len(indices) {
		return failure("unavailable")
	}
	for i, evidence := range observations {
		r := &snapshot.Resources[indices[i]]
		raw, err := CanonicalJSON(evidence)
		if err != nil {
			return err
		}
		r.OwnershipObservation = raw
	}
	return nil
}

type ownershipEvidence struct {
	State     string `json:"state"`
	Version   int64  `json:"version,omitempty"`
	ReceiptID string `json:"receiptId,omitempty"`
}
