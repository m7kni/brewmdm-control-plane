// Package codeownership owns the browser mutation boundary for applied resources.
// Callers lock the domain row first. Apply, suspension and browser writes use
// that same row lock, including adoption of a previously unmanaged resource.
package codeownership

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var (
	ErrUnavailable = errors.New("code ownership unavailable")
	ErrForbidden   = errors.New("code ownership authority unavailable")
	ErrInvalid     = errors.New("invalid code ownership request")
	ErrNotFound    = errors.New("code ownership not found")
	ErrConflict    = errors.New("code ownership state conflict")
)

// Conflict is the stable public browser refusal, including latest applied source.
type Conflict struct {
	Code           string `json:"error"`
	ResourceKey    string `json:"resourceKey"`
	SourceRevision string `json:"sourceRevision"`
}

func (e *Conflict) Error() string { return "code-owned" }

// WriteConflict is shared by HTTP adapters, so every domain refusal has the same
// exact body. It emits no caller input or internal database diagnostics.
func WriteConflict(w http.ResponseWriter, err error) bool {
	var conflict *Conflict
	if !errors.As(err, &conflict) {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(conflict)
	return true
}

type Metadata struct {
	State          string `json:"state"`
	ResourceKey    string `json:"resourceKey"`
	SourceRevision string `json:"sourceRevision"`
	BundleDigest   string `json:"bundleDigest"`
	ReceiptID      string `json:"receiptId"`
	// Who applied: an apply token or agent credential, or else a person.
	TokenID   string    `json:"tokenId,omitempty"`
	UserID    string    `json:"userId,omitempty"`
	UserName  string    `json:"userName,omitempty"`
	LastApply time.Time `json:"lastApply"`
	Drift     string    `json:"drift"`
	Version   int64     `json:"version"`
}

// AppliedBy names who applied from a receipt's token and person columns. A
// receipt without a token is a person's apply in the console.
func (m *Metadata) AppliedBy(tokenID *string, userID string, userName *string) {
	if tokenID != nil {
		m.TokenID = *tokenID
		return
	}
	m.UserID = userID
	if userName != nil {
		m.UserName = *userName
	}
}

type Queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// ReadTx compares the actual canonical resource with last successfully applied
// desired bytes. Nil actual evidence is explicitly unknown, never in-sync.
func ReadTx(ctx context.Context, q Queryer, class string, id uuid.UUID, actual []byte) (*Metadata, error) {
	var m Metadata
	var desired, digest []byte
	var tokenID, userName *string
	var userID string
	err := q.QueryRow(ctx, `SELECT o.state,k.resource_key,r.source_revision,r.bundle_digest,r.id::text,r.token_id::text,r.minted_by_user_id::text,u.display_name,r.applied_at,o.version,o.desired
        FROM fleet_config_resource_keys k JOIN fleet_config_resource_ownership o USING(resource_key)
        JOIN fleet_config_apply_receipts r ON r.id=o.receipt_id
        JOIN users u ON u.id=r.minted_by_user_id
        WHERE k.resource_class=$1 AND k.resource_id=$2`, class, id).Scan(&m.State, &m.ResourceKey, &m.SourceRevision, &digest, &m.ReceiptID, &tokenID, &userID, &userName, &m.LastApply, &m.Version, &desired)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	m.AppliedBy(tokenID, userID, userName)
	m.BundleDigest = hex.EncodeToString(digest)
	m.CompareActual(actual, desired)
	return &m, nil
}

// CompareActual sets drift from canonical resource evidence. A nil actual
// resource means it could not be represented, so its drift is unknown.
func (m *Metadata) CompareActual(actual, desired []byte) {
	m.Drift = "unknown"
	if actual != nil {
		m.Drift = "different"
		if equalResource(actual, desired) {
			m.Drift = "in-sync"
		}
	}
	if m.State == "suspended" && m.Drift == "in-sync" {
		m.Drift = "suspended"
	}
}

// RequireBrowserMutableTx must follow the domain row lock, before receipt
// replay as well as before every mutation. Absence is safe only under that lock.
func RequireBrowserMutableTx(ctx context.Context, tx pgx.Tx, class string, id uuid.UUID) error {
	m, err := ReadTx(ctx, tx, class, id, nil)
	if err != nil {
		return err
	}
	if m != nil && m.State == "code-owned" {
		return &Conflict{Code: "code-owned", ResourceKey: m.ResourceKey, SourceRevision: m.SourceRevision}
	}
	return nil
}

// RequireAllBrowserMutableTx is RequireBrowserMutableTx for many resources of one
// class. It refuses with the first owned one, in id order.
func RequireAllBrowserMutableTx(ctx context.Context, tx pgx.Tx, class string, ids []uuid.UUID) error {
	var owned uuid.UUID
	err := tx.QueryRow(ctx, `SELECT k.resource_id FROM fleet_config_resource_keys k JOIN fleet_config_resource_ownership o USING(resource_key)
        WHERE k.resource_class=$1 AND k.resource_id=ANY($2::uuid[]) AND o.state='code-owned' ORDER BY k.resource_id LIMIT 1`, class, ids).Scan(&owned)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return ErrUnavailable
	}
	return RequireBrowserMutableTx(ctx, tx, class, owned)
}

// adeDefinition is owned but never suspended: Apple's profiles cannot be edited,
// so the console has no write to unlock.
const adeDefinition = "ade_definition"

// The classes of a package catalogue and an App Store assignment. A change
// replaces the row, and the database moves the key to the new one.
const (
	PackageAssignment  = "package_assignment"
	AppStoreAssignment = "app_store_assignment"
)

// ValidClass reports whether an apply can own, and an Owner can suspend, class.
func ValidClass(class string) bool {
	switch class {
	case "group", "brewfile", "profile_assignment", "setting", "platform_default", PackageAssignment, AppStoreAssignment:
		return true
	default:
		return false
	}
}

type Adoption struct {
	Key, Class string
	ID         uuid.UUID
	Desired    []byte
}

// RecordApplyTx is called only by apply, after its receipt exists and while its
// domain locks are held. Include every explicit present resource, even noop;
// omit absent resources and omitted resources. A fresh apply alone re-adopts.
func RecordApplyTx(ctx context.Context, tx pgx.Tx, receiptID uuid.UUID, resources []Adoption) error {
	for _, r := range resources {
		if r.ID == uuid.Nil || r.Key == "" || !ValidClass(r.Class) && r.Class != adeDefinition || len(r.Desired) == 0 {
			return ErrInvalid
		}
		tag, err := tx.Exec(ctx, `INSERT INTO fleet_config_resource_keys(resource_key,resource_class,resource_id,receipt_id) VALUES($1,$2,$3,$4)
            ON CONFLICT(resource_key) DO UPDATE SET receipt_id=EXCLUDED.receipt_id
            WHERE fleet_config_resource_keys.resource_class=EXCLUDED.resource_class AND fleet_config_resource_keys.resource_id=EXCLUDED.resource_id`, r.Key, r.Class, r.ID, receiptID)
		if err != nil || tag.RowsAffected() != 1 {
			return ErrUnavailable
		}
		if _, err = tx.Exec(ctx, `INSERT INTO fleet_config_resource_ownership(resource_key,receipt_id,desired,state,version) VALUES($1,$2,$3,'code-owned',1)
            ON CONFLICT(resource_key) DO UPDATE SET receipt_id=EXCLUDED.receipt_id,desired=EXCLUDED.desired,state='code-owned',version=fleet_config_resource_ownership.version+1,suspension_id=NULL`, r.Key, receiptID, r.Desired); err != nil {
			return ErrUnavailable
		}
	}
	return nil
}

// Compare parsed resource values rather than incidental JSON object ordering or
// escape spelling. Numbers retain their exact decimal text, without float loss.
func equalResource(a, b []byte) bool {
	decode := func(raw []byte) (any, error) {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		var v any
		if err := d.Decode(&v); err != nil {
			return nil, err
		}
		var extra any
		if err := d.Decode(&extra); err != io.EOF {
			return nil, ErrInvalid
		}
		return v, nil
	}
	x, e := decode(a)
	if e != nil {
		return false
	}
	y, e := decode(b)
	return e == nil && reflect.DeepEqual(x, y)
}
