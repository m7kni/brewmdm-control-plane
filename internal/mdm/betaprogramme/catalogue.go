package betaprogramme

import (
	"context"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

// CatalogueBinding scopes one catalogue to the current organisational ADE
// connection. Never derive it from a console request.
type CatalogueBinding struct {
	ServerID           string
	CredentialRevision uuid.UUID
}

// CatalogueState describes the latest lookup, not a device enrolment report.
type CatalogueState string

const (
	CatalogueAvailable CatalogueState = "available"
	CatalogueEmpty     CatalogueState = "empty"
	CatalogueDisabled  CatalogueState = "disabled"
	CatalogueFailed    CatalogueState = "failed"
)

// ErrCatalogueLookup means the provider did not return authoritative data.
var ErrCatalogueLookup = errors.New("beta programme lookup failed")

// CatalogueCredentialSource is the normal organisational ADE custody read
// path. Production uses ade.PostgresTokenCustody, not uploaded beta tokens.
type CatalogueCredentialSource interface {
	ade.TokenSource
	Coordinates(context.Context) (ade.CredentialCoordinates, error)
	AccountMetadata(context.Context, ade.CredentialCoordinates) (ade.AccountIdentity, time.Time, error)
}

// CatalogueStore owns the exact credential check and the transaction. Begin
// allocates an attempt number in the binding's single lookup state row, before
// any provider call. Finish must refuse a replaced credential or superseded
// attempt and commit all changes and lookup state together. A failed lookup
// has no changes callback and does not retire material.
type CatalogueStore interface {
	BeginBetaRefresh(context.Context, CatalogueBinding) (int64, error)
	FinishBetaRefresh(context.Context, CatalogueBinding, int64, CatalogueState, func(CatalogueWriter) error) error
}

// CatalogueMaterial is a public-safe identity for an active immutable record.
type CatalogueMaterial struct {
	ID    uuid.UUID
	Scope ade.BetaProgrammeScope
}

// CatalogueWriter is scoped to the held transaction and exact binding. It
// must use the existing instance DEK to read and seal material, never fields
// returned by an ordinary catalogue reader. Plaintext is callback-local.
type CatalogueWriter interface {
	Current(context.Context) ([]CatalogueMaterial, error)
	WithCurrentToken(context.Context, uuid.UUID, func([]byte) error) error
	Retire(context.Context, uuid.UUID) error
	SealAndInsert(context.Context, CatalogueMaterial, []byte) error
}

// RefreshCatalogue performs one lookup using the normal ADE connection and
// atomically reconciles its snapshot. After an available snapshot commits, a
// store that can reoffer moves devices already bound to a rotated programme
// onto its replacement material. It never selects a new device policy or
// sends any update. Errors returned here never contain provider or SQL text.
func RefreshCatalogue(ctx context.Context, source CatalogueCredentialSource, config ade.ClientConfig, store CatalogueStore) (CatalogueState, error) {
	if source == nil || store == nil {
		return "", ErrUnavailable
	}
	coordinates, err := source.Coordinates(ctx)
	if err != nil || coordinates.Reference != ade.TokenCustodyReference {
		return "", ErrUnavailable
	}
	version, err := canonicalid.Read(coordinates.Version)
	if err != nil {
		return "", ErrUnavailable
	}
	account, expiry, err := source.AccountMetadata(ctx, coordinates)
	now := config.Now
	if now == nil {
		now = time.Now
	}
	if err != nil || !ade.ValidServerIdentifier(account.ServerUUID) || !expiry.After(now()) {
		return "", ErrUnavailable
	}
	binding := CatalogueBinding{ServerID: account.ServerUUID, CredentialRevision: version}
	client, err := ade.NewClient(config, source)
	if err != nil {
		return "", ErrUnavailable
	}
	defer client.ClearCredential()
	attempt, err := store.BeginBetaRefresh(ctx, binding)
	if err != nil || attempt <= 0 {
		return "", ErrUnavailable
	}
	state, programmes := lookupBetaProgrammes(ctx, client, coordinates)
	defer func() {
		for i := range programmes {
			programmes[i].Clear()
		}
	}()
	var changes func(CatalogueWriter) error
	if state != CatalogueFailed {
		changes = func(writer CatalogueWriter) error { return reconcileCatalogue(ctx, writer, programmes) }
	}
	if err = store.FinishBetaRefresh(ctx, binding, attempt, state, changes); err != nil {
		return "", ErrUnavailable
	}
	if state == CatalogueFailed {
		return state, ErrCatalogueLookup
	}
	if reofferer, ok := store.(rotationReofferer); ok && state == CatalogueAvailable {
		if _, err = reofferer.ReofferRotated(ctx, binding); err != nil {
			return state, ErrReofferIncomplete
		}
	}
	return state, nil
}

func lookupBetaProgrammes(ctx context.Context, client *ade.Client, coordinates ade.CredentialCoordinates) (CatalogueState, []ade.BetaProgramme) {
	if client.BindCredential(ctx, coordinates) != nil {
		return CatalogueFailed, nil
	}
	programmes, err := client.FetchBetaProgrammes(ctx, coordinates)
	switch {
	case ade.BetaProgrammesDisabled(err):
		return CatalogueDisabled, nil
	case err != nil:
		return CatalogueFailed, nil
	case len(programmes) == 0:
		return CatalogueEmpty, nil
	default:
		return CatalogueAvailable, programmes
	}
}

func reconcileCatalogue(ctx context.Context, writer CatalogueWriter, programmes []ade.BetaProgramme) error {
	current, err := writer.Current(ctx)
	if err != nil {
		return err
	}
	remaining := make(map[ade.BetaProgrammeScope]uuid.UUID, len(current))
	for _, row := range current {
		remaining[row.Scope] = row.ID
	}
	for _, programme := range programmes {
		scope := programme.Scope()
		old := remaining[scope]
		delete(remaining, scope)
		if err = programme.WithToken(func(token []byte) error {
			return replaceMaterial(ctx, writer, old, scope, token)
		}); err != nil {
			return err
		}
	}
	for _, id := range remaining {
		if err = writer.Retire(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

func replaceMaterial(ctx context.Context, writer CatalogueWriter, old uuid.UUID, scope ade.BetaProgrammeScope, token []byte) error {
	if old != uuid.Nil {
		var same bool
		if err := writer.WithCurrentToken(ctx, old, func(previous []byte) error {
			same = subtle.ConstantTimeCompare(previous, token) == 1
			return nil
		}); err != nil || same {
			return err
		}
		if err := writer.Retire(ctx, old); err != nil {
			return err
		}
	}
	return writer.SealAndInsert(ctx, CatalogueMaterial{ID: uuid.New(), Scope: scope}, token)
}
