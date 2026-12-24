package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"sort"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetstorage"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

func mustDeadlineJSON(value any) []byte {
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return raw
}

type deadlineAuthorization struct {
	session          auth.Session
	key              string
	acknowledgements []updateenforcement.Acknowledgement
	inputError       error
}

// WithDeadlineAcknowledgements returns a request-scoped engine copy. This is
// not an authorization grant: Commit revalidates the live transaction actor,
// exact current obligation and actual mutation fingerprint under target locks.
func (engine *PostgresEngine) WithDeadlineAcknowledgements(session auth.Session, key string, acks []updateenforcement.Acknowledgement) *PostgresEngine {
	requestEngine := *engine
	requestEngine.deadlineAuthorization = &deadlineAuthorization{session: session, key: key, inputError: updateenforcement.ValidateAcknowledgementInput(acks)}
	if requestEngine.deadlineAuthorization.inputError == nil {
		requestEngine.deadlineAuthorization.acknowledgements = append([]updateenforcement.Acknowledgement(nil), acks...)
	}
	return &requestEngine
}

// DeadlineSaveFingerprint is also used in conflict responses. A client can
// acknowledge that exact mutation only; changing its key, bytes or targets
// requires a fresh acknowledgement. Target ordering is canonical.
func DeadlineSaveFingerprint(request SaveRequest, key string) string {
	ids := append([]uuid.UUID(nil), request.EnrolmentIDs...)
	sort.Slice(ids, func(i, j int) bool { return ids[i].String() < ids[j].String() })
	request.EnrolmentIDs = ids
	var assetDigest string
	if request.Asset != nil && assetstorage.IsCredential(request.DeclarationType) {
		// A save carrying acknowledgement input can reach a persisted mutation
		// fingerprint. Bind the upload as in the operator save receipt.
		assetDigest = keyedOperatorAssetDigest(request.Asset.Content, key)
		request.Asset = &AssetInput{ContentType: request.Asset.ContentType}
	}
	return updateenforcement.Fingerprint(struct {
		Operation   string
		Key         string
		Request     SaveRequest
		AssetDigest string `json:",omitempty"`
	}{"save", key, request, assetDigest})
}
func DeadlineAssignmentFingerprint(operation string, declaration, enrolment uuid.UUID, key string) string {
	return updateenforcement.Fingerprint(struct {
		Operation, Key         string
		Declaration, Enrolment uuid.UUID
	}{operation, key, declaration, enrolment})
}

func (engine *PostgresEngine) hasDeadlineAcknowledgements() bool {
	return engine.deadlineAuthorization != nil && (engine.deadlineAuthorization.inputError != nil || len(engine.deadlineAuthorization.acknowledgements) > 0)
}
func (engine *PostgresEngine) deadlineKey() string {
	if engine.deadlineAuthorization != nil {
		return engine.deadlineAuthorization.key
	}
	return ""
}
func (engine *PostgresEngine) finishDeadlineMutation(ctx context.Context, tx pgx.Tx, before updateenforcement.State, ids []uuid.UUID, fingerprint string) error {
	if engine.deadlineAuthorization != nil && engine.deadlineAuthorization.inputError != nil {
		return ErrOperatorInvalidRequest
	}
	after, err := updateenforcement.Read(ctx, tx, ids)
	if err != nil {
		return err
	}
	plan, err := updateenforcement.Compare(before, after)
	if err != nil {
		return deadlineError(err)
	}
	var session auth.Session
	var acks []updateenforcement.Acknowledgement
	if a := engine.deadlineAuthorization; a != nil {
		session = a.session
		acks = a.acknowledgements
	}
	return deadlineError(updateenforcement.Commit(ctx, tx, plan, session, acks, fingerprint))
}
func deadlineError(err error) error {
	switch {
	case errors.Is(err, updateenforcement.ErrAcknowledgement):
		return errors.Join(ErrUpdateDeadlineExtended, err)
	case errors.Is(err, updateenforcement.ErrAcknowledgementForbidden):
		return errors.Join(ErrOperatorForbidden, err)
	case errors.Is(err, updateenforcement.ErrContinuityUnreadable):
		return errors.Join(ErrUpdateDeadlineUnverifiable, err)
	default:
		return err
	}
}
