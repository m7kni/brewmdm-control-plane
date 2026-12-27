package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

const mdmBuilderProfileDuplicatePath = "/api/v1/mdm/builder/profile-drafts/{profileId}"

// profileDuplicate carries settings from a typed editor document only. It
// deliberately excludes the device, document and Apple payload identities.
// FileVault's certificates, keys and rotation schedule are not read at all.
type profileDuplicate struct {
	Kind    string          `json:"kind"`
	Name    string          `json:"name"`
	Payload json.RawMessage `json:"payload"`
}

func (routes mdmBuilderRoutes) profileDuplicate(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "profileId")
	if !routes.validRead(r) || !canonicalid.Valid(id) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	var draft profileDuplicate
	err := routes.withBuilderReadSnapshot(r.Context(), func(ctx context.Context, tx pgx.Tx, now time.Time) error {
		if session.AgentGrant != nil {
			// The route admits OperationsCreate. Check FleetRead on the current
			// issuer, not as a second exact grant for the same request.
			if err := auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, false, authz.FleetRead); err != nil {
				return errMDMBuilderReadForbidden
			}
		} else if auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetRead) != nil ||
			auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.OperationsCreate) != nil {
			return errMDMBuilderReadForbidden
		}
		return tx.QueryRow(ctx, `SELECT r.editor_kind, p.display_name,
			CASE r.editor_kind
				WHEN 'pppc' THEN jsonb_build_object('Services',r.canonical_payload->'Services')
				WHEN 'sysext' THEN jsonb_strip_nulls(jsonb_build_object(
					'AllowUserOverrides',r.canonical_payload->'AllowUserOverrides',
					'AllowedTeamIdentifiers',r.canonical_payload->'AllowedTeamIdentifiers',
					'AllowedSystemExtensions',r.canonical_payload->'AllowedSystemExtensions',
					'AllowedSystemExtensionTypes',r.canonical_payload->'AllowedSystemExtensionTypes',
					'RemovableSystemExtensions',r.canonical_payload->'RemovableSystemExtensions',
					'NonRemovableFromUISystemExtensions',r.canonical_payload->'NonRemovableFromUISystemExtensions',
					'NonRemovableSystemExtensions',r.canonical_payload->'NonRemovableSystemExtensions'))
				WHEN 'filevault' THEN jsonb_strip_nulls(jsonb_build_object(
					'mode',r.canonical_payload->'mode','location',r.canonical_payload->'location',
					'deferForceAtUserLoginMaxBypassAttempts',r.canonical_payload->'deferForceAtUserLoginMaxBypassAttempts',
					'deferDontAskAtUserLogout',r.canonical_payload->'deferDontAskAtUserLogout',
					'showRecoveryKey',r.canonical_payload->'showRecoveryKey'))
			END FROM mdm_profiles p JOIN mdm_profile_document_revisions r ON r.profile_id=p.id
			WHERE p.id=$1 AND p.archived_at IS NULL AND p.source='editor_'||r.editor_kind
			ORDER BY r.created_at DESC,r.id DESC LIMIT 1`, id).Scan(&draft.Kind, &draft.Name, &draft.Payload)
	})
	if err != nil {
		switch {
		case errors.Is(err, errMDMBuilderReadForbidden):
			writeFailure(w, FailureSet{Authorization: err})
		case errors.Is(err, pgx.ErrNoRows):
			writeFailure(w, FailureSet{Resource: err})
		default:
			writeFailure(w, FailureSet{Dependency: err})
		}
		return
	}
	writeMDMBuilderJSON(w, draft)
}
