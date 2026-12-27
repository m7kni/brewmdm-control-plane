package profiles

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// DownloadSavedProfile returns the immutable authored file shown in the
// configuration library. It does not claim the file was dispatched.
func (service *Service) DownloadSavedProfile(ctx context.Context, session auth.Session, profileID string, fileVaultEnabled bool) (Download, error) {
	store, ok := service.store.(*PostgresStore)
	if !ok || !canonicalid.Valid(profileID) {
		return Download{}, ErrInvalidDelivery
	}
	profile := mustUUID(profileID)
	var download Download
	err := storepkg.WithTx(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		actor, qualified, restricted, err := requireEditorSchemaReadTx(ctx, tx, session)
		if err != nil {
			return err
		}
		var source, identifier, name string
		var raw, digest []byte
		var document, revision pgtype.UUID
		err = tx.QueryRow(ctx, `SELECT p.source,p.profile_identifier,p.display_name,
 CASE WHEN p.source='raw_upload' THEN p.raw_profile END,p.raw_sha256,authoring.document_id,authoring.id
FROM mdm_profiles p
LEFT JOIN LATERAL (
 SELECT r.document_id,r.id FROM mdm_profile_document_profile_owners owner
 JOIN mdm_profile_document_revisions r ON r.document_id=owner.document_id AND r.profile_id=owner.profile_id
 WHERE owner.profile_id=p.id AND p.source='editor_'||r.editor_kind
 ORDER BY r.created_at,r.id LIMIT 1
) authoring ON true
WHERE p.id=$1 AND p.source IN ('raw_upload','editor_pppc','editor_sysext','editor_filevault')
  AND octet_length(p.raw_profile)<=$2`, profile, service.validator.maxProfileBytes).Scan(&source, &identifier, &name, &raw, &digest, &document, &revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if source != "raw_upload" {
			if !document.Valid || !revision.Valid || (source == "editor_filevault" && !fileVaultEnabled) {
				return ErrNotFound
			}
			download, err = service.downloadEditorRevisionTx(ctx, tx, store, session, source[len("editor_"):], fromPGUUID(document), fromPGUUID(revision))
			return err
		}
		if restricted {
			visible, err := ProfileVisibleTx(ctx, tx, actor.Principal.UserID, qualified, profile)
			if err != nil {
				return err
			}
			if !visible {
				return ErrNotFound
			}
		}
		if !matchesProfileDigest(raw, digest) || !downloadableRawProfile(raw, identifier) {
			return ErrNotFound
		}
		fact := audit.SavedProfileDownload{Actor: mustUUID(session.UserID), Profile: profile}
		if grant := session.AgentGrant; grant != nil {
			fact.AgentCredential, fact.AgentUse = grant.TokenID, grant.UseID
		} else {
			fact.Session = mustUUID(session.ID)
		}
		entry, err := audit.NewSavedProfileDownload(fact)
		if err != nil {
			return err
		}
		if err := store.appender.Append(ctx, tx, entry); err != nil {
			return err
		}
		download = Download{Bytes: raw, DisplayName: name}
		return nil
	})
	if err != nil {
		return Download{}, err
	}
	return download, nil
}
