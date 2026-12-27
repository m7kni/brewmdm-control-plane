package profiles

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// DownloadEditorRevision returns the editor's exact saved profile.
// Scoped readers must reach the requested revision, not just its document.
func (service *Service) DownloadEditorRevision(ctx context.Context, session auth.Session, kind, documentID, revisionID string) (Download, error) {
	store, ok := service.store.(*PostgresStore)
	if !ok || !canonicalid.Valid(documentID) || !canonicalid.Valid(revisionID) {
		return Download{}, ErrInvalidDelivery
	}
	var download Download
	err := storepkg.WithTx(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		if err := requireCapability(ctx, tx, session, authz.OperationsRead, false); err != nil {
			return err
		}
		var err error
		download, err = service.downloadEditorRevisionTx(ctx, tx, store, session, kind, mustUUID(documentID), mustUUID(revisionID))
		return err
	})
	if err != nil {
		return Download{}, err
	}
	return download, nil
}

func (service *Service) downloadEditorRevisionTx(ctx context.Context, tx pgx.Tx, store *PostgresStore, session auth.Session, kind string, document, revision uuid.UUID) (Download, error) {
	var payloadType string
	switch kind {
	case "pppc":
		payloadType = privacyPayloadType
	case "sysext":
		payloadType = systemExtensionsPayloadType
	case "filevault": // Has several payload types and uses the delivery credential rules.
	default:
		return Download{}, ErrInvalidDelivery
	}
	var profile uuid.UUID
	var enrolment pgtype.UUID
	var identifier, name string
	var raw, digest []byte
	err := tx.QueryRow(ctx, `SELECT p.id, d.enrolment_id, d.profile_identifier, p.display_name, p.raw_profile, p.raw_sha256
FROM mdm_profile_documents d
JOIN mdm_profile_document_revisions r ON r.document_id=d.id AND r.editor_kind=d.editor_kind
JOIN mdm_profiles p ON p.id=r.profile_id AND p.profile_identifier=d.profile_identifier AND p.profile_uuid=d.profile_uuid
WHERE d.id=$1 AND r.id=$2 AND d.editor_kind=$3 AND p.source=$4
  AND octet_length(p.raw_profile)<=$5`, document, revision, kind, "editor_"+kind, service.validator.maxProfileBytes).Scan(&profile, &enrolment, &identifier, &name, &raw, &digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return Download{}, ErrNotFound
	}
	if err != nil {
		return Download{}, err
	}
	actor, qualified, restricted, err := requireEditorSchemaReadTx(ctx, tx, session)
	if err != nil {
		return Download{}, err
	}
	if restricted {
		visible, err := ProfileVisibleTx(ctx, tx, actor.Principal.UserID, qualified, profile)
		if err != nil {
			return Download{}, err
		}
		if !visible {
			return Download{}, ErrNotFound
		}
	}
	if !matchesProfileDigest(raw, digest) {
		return Download{}, ErrNotFound
	}
	if kind == "filevault" {
		// The FileVault document read also requires a live editor target.
		if _, err := editorTargetTx(ctx, tx, enrolment); err != nil {
			return Download{}, err
		}
		if err := checkFileVaultRevisionDownload(ctx, tx, document, revision, raw, identifier); err != nil {
			return Download{}, err
		}
	} else if !downloadableProfile(service.validator, raw, identifier, payloadType) {
		return Download{}, ErrNotFound
	}
	fact := audit.ProfileEditorRevisionDownload{Actor: mustUUID(session.UserID), Profile: profile, Document: document, Revision: revision}
	if grant := session.AgentGrant; grant != nil {
		fact.AgentCredential, fact.AgentUse = grant.TokenID, grant.UseID
	} else {
		fact.Session = mustUUID(session.ID)
	}
	entry, err := audit.NewProfileEditorRevisionDownload(fact)
	if err != nil {
		return Download{}, err
	}
	if err := store.appender.Append(ctx, tx, entry); err != nil {
		return Download{}, err
	}
	return Download{Bytes: raw, DisplayName: name}, nil
}

func checkFileVaultRevisionDownload(ctx context.Context, tx pgx.Tx, document, revision uuid.UUID, raw []byte, identifier string) error {
	var certificatePayloadID uuid.UUID
	var der []byte
	err := tx.QueryRow(ctx, `SELECT role.payload_uuid, key.certificate_der
FROM mdm_profile_document_payloads role
JOIN mdm_filevault_escrow_keys key ON key.id=role.escrow_key_id
WHERE role.document_id=$1 AND role.revision_id=$2 AND role.payload_role='filevault.escrow-certificate'`, document, revision).Scan(&certificatePayloadID, &der)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !downloadableFileVaultProfile(raw, identifier, certificatePayloadID, der) {
		return ErrNotFound
	}
	return nil
}

func downloadableFileVaultProfile(raw []byte, identifier string, certificatePayloadID uuid.UUID, der []byte) bool {
	profile, err := parseDownloadProfilePlist(raw)
	if err != nil || profile.identifier != identifier || len(profile.payloads) < 2 ||
		profile.payloads[0].payloadType != "com.apple.security.pkcs1" ||
		profile.payloads[1].payloadType != "com.apple.security.FDERecoveryKeyEscrow" || validateFileVaultSemantics(profile.payloads) != nil {
		return false
	}
	certificate := profile.payloads[0].value
	payloadID, ok := stringField(certificate, "PayloadUUID")
	content := certificate.dict["PayloadContent"]
	if !ok || payloadID != certificatePayloadID.String() || content.kind != "data" {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(content.text)
	if err != nil || !bytes.Equal(decoded, der) {
		return false
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return false
	}
	// The general rule masks all PKCS #1 payload content. Exempt only the
	// exact public certificate proved for this saved revision, and only from
	// the credential scan. The attachment still uses the untouched raw bytes.
	delete(certificate.dict, "PayloadContent")
	return !envelopeHoldsCredential(profile) && !payloadsHoldCredential(profile.payloads)
}
