package profiles

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiledispatch"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/micromdm/plist"
)

// Download holds an immutable profile revision and its attachment name metadata.
type Download struct {
	Bytes       []byte
	DisplayName string
}

// DownloadDelivery returns the exact profile from a recorded InstallProfile
// dispatch or an authenticated declarative profile fetch.
func (service *Service) DownloadDelivery(ctx context.Context, session auth.Session, enrolmentID, deliveryID string) (Download, error) {
	store, ok := service.store.(*PostgresStore)
	if !ok || !canonicalid.Valid(enrolmentID) || !canonicalid.Valid(deliveryID) {
		return Download{}, ErrInvalidDelivery
	}
	var download Download
	err := storepkg.WithTx(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		admin, err := dispatchAccess(ctx, tx, session, mustUUID(enrolmentID), true)
		if err != nil {
			return err
		}
		var record sentProfile
		record, download, err = store.readDeliveryDownload(ctx, tx, mustUUID(enrolmentID), mustUUID(deliveryID), service.validator, admin)
		if err != nil {
			return err
		}
		// The subject is the immutable stored profile ID (the authored revision),
		// not a current document pointer, display name or content hash.
		fact := audit.ProfileDeliveryDownload{
			Actor: mustUUID(session.UserID), Profile: record.profile,
			Enrolment: mustUUID(enrolmentID), Delivery: record.delivery,
		}
		if grant := session.AgentGrant; grant != nil {
			fact.AgentCredential, fact.AgentUse = grant.TokenID, grant.UseID
		} else {
			fact.Session = mustUUID(session.ID)
		}
		entry, err := audit.NewProfileDeliveryDownload(fact)
		if err != nil {
			return err
		}
		return store.appender.Append(ctx, tx, entry)
	})
	if err != nil {
		clear(download.Bytes)
		return Download{}, err
	}
	return download, nil
}

// dispatchAccess requires a current operational reader in the target scope.
// Its result grants the wider admin view for this transaction only.
func dispatchAccess(ctx context.Context, tx pgx.Tx, session auth.Session, enrolment uuid.UUID, audited bool) (bool, error) {
	if session.ReadGrant != nil {
		return false, ErrForbidden
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return false, err
	}
	actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.OperationsRead, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return false, ErrForbidden
	}
	if err != nil {
		return false, err
	}
	op := auth.OperationFor("mdm.profiles.download", authz.OperationsRead)
	if _, err := auth.QualifyForList(ctx, tx, actor, op); err != nil {
		return false, ErrForbidden
	}
	decision, err := auth.Decide(ctx, tx, actor, op,
		devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment})
	if err != nil {
		return false, err
	}
	if decision.Result != auth.Permit {
		return false, ErrNotFound
	}
	if session.AgentGrant != nil {
		err := auth.RequireAgentDeviceSecrets(ctx, tx, session, authz.OperationsRead, audited)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return false, nil
		}
		return err == nil, err
	}
	secretDecision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("mdm.profiles.download.secrets", authz.OperationsRead, authz.DeviceSecretsReveal),
		devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment})
	if err != nil {
		return false, err
	}
	return secretDecision.Result == auth.Permit, nil
}

func (store *PostgresStore) readDeliveryDownload(ctx context.Context, tx pgx.Tx, enrolment, delivery uuid.UUID, validator *Validator, admin bool) (sentProfile, Download, error) {
	row := tx.QueryRow(ctx, sentProfileDownloadSQL+` AND d.id=$3`, enrolment, validator.maxProfileBytes, delivery)
	record, err := scanSentProfile(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return readFetchedProfileDownload(ctx, tx, enrolment, delivery, validator, admin)
	}
	if err != nil {
		return sentProfile{}, Download{}, err
	}
	if !store.deliveryDownloadCandidate(record, validator, admin) {
		return sentProfile{}, Download{}, ErrNotFound
	}
	download, err := store.readDispatch(ctx, tx, record)
	return record, download, err
}

// For imperative delivery the command retained against the exact target is the
// dispatch evidence. Do not substitute current assignment bytes.
const sentProfileDownloadSQL = `SELECT d.id,p.id,d.source,p.source,p.profile_identifier,p.display_name,p.payload_types,
 p.raw_profile,p.raw_sha256,c.command_uuid,c.raw_payload,certificate.payload_uuid,certificate.certificate_der,
 q.id,c.id,q.enrolment_id,q.attempts,f.queue_id IS NOT NULL
FROM mdm_profile_deliveries d
JOIN mdm_profiles p ON p.id=d.profile_id
JOIN mdm_commands c ON c.command_uuid=d.command_uuid AND c.request_type='InstallProfile'
JOIN mdm_enrolment_queue q ON q.enrolment_id=d.enrolment_id AND q.command_id=c.id AND q.sent_at IS NOT NULL
LEFT JOIN mdm_profile_dispatch_files f ON f.queue_id=q.id AND f.attempt=q.attempts` + profileDownloadCertificateSQL + `
WHERE d.enrolment_id=$1 AND ` + profileDownloadBoundsSQL

const profileDownloadCertificateSQL = `
LEFT JOIN LATERAL (
 SELECT role.payload_uuid,key.certificate_der
 FROM mdm_profile_document_profile_owners owner
 JOIN mdm_profile_documents doc ON doc.id=owner.document_id AND doc.editor_kind='filevault' AND doc.enrolment_id=d.enrolment_id
 JOIN mdm_profile_document_revisions r ON r.document_id=doc.id AND r.profile_id=p.id
 JOIN mdm_profile_document_payloads role ON role.document_id=doc.id AND role.revision_id=r.id AND role.payload_role='filevault.escrow-certificate'
 JOIN mdm_filevault_escrow_keys key ON key.id=role.escrow_key_id
 WHERE owner.profile_id=p.id AND d.source='editor_filevault' AND p.source='editor_filevault'
 ORDER BY r.created_at,r.id LIMIT 1
) certificate ON true`

const profileDownloadBoundsSQL = `p.source IN ('editor_pppc','editor_sysext','editor_filevault','layer_compiled','raw_upload','patcher_publication')
AND octet_length(p.raw_profile)<=$2`

type sentProfile struct {
	delivery, profile                              uuid.UUID
	deliverySource, storedSource, identifier, name string
	payloadTypes                                   []string
	raw, digest, command, certificateDER           []byte
	commandUUID                                    string
	certificate                                    pgtype.UUID
	binding                                        brewcrypto.MDMProfileDispatchBinding
	retained                                       bool
}

func scanSentProfile(row pgx.Row) (sentProfile, error) {
	var p sentProfile
	err := row.Scan(&p.delivery, &p.profile, &p.deliverySource, &p.storedSource, &p.identifier, &p.name, &p.payloadTypes,
		&p.raw, &p.digest, &p.commandUUID, &p.command, &p.certificate, &p.certificateDER,
		&p.binding.Queue, &p.binding.Command, &p.binding.Enrolment, &p.binding.Attempt, &p.retained)
	return p, err
}

func (p sentProfile) matchesCommand() bool {
	// The stored template is not the delivered file, even when it matches
	// the stored command. Only a retained dispatch can prove the final bytes.
	return !configvariable.HasXMLMarker(p.raw) && p.storedPayloadMatchesCommand()
}

func (p sentProfile) storedPayloadMatchesCommand() bool {
	if !matchesProfileDigest(p.raw, p.digest) {
		return false
	}
	var envelope struct {
		CommandUUID string
		Command     struct {
			RequestType string
			Payload     []byte
		}
	}
	return plist.Unmarshal(p.command, &envelope) == nil && envelope.CommandUUID == p.commandUUID &&
		envelope.Command.RequestType == "InstallProfile" && bytes.Equal(envelope.Command.Payload, p.raw)
}

func (p sentProfile) matchesIdentifier(raw []byte) bool {
	profile, err := parseProfilePlist(raw)
	return err == nil && profile.identifier == p.identifier
}

func (p sentProfile) downloadable(validator *Validator, admin bool) bool {
	return p.matchesCommand() && p.downloadableContent(validator, admin)
}

func (p sentProfile) downloadableContent(validator *Validator, admin bool) bool {
	// An admin can inspect all settings of a verified dispatch. Keep
	// provenance checks when an upload reuses another source's profile row.
	if admin && p.deliverySource == p.storedSource {
		return p.matchesIdentifier(p.raw)
	}
	if credentialCheckedSource(p.deliverySource, p.storedSource, p.identifier) {
		if p.certificate.Valid {
			return downloadableFileVaultProfile(p.raw, p.identifier, fromPGUUID(p.certificate), p.certificateDER)
		}
		return downloadableRawProfile(p.raw, p.identifier)
	}
	payloadType := downloadableProfileType(p.deliverySource, p.storedSource, p.identifier, p.payloadTypes)
	return payloadType != "" && downloadableProfile(validator, p.raw, p.identifier, payloadType)
}

func matchesProfileDigest(raw, digest []byte) bool {
	actual := sha256.Sum256(raw)
	return bytes.Equal(digest, actual[:])
}

func (store *PostgresStore) retainedDispatchCandidate(p sentProfile) bool {
	return p.retained && store.dispatchCustody != nil && configvariable.HasXMLMarker(p.raw) && p.storedPayloadMatchesCommand()
}

func (store *PostgresStore) deliveryDownloadCandidate(p sentProfile, validator *Validator, admin bool) bool {
	if p.retained {
		return admin && p.deliverySource == p.storedSource && store.retainedDispatchCandidate(p)
	}
	return p.downloadable(validator, admin)
}

// readDispatch opens the retained bytes after the caller checks authority and
// provenance. Never fall back to an authored template on a missing or invalid file.
func (store *PostgresStore) readDispatch(ctx context.Context, tx pgx.Tx, p sentProfile) (Download, error) {
	if !p.retained {
		return Download{Bytes: p.raw, DisplayName: p.name}, nil
	}
	raw, err := profiledispatch.Open(ctx, tx, store.dispatchCustody, p.binding)
	if errors.Is(err, brewcrypto.ErrProtectedValueInvalid) || errors.Is(err, pgx.ErrNoRows) {
		return Download{}, ErrNotFound
	}
	if err != nil {
		return Download{}, err
	}
	if !p.matchesIdentifier(raw) {
		clear(raw)
		return Download{}, ErrNotFound
	}
	return Download{Bytes: raw, DisplayName: p.name}, nil
}

const (
	downloadEvidenceDispatch = "install-profile"
	downloadEvidenceFetch    = "declarative-fetch"
)

// downloadableDeliveries lists evidence without opening protected files or
// appending an audit event. The attachment rechecks evidence before release.
func (store *PostgresStore) downloadableDeliveries(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, validator *Validator, admin bool) (map[uuid.UUID]string, error) {
	rows, err := tx.Query(ctx, sentProfileDownloadSQL, enrolment, validator.maxProfileBytes)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[uuid.UUID]string{}
	for rows.Next() {
		record, err := scanSentProfile(rows)
		if err != nil {
			return nil, err
		}
		if store.deliveryDownloadCandidate(record, validator, admin) {
			result[record.delivery] = downloadEvidenceDispatch
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := collectFetchedProfileDownloads(ctx, tx, enrolment, validator, admin, result); err != nil {
		return nil, err
	}
	return result, nil
}

const privacyPayloadType = "com.apple.TCC.configuration-profile-policy"
const systemExtensionsPayloadType = "com.apple.system-extension-policy"

// Typed privacy and system-extension output must retain a closed payload shape.
func downloadableProfileType(deliverySource, storedSource, identifier string, types []string) string {
	// Reusing an immutable profile by byte digest does not give a raw upload
	// the provenance of the editor that originally stored the bytes.
	switch deliverySource {
	case "editor_pppc", "editor_sysext", "layer_compiled":
	default:
		return ""
	}
	if len(types) != 1 {
		return ""
	}
	switch {
	case types[0] == privacyPayloadType && (storedSource == "editor_pppc" || (storedSource == "layer_compiled" && identifier == LayerPPPCProfileIdentifier)):
		return privacyPayloadType
	case types[0] == systemExtensionsPayloadType && storedSource == "editor_sysext":
		return systemExtensionsPayloadType
	default:
		return ""
	}
}

// Validate a closed set of settings with no credential fields. Profile type
// labels alone are insufficient: the PPPC compiler can copy contributor keys.
// Text in these shapes denotes only display metadata, app/team identifiers,
// app code requirements and closed policy values, not secret settings.
func downloadableProfile(validator *Validator, raw []byte, identifier, payloadType string) bool {
	if validator == nil || len(raw) > validator.maxProfileBytes {
		return false
	}
	profile, err := parseDownloadProfilePlist(raw)
	if err != nil || profile.identifier != identifier || profile.displayName == "" || len(profile.payloads) != 1 || profile.payloads[0].payloadType != payloadType {
		return false
	}
	for _, key := range profile.topLevelKeys {
		switch key {
		case "PayloadType", "PayloadVersion", "PayloadIdentifier", "PayloadUUID", "PayloadDisplayName", "PayloadContent":
		default:
			return false
		}
	}
	payload := profile.payloads[0]
	fields := payload.value.dict
	for key, value := range fields {
		switch key {
		case "PayloadType", "PayloadIdentifier", "PayloadUUID":
			if value.kind != "string" {
				return false
			}
		case "PayloadVersion":
			if value.kind != "integer" {
				return false
			}
		default:
			if payloadType == privacyPayloadType {
				if key != "Services" || !downloadablePrivacyServices(value) {
					return false
				}
			} else if !downloadableExtensionSetting(key, value) {
				return false
			}
		}
	}
	return payloadType != privacyPayloadType || validatePPCPSemantics(payload) == nil
}

func downloadablePrivacyServices(services plistValue) bool {
	if services.kind != "dict" {
		return false
	}
	for name, entries := range services.dict {
		known := false
		for _, field := range schema.GeneratedPPPCEditorDescriptor.Fields {
			if field.Path == "Services."+name && !strings.Contains(name, ".") {
				known = true
				break
			}
		}
		if !known || entries.kind != "array" {
			return false
		}
		for _, entry := range entries.array {
			if entry.kind != "dict" {
				return false
			}
			for key, value := range entry.dict {
				switch key {
				case "Identifier", "IdentifierType", "CodeRequirement", "Authorization", "AEReceiverIdentifier", "AEReceiverIdentifierType", "AEReceiverCodeRequirement":
					if value.kind != "string" {
						return false
					}
				case "Allowed", "StaticCode":
					if value.kind != "true" && value.kind != "false" {
						return false
					}
				default:
					return false
				}
			}
		}
	}
	return true
}

func downloadableExtensionSetting(key string, value plistValue) bool {
	stringArray := func(field plistValue) bool {
		if field.kind != "array" {
			return false
		}
		for _, item := range field.array {
			if item.kind != "string" {
				return false
			}
		}
		return true
	}
	switch key {
	case "AllowUserOverrides":
		return value.kind == "true" || value.kind == "false"
	case "AllowedTeamIdentifiers":
		return stringArray(value)
	case "AllowedSystemExtensions", "AllowedSystemExtensionTypes", "RemovableSystemExtensions", "NonRemovableSystemExtensions", "NonRemovableFromUISystemExtensions":
		if value.kind != "dict" {
			return false
		}
		for _, item := range value.dict {
			if !stringArray(item) {
				return false
			}
		}
		return true
	default:
		return false
	}
}
