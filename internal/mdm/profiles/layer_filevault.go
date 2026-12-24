package profiles

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"sort"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// CompileFileVault validates a server-owned source document and emits a single
// deterministic unit. keyID is the public-certificate binding resolved by the
// server, never a browser-supplied credential or an authority token.
func CompileFileVault(enrolment, document, keyID uuid.UUID, raw []byte) ([]byte, uuid.UUID, error) {
	if enrolment == uuid.Nil || document == uuid.Nil || keyID == uuid.Nil {
		return nil, uuid.Nil, ErrInvalidProfile
	}
	validator, _ := NewValidator(16 << 20)
	source, err := validator.ValidateForLayer(raw)
	if err != nil || source.ProfileUUID != uuid.NewSHA1(document, []byte("profile")).String() {
		return nil, uuid.Nil, ErrInvalidProfile
	}
	parsed, err := parseProfilePlist(raw)
	if err != nil || validateFileVaultSemantics(parsed.payloads) != nil || (len(parsed.payloads) != 2 && len(parsed.payloads) != 3) {
		return nil, uuid.Nil, ErrInvalidProfile
	}
	certificate := uuid.NewSHA1(document, []byte("filevault.escrow-certificate:"+keyID.String())).String()
	roles := map[string]string{"com.apple.security.pkcs1": certificate, "com.apple.security.FDERecoveryKeyEscrow": uuid.NewSHA1(document, []byte("filevault.escrow")).String(), "com.apple.MCX.FileVault2": uuid.NewSHA1(document, []byte("filevault.enable")).String()}
	for i, payload := range parsed.payloads {
		expected, ok := roles[payload.payloadType]
		actual, valid := stringField(payload.value, "PayloadUUID")
		if !ok || !valid || actual != expected || (i == 0 && payload.payloadType != "com.apple.security.pkcs1") || (i == 1 && payload.payloadType != "com.apple.security.FDERecoveryKeyEscrow") || (i == 2 && payload.payloadType != "com.apple.MCX.FileVault2") {
			return nil, uuid.Nil, ErrInvalidProfile
		}
	}
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	if _, err := nextSignificantToken(decoder); err != nil {
		return nil, uuid.Nil, ErrInvalidProfile
	}
	root, err := parsePlistValue(decoder, 1)
	if err != nil {
		return nil, uuid.Nil, ErrInvalidProfile
	}
	// Source identity is deliberately not part of canonical content.
	delete(root.dict, "PayloadUUID")
	canonical, err := canonicalFileVaultPlist(root)
	if err != nil {
		return nil, uuid.Nil, err
	}
	digest := sha256.Sum256(append([]byte("brewmdm.layer-unit-content.v1\x00filevault\x00"), canonical...))
	namespace := uuid.NewSHA1(uuid.NameSpaceURL, []byte("brewmdm.layer.filevault.v1"))
	identity := append([]byte(nil), enrolment[:]...)
	identity = append(identity, document[:]...)
	identity = append(identity, []byte("profile")...)
	identity = append(identity, digest[:]...)
	delivered := uuid.NewSHA1(namespace, identity)
	root.dict["PayloadUUID"] = plistValue{kind: "string", text: delivered.String()}
	result, err := canonicalFileVaultPlist(root)
	return result, delivered, err
}

// An interrupted read is not evidence of an invalid FileVault binding. In
// particular it must not match ErrInvalidProfile: native claim readers consume
// that sentinel as a semantic verdict. The original cause stays inspectable,
// but its database details are not included in public error text.
type fileVaultSourceReadFailure struct{ cause error }

func (e fileVaultSourceReadFailure) Error() string { return "FileVault source read unavailable" }
func (e fileVaultSourceReadFailure) Unwrap() error { return e.cause }

// FileVaultSourceBindingTx resolves server authoring/document linkage and the
// exact immutable layer source and historical public-certificate identity. This
// observation neither locks an escrow epoch nor establishes private-key eligibility.
func FileVaultSourceBindingTx(ctx context.Context, tx pgx.Tx, enrolment, assignment, profileID uuid.UUID, sourceRevision int64) (uuid.UUID, uuid.UUID, bool, error) {
	var document uuid.UUID
	var source string
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT source,raw_profile FROM mdm_profiles WHERE id=$1`, profileID).Scan(&source, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, uuid.Nil, false, ErrInvalidProfile
	}
	if err != nil {
		return uuid.Nil, uuid.Nil, false, fileVaultSourceReadFailure{cause: err}
	}
	if source != "editor_filevault" {
		return uuid.Nil, uuid.Nil, false, nil
	}
	err = tx.QueryRow(ctx, `SELECT document.id
FROM mdm_layer_assignment_revisions source
JOIN mdm_layer_assignments assignment ON assignment.id=source.assignment_id
JOIN mdm_profile_documents document ON document.layer_assignment_id=assignment.id
WHERE source.assignment_id=$1 AND source.revision=$2 AND source.profile_id=$3 AND source.state='claim'
AND assignment.enrolment_id=$4 AND assignment.selector_kind='device' AND assignment.authoring_kind='profile'
AND document.enrolment_id=$4 AND document.editor_kind='filevault'`, assignment, sourceRevision, profileID, enrolment).Scan(&document)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, uuid.Nil, false, ErrInvalidProfile
	}
	if err != nil {
		return uuid.Nil, uuid.Nil, false, fileVaultSourceReadFailure{cause: err}
	}
	parsed, err := parseProfilePlist(raw)
	if err != nil || len(parsed.payloads) < 2 || parsed.payloads[0].payloadType != "com.apple.security.pkcs1" {
		return uuid.Nil, uuid.Nil, false, ErrInvalidProfile
	}
	certificate, ok := stringField(parsed.payloads[0].value, "PayloadUUID")
	if !ok {
		return uuid.Nil, uuid.Nil, false, ErrInvalidProfile
	}
	certificateUUID, err := uuid.Parse(certificate)
	if err != nil || certificateUUID == uuid.Nil {
		return uuid.Nil, uuid.Nil, false, ErrInvalidProfile
	}
	encoded, ok := parsed.payloads[0].value.dict["PayloadContent"]
	if !ok || encoded.kind != "data" {
		return uuid.Nil, uuid.Nil, false, ErrInvalidProfile
	}
	content, err := base64.StdEncoding.DecodeString(encoded.text)
	if err != nil {
		return uuid.Nil, uuid.Nil, false, ErrInvalidProfile
	}
	// Repeated saves can map the same immutable profile to several historical
	// document revisions. Every such mapping must agree; a missing role must
	// not disappear through an inner join or borrow a role from another profile.
	rows, err := tx.Query(ctx, `SELECT role.payload_uuid,role.escrow_key_id,key.certificate_der
FROM mdm_profile_document_revisions revision
LEFT JOIN mdm_profile_document_payloads role ON role.revision_id=revision.id AND role.document_id=revision.document_id AND role.payload_role='filevault.escrow-certificate'
LEFT JOIN mdm_filevault_escrow_keys key ON key.id=role.escrow_key_id
WHERE revision.document_id=$1 AND revision.profile_id=$2 AND revision.editor_kind='filevault'`, document, profileID)
	if err != nil {
		return uuid.Nil, uuid.Nil, false, fileVaultSourceReadFailure{cause: err}
	}
	defer rows.Close()
	var keyID uuid.UUID
	found, invalid := false, false
	for rows.Next() {
		var roleUUID, roleKey pgtype.UUID
		var der []byte
		if err := rows.Scan(&roleUUID, &roleKey, &der); err != nil {
			return uuid.Nil, uuid.Nil, false, fileVaultSourceReadFailure{cause: err}
		}
		if !roleUUID.Valid || !roleKey.Valid || uuid.UUID(roleUUID.Bytes) != certificateUUID || !bytes.Equal(content, der) || uuid.UUID(roleKey.Bytes) == uuid.Nil {
			invalid = true
		}
		candidate := uuid.UUID(roleKey.Bytes)
		if found && candidate != keyID {
			invalid = true
		}
		keyID, found = candidate, true
	}
	if err := rows.Err(); err != nil {
		return uuid.Nil, uuid.Nil, false, fileVaultSourceReadFailure{cause: err}
	}
	if !found || invalid {
		return uuid.Nil, uuid.Nil, false, ErrInvalidProfile
	}
	return document, keyID, true, nil
}

// MaterializeFileVaultTx reuses only exact validated content. A UUID collision
// with a different identifier/digest/actual byte sequence fails closed.
func MaterializeFileVaultTx(ctx context.Context, tx pgx.Tx, raw []byte) (uuid.UUID, error) {
	validator, _ := NewValidator(16 << 20)
	profile, err := validator.ValidateForLayer(raw)
	if err != nil {
		return uuid.Nil, err
	}
	var collision bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profiles WHERE profile_uuid=$1 AND (profile_identifier<>$2 OR raw_sha256<>$3 OR raw_profile<>$4))`, mustUUID(profile.ProfileUUID), profile.ProfileIdentifier, profile.RawSHA256[:], raw).Scan(&collision)
	if err != nil {
		return uuid.Nil, err
	}
	if collision {
		return uuid.Nil, ErrInvalidProfile
	}
	var id uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id FROM mdm_profiles WHERE profile_identifier=$1 AND profile_uuid=$2 AND raw_sha256=$3 AND raw_profile=$4 LIMIT 1`, profile.ProfileIdentifier, mustUUID(profile.ProfileUUID), profile.RawSHA256[:], raw).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, err
	}
	id = uuid.New()
	_, err = tx.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,$2,$3,$4,$5,$6,$7,'layer_compiled')`, id, profile.ProfileIdentifier, mustUUID(profile.ProfileUUID), profile.DisplayName, raw, profile.RawSHA256[:], profile.PayloadTypes)
	return id, err
}

// Preserve scalar types and array order; sort only dictionary keys. Encoding
// public data canonically retains its decoded bytes exactly (including DER).
func canonicalFileVaultPlist(root plistValue) ([]byte, error) {
	var output bytes.Buffer
	output.WriteString(xml.Header + `<plist version="1.0">`)
	encoder := xml.NewEncoder(&output)
	var emit func(plistValue) error
	emit = func(value plistValue) error {
		start := xml.StartElement{Name: xml.Name{Local: value.kind}}
		if err := encoder.EncodeToken(start); err != nil {
			return err
		}
		switch value.kind {
		case "dict":
			keys := make([]string, 0, len(value.dict))
			for key := range value.dict {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				if err := encoder.EncodeElement(key, xml.StartElement{Name: xml.Name{Local: "key"}}); err != nil {
					return err
				}
				if err := emit(value.dict[key]); err != nil {
					return err
				}
			}
		case "array":
			for _, item := range value.array {
				if err := emit(item); err != nil {
					return err
				}
			}
		case "data":
			content, err := base64.StdEncoding.DecodeString(value.text)
			if err != nil {
				return ErrInvalidProfile
			}
			if err := encoder.EncodeToken(xml.CharData(base64.StdEncoding.EncodeToString(content))); err != nil {
				return err
			}
		case "true", "false":
		case "string", "integer", "real", "date":
			if err := encoder.EncodeToken(xml.CharData(value.text)); err != nil {
				return err
			}
		default:
			return ErrInvalidProfile
		}
		return encoder.EncodeToken(start.End())
	}
	if err := emit(root); err != nil {
		return nil, err
	}
	if err := encoder.Flush(); err != nil {
		return nil, err
	}
	output.WriteString("</plist>")
	return output.Bytes(), nil
}
