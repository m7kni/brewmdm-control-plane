package declarative

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/betaprogramme"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

const (
	betaProgrammeDeclarationType = "com.apple.configuration.softwareupdate.settings"
	// This stored member is a material UUID, not an Apple field. Use a
	// key that the existing builder and audit masks already withhold.
	privateBetaMaterialKey = "PrivateBetaMaterialToken"
)

var errPrivateBetaDeclaration = fmt.Errorf("beta declaration requires the private readback path: %w", ErrDeclarationNotFound)

// PrivateBetaRevision identifies the one immutable material record referenced
// by the selected ServerToken and the signed device scope it may answer.
// This is server-selected evidence, never supplied by the device.
type PrivateBetaRevision struct {
	Identifier               string
	ServerToken              string
	EnrolmentID              uuid.UUID
	AuthenticationGeneration uuid.UUID
	SignerSHA256             [sha256.Size]byte
	MaterialID               uuid.UUID
}

// PrivateBetaMaterialReader opens the exact material for a current private
// publication, or returns ErrDeclarationNotFound if it cannot prove the
// binding. The returned JSON contains only the required programme's Token and
// Description and is owned by the caller. No provider calls, other
// transactions or earlier-order lifecycle locks belong in this callback.
// Production uses the catalogue and the daemon's instance custody instead.
type PrivateBetaMaterialReader func(context.Context, pgx.Tx, PrivateBetaRevision) ([]byte, error)

// WithPrivateBetaMaterialReader sets a synthetic reader for qualification.
// The normal read requires instance custody and the current ADE connection.
func (engine *PostgresEngine) WithPrivateBetaMaterialReader(reader PrivateBetaMaterialReader) *PostgresEngine {
	engine.privateBetaReader = reader
	return engine
}

func hasPrivateBetaMaterial(kind string, payload map[string]any) bool {
	_, exists := payload[privateBetaMaterialKey]
	return kind == betaProgrammeDeclarationType && exists
}

func nonPublicBetaProgramme(kind string, payload map[string]any) bool {
	return hasPrivateBetaMaterial(kind, payload) || inlineBetaProgramme(kind, payload)
}

func (engine *PostgresEngine) privateBetaPayload(ctx context.Context, request Request, class, identifier, selectedToken string) (Response, error) {
	opener, _ := engine.protectedCustody.(betaprogramme.MaterialOpener)
	if opener == nil && engine.privateBetaReader == nil || class != "configuration" || request.AuthenticationGeneration == uuid.Nil || request.Channel.UserChannelID != "" {
		return Response{}, ErrDeclarationNotFound
	}
	var connection betaprogramme.CatalogueBinding
	var before func(context.Context, pgx.Tx) error
	if opener != nil {
		before = func(ctx context.Context, tx pgx.Tx) error {
			var err error
			connection, err = holdBetaDeliveryFence(ctx, tx)
			return err
		}
	}
	return engine.withLockedDeclarationSigner(ctx, request, before, func(ctx context.Context, tx pgx.Tx, queries *mdmdb.Queries, generation uuid.UUID) (Response, error) {
		if generation != request.AuthenticationGeneration {
			return Response{}, ErrDeclarationNotFound
		}
		enrolment := pgconv.ZeroToNullUUID(request.EnrolmentID)
		row, err := assignedRow(ctx, queries, enrolment, identifier)
		if err != nil {
			return Response{}, err
		}
		if row.DeclarationClass != class || row.DeclarationType != betaProgrammeDeclarationType || row.ServerToken != selectedToken {
			return Response{}, ErrDeclarationNotFound
		}
		reference, err := decodeDeclarationPayload(row.Payload)
		material, _ := reference[privateBetaMaterialKey].(string)
		id, idErr := canonicalid.Read(material)
		if err != nil || idErr != nil || len(reference) != 1 {
			return Response{}, ErrDeclarationNotFound
		}

		// No retained-manifest or unknown-capability fallback for credentials.
		basis, err := readEligibility(ctx, queries, enrolment)
		if errors.Is(err, errEligibilityUnavailable) || errors.Is(err, pgx.ErrNoRows) {
			return Response{}, ErrDeclarationNotFound
		}
		if err != nil {
			return Response{}, err
		}
		target := basis.target
		if target.Channel != "device" || target.Scope != "system" || !target.ADE ||
			opener == nil && (target.OS != "macOS" || target.Enrollment != "supervised") ||
			!basis.capabilities.Known || !basis.capabilities.Permits(class, row.DeclarationType) ||
			schema.Validate(schema.FamilyDeclaration, row.DeclarationType, target) != nil {
			return Response{}, ErrDeclarationNotFound
		}
		binding, err := queries.GetMDMBetaCurrentRevisionBinding(ctx, mdmdb.GetMDMBetaCurrentRevisionBindingParams{
			AuthenticationGeneration: pgconv.ZeroToNullUUID(generation),
			EnrolmentID:              enrolment,
			Identifier:               identifier,
			ServerToken:              selectedToken,
			MaterialID:               pgconv.ZeroToNullUUID(id),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return Response{}, ErrDeclarationNotFound
		}
		if err != nil {
			return Response{}, err
		}
		var body []byte
		if opener != nil {
			if _, err := basis.betaActivation(ctx, queries, enrolment, row.GetMDMDeclarativeManifestRow); err != nil {
				return Response{}, betaReadError(err)
			}
			body, err = catalogueBetaPayload(ctx, tx, opener, connection, target, request.EnrolmentID, uuid.UUID(binding.ChoiceID.Bytes), id)
		} else {
			key := PrivateBetaRevision{
				EnrolmentID: request.EnrolmentID, AuthenticationGeneration: generation, SignerSHA256: sha256.Sum256(request.SignerCertificateDER),
				Identifier: identifier, ServerToken: selectedToken, MaterialID: id,
			}
			body, err = engine.syntheticBetaPayload(ctx, tx, target, key)
		}
		defer clear(body)
		if err != nil {
			return Response{}, err
		}
		response, err := encodeAssignedDeclaration(row, body, class)
		if err != nil {
			return Response{}, err
		}
		if _, err := queries.InsertMDMBetaDeclarationIssuance(ctx, mdmdb.InsertMDMBetaDeclarationIssuanceParams{
			EnrolmentID:              enrolment,
			AuthenticationGeneration: pgconv.ZeroToNullUUID(generation),
			DeclarationID:            binding.DeclarationID,
			RevisionID:               binding.RevisionID,
			DeclarationIdentifier:    identifier,
			ServerToken:              selectedToken,
			MaterialID:               binding.MaterialID,
			AssignmentReceiptID:      binding.AssignmentReceiptID,
		}); err != nil {
			clear(response.Body)
			return Response{}, err
		}
		return response, nil
	})
}

var errBetaMaterialUnavailable = errors.New("private beta programme material is unavailable")

func holdBetaDeliveryFence(ctx context.Context, tx pgx.Tx) (betaprogramme.CatalogueBinding, error) {
	var b betaprogramme.CatalogueBinding
	var version string
	err := tx.QueryRow(ctx, `SELECT server_uuid, secret_version_locator FROM mdm_instance_credentials
WHERE credential_kind='ade-token' AND secret_reference=$1 AND server_uuid IS NOT NULL AND expires_at > clock_timestamp()`, ade.TokenCustodyReference).Scan(&b.ServerID, &version)
	if err != nil {
		return b, betaReadError(err)
	}
	b.CredentialRevision, err = canonicalid.Read(version)
	if err != nil || !ade.ValidServerIdentifier(b.ServerID) {
		return b, ErrDeclarationNotFound
	}
	return b, betaReadError(adesync.HoldBridgeAssignmentFence(ctx, tx, b.ServerID))
}

func catalogueBetaPayload(ctx context.Context, tx pgx.Tx, opener betaprogramme.MaterialOpener, b betaprogramme.CatalogueBinding, target schema.Target, enrolment, choice, material uuid.UUID) ([]byte, error) {
	// The target scope precedes the credential row, just as in the ADE
	// identity and revision-offer paths. Recheck the discovered connection now.
	if err := betaprogramme.HoldCurrentConnection(ctx, tx, b); err != nil {
		return nil, betaReadError(err)
	}
	var serial, profile string
	var scope ade.BetaProgrammeScope
	var mode betaprogramme.PolicyMode
	err := tx.QueryRow(ctx, `SELECT c.serial_number, c.profile_uuid, c.operating_system, c.seeding_period, c.policy_mode
FROM mdm_beta_publication_choices c
JOIN mdm_devices d ON d.serial_number=c.serial_number
JOIN mdm_enrolments e ON e.device_channel_id=d.device_channel_id
WHERE c.id=$1 AND c.server_id=$2 AND c.credential_revision=$3 AND c.active AND e.id=$4
FOR SHARE OF c`, choice, b.ServerID, b.CredentialRevision, enrolment).Scan(&serial, &profile, &scope.OS, &scope.SeedingPeriod, &mode)
	if err != nil {
		return nil, betaReadError(err)
	}
	if scope.OS != target.OS || !betaprogramme.SettingsEligible(target, mode) || mode == betaprogramme.Disallow {
		return nil, ErrDeclarationNotFound
	}
	if _, err := adesync.ReadBridgeAssignmentHeld(ctx, tx, adesync.Binding{ServerID: b.ServerID, CredentialVersion: b.CredentialRevision.String()}, serial, profile); err != nil {
		return nil, betaReadError(err)
	}
	var body []byte
	err = betaprogramme.WithCurrentMaterial(ctx, tx, opener, b, material, func(token []byte) error {
		settings, err := betaprogramme.SettingsForTarget(target, mode, scope, token)
		if err != nil {
			return err
		}
		body, err = json.Marshal(struct {
			Beta *betaprogramme.PrivateBetaSettings
		}{settings})
		return err
	})
	return body, betaReadError(err)
}

func betaReadError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrDeclarationNotFound), errors.Is(err, pgx.ErrNoRows), errors.Is(err, adesync.ErrBridgeAssignmentUnproven), errors.Is(err, betaprogramme.ErrNotCurrent), errors.Is(err, betaprogramme.ErrProgrammeUnavailable), errors.Is(err, betaprogramme.ErrPolicyIneligible):
		return ErrDeclarationNotFound
	default:
		return errBetaMaterialUnavailable
	}
}

func (engine *PostgresEngine) syntheticBetaPayload(ctx context.Context, tx pgx.Tx, target schema.Target, key PrivateBetaRevision) ([]byte, error) {
	shape := requiredPrivateBeta(map[string]any{"Description": "Programme", "Token": "Placeholder"})
	if supported, err := payloadSupported(betaProgrammeDeclarationType, shape, target); err != nil || !supported {
		return nil, ErrDeclarationNotFound
	}
	materialBody, err := engine.privateBetaReader(ctx, tx, key)
	defer clear(materialBody)
	if errors.Is(err, ErrDeclarationNotFound) {
		return nil, ErrDeclarationNotFound
	}
	if err != nil {
		return nil, errBetaMaterialUnavailable
	}
	programme, err := decodeDeclarationPayload(materialBody)
	name, _ := programme["Description"].(string)
	token, _ := programme["Token"].(string)
	if err != nil || len(programme) != 2 || name == "" || token == "" {
		return nil, ErrDeclarationNotFound
	}
	payload := requiredPrivateBeta(programme)
	if schema.ValidateDeclarationPayload(betaProgrammeDeclarationType, payload, target) != nil {
		return nil, ErrDeclarationNotFound
	}
	return json.Marshal(payload)
}

func requiredPrivateBeta(programme map[string]any) map[string]any {
	return map[string]any{"Beta": map[string]any{"ProgramEnrollment": "AlwaysOn", "RequireProgram": programme}}
}

// inlineBetaProgramme identifies the fields that carry organisation credentials.
// The generic declaration path has no authorised programme revision to serve.
func inlineBetaProgramme(declarationType string, payload map[string]any) bool {
	if declarationType != betaProgrammeDeclarationType {
		return false
	}
	beta, _ := payload["Beta"].(map[string]any)
	_, offer := beta["OfferPrograms"]
	_, require := beta["RequireProgram"]
	return offer || require
}

// countBetaAppliedTokenMismatches compares configurations reported as applied
// in management.declarations against the last private beta revision issued in
// this authentication generation. Call only after the status transaction has
// committed, so failure of this diagnostic cannot roll back the report.
func countBetaAppliedTokenMismatches(ctx context.Context, queries *mdmdb.Queries, enrolmentID, generation pgtype.UUID, projection StatusProjection) (int, error) {
	if !generation.Valid || uuid.UUID(generation.Bytes) == uuid.Nil {
		return 0, nil
	}
	var raw json.RawMessage
	for _, item := range projection.Items {
		if item.Name == "management.declarations" {
			raw = item.Value
			break
		}
	}
	if len(raw) == 0 {
		return 0, nil
	}
	var reported struct {
		Configurations []struct {
			Identifier  string `json:"identifier"`
			ServerToken string `json:"server-token"`
			Active      bool   `json:"active"`
			Valid       string `json:"valid"`
		} `json:"configurations"`
	}
	if err := json.Unmarshal(raw, &reported); err != nil || len(reported.Configurations) == 0 {
		return 0, nil
	}
	issued, err := queries.ListLatestMDMBetaDeclarationIssuancesForGeneration(ctx, mdmdb.ListLatestMDMBetaDeclarationIssuancesForGenerationParams{
		EnrolmentID:              enrolmentID,
		AuthenticationGeneration: generation,
	})
	if err != nil || len(issued) == 0 {
		return 0, err
	}
	expected := make(map[string]string, len(issued))
	for _, row := range issued {
		expected[row.DeclarationIdentifier] = row.ServerToken
	}
	mismatches := 0
	for _, entry := range reported.Configurations {
		if !entry.Active || entry.Valid != "valid" || entry.ServerToken == "" {
			continue
		}
		if issuedToken, ok := expected[entry.Identifier]; ok && entry.ServerToken != issuedToken {
			mismatches++
		}
	}
	return mismatches, nil
}
