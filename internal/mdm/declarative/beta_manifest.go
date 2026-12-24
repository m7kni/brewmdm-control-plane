package declarative

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/betaprogramme"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

const betaPrefix = "app.brewmdm.beta."

func betaConfiguration(row mdmdb.GetMDMDeclarativeManifestRow) bool {
	if row.DeclarationType != betaProgrammeDeclarationType || row.DeclarationClass != "configuration" {
		return false
	}
	payload, _ := decodeDeclarationPayload(row.Payload)
	return strings.HasPrefix(row.Identifier, betaPrefix) || hasPrivateBetaMaterial(row.DeclarationType, payload)
}

func (basis eligibility) permitsBeta(mode betaprogramme.PolicyMode) bool {
	return basis.capabilities.Known && basis.capabilities.Permits("configuration", betaProgrammeDeclarationType) && basis.capabilities.Permits("activation", iosUpdateActivationType) && betaprogramme.SettingsEligible(basis.target, mode) && (mode == betaprogramme.Disallow || basis.target.ADE)
}

// Never pass an internal reference through the public payload validator. Only
// project identifiers and revision tokens, and derive the activation from the
// same assignment so neither half can survive withdrawal independently.
func (basis eligibility) betaActivation(ctx context.Context, q *mdmdb.Queries, enrolment pgtype.UUID, config mdmdb.GetMDMDeclarativeManifestRow) (mdmdb.GetMDMDeclarativeManifestRow, error) {
	var empty mdmdb.GetMDMDeclarativeManifestRow
	mode, err := q.GetMDMBetaManifestPolicy(ctx, mdmdb.GetMDMBetaManifestPolicyParams{EnrolmentID: enrolment, Identifier: config.Identifier, ServerToken: config.ServerToken})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !basis.permitsBeta(betaprogramme.PolicyMode(mode)) {
		return empty, ErrDeclarationNotFound
	}
	if err != nil {
		return empty, err
	}
	payload, _ := json.Marshal(map[string][]string{"StandardConfigurations": {config.Identifier}})
	digest := sha256.Sum256(payload)
	return mdmdb.GetMDMDeclarativeManifestRow{DeclarationClass: "activation", DeclarationType: iosUpdateActivationType, Identifier: config.Identifier + iosUpdateActivationSuffix, ServerToken: hex.EncodeToString(digest[:]), Payload: payload}, nil
}

func servedBetaPair(ctx context.Context, q *mdmdb.Queries, enrolment pgtype.UUID, config assignedDeclaration, activation bool) (assignedDeclaration, error) {
	basis, err := readEligibility(ctx, q, enrolment)
	if err != nil {
		return assignedDeclaration{}, ErrDeclarationNotFound
	}
	row, err := basis.betaActivation(ctx, q, enrolment, config.GetMDMDeclarativeManifestRow)
	if err != nil {
		return assignedDeclaration{}, err
	}
	if activation {
		return assignedDeclaration{GetMDMDeclarativeManifestRow: row}, nil
	}
	return config, nil
}
