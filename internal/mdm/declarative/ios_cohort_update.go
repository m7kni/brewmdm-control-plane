package declarative

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

const iosUpdateActivationType = "com.apple.activation.simple"
const iosUpdateActivationSuffix = ".activation"

// IOSUpdateCapabilityRefusalTx checks the current generation's advertisement
// for both parts of the mobile update. DDM enablement alone isn't evidence of
// support for a particular declaration.
func IOSUpdateCapabilityRefusalTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (string, error) {
	raw, err := mdmdb.New(tx).GetMDMEnrolmentDeclarativeCapabilities(ctx, pgconv.ZeroToNullUUID(enrolment))
	if err != nil {
		return "", err
	}
	return iosUpdateCapabilityRefusal(raw), nil
}

func iosUpdateCapabilityRefusal(raw []byte) string {
	capabilities := ParseClientCapabilities(raw)
	if !capabilities.Permits("configuration", updateenforcement.DeclarationType) || !capabilities.Permits("activation", iosUpdateActivationType) {
		return "The device has not reported support for declarative update enforcement and its activation."
	}
	return ""
}

// IOSUpdateCapabilityRefusalsTx is IOSUpdateCapabilityRefusalTx for many
// enrolments in one statement. A missing enrolment is pgx.ErrNoRows.
func IOSUpdateCapabilityRefusalsTx(ctx context.Context, tx pgx.Tx, enrolments []uuid.UUID) (map[uuid.UUID]string, error) {
	refusals := make(map[uuid.UUID]string, len(enrolments))
	if len(enrolments) == 0 {
		return refusals, nil
	}
	rows, err := tx.Query(ctx, `SELECT enrolment.id,`+statusfacts.CurrentCapabilitiesExpression("enrolment")+` FROM mdm_enrolments enrolment WHERE enrolment.id=ANY($1::uuid[])`, enrolments)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var enrolment uuid.UUID
		var raw []byte
		if err = rows.Scan(&enrolment, &raw); err != nil {
			return nil, err
		}
		refusals[enrolment] = iosUpdateCapabilityRefusal(raw)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for _, enrolment := range enrolments {
		if _, found := refusals[enrolment]; !found {
			return nil, pgx.ErrNoRows
		}
	}
	return refusals, nil
}

// latestMacUpdateSource recognises the publisher's reserved scope.UUID form.
// Only an assigned source is used, never a prepared link or an operator label.
func latestMacUpdateSource(identifier string) bool {
	value, reserved := strings.CutPrefix(identifier, CohortUpdateSourcePrefix)
	if !reserved {
		return false
	}
	scope, source, ok := strings.Cut(value, ".")
	if !ok || !latestSourceUUID(source) {
		return false
	}
	return scope == "server" || scope == "laptop" || latestSourceUUID(scope)
}

func latestSourceUUID(value string) bool {
	return canonicalid.Valid(value)
}

func latestUpdateSource(identifier string) bool {
	return strings.HasPrefix(identifier, updateenforcement.LatestIOSSourcePrefix) || latestMacUpdateSource(identifier)
}

// latestUpdateActivation derives the activation from the assigned, immutable
// enforcement. It has no independent assignment: withdrawing or replacing the
// configuration removes both from the manifest.
func latestUpdateActivation(config mdmdb.GetMDMDeclarativeManifestRow) (mdmdb.GetMDMDeclarativeManifestRow, bool) {
	if config.DeclarationType != updateenforcement.DeclarationType || !latestUpdateSource(config.Identifier) {
		return mdmdb.GetMDMDeclarativeManifestRow{}, false
	}
	payload, _ := json.Marshal(map[string][]string{"StandardConfigurations": {config.Identifier}})
	token := sha256.Sum256(payload)
	return mdmdb.GetMDMDeclarativeManifestRow{
		DeclarationClass: "activation", DeclarationType: iosUpdateActivationType,
		Identifier: config.Identifier + iosUpdateActivationSuffix, ServerToken: hex.EncodeToString(token[:]), Payload: payload,
	}, true
}
