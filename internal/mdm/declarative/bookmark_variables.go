package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
)

var (
	errDeclarationVariableUnresolved = errors.New("declaration-variable-unresolved")
	errFencedVariableUnresolved      = errors.New("fenced-declaration-variable-unresolved")
	errNeedsDeclarationVariableFence = errors.New("declaration requires a variable fence")
)

const (
	hostedDataAssetPathPrefix        = "/mdm/v1/assets/"
	selectHostedDataAssetSQL         = `SELECT content_type, content FROM mdm_declaration_assets WHERE declaration_id=$1 AND content_key_version IS NULL`
	selectHostedDataAssetRevisionSQL = `SELECT content_type, content FROM mdm_declaration_asset_revisions WHERE revision_id=$1 AND content_key_version IS NULL`
)

// renderDeclarationVariables expands documented target variables in every
// string value of a served declaration payload while leaving the stored
// revision untouched. skip may mark server-managed placeholder values (such as
// protected relay header references) that must not be treated as templates.
// This runs only after the exact assigned revision and request class pass the
// existing device fetch checks.
func (engine *PostgresEngine) renderDeclarationVariables(ctx context.Context, tx pgx.Tx, request Request, raw []byte, skip func(string) bool, fence *declarationVariableFence) ([]byte, error) {
	if !configvariable.HasJSONMarker(raw) {
		return raw, nil
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return nil, err
	}
	target, err := readDeclarationVariableTarget(ctx, tx, request, engine.variableEmailOpener)
	if err != nil {
		return nil, err
	}
	expanded, changed, err := configvariable.ExpandJSON(raw, limits.ResponseBytes, func(name string) (string, error) {
		id, custom := strings.CutPrefix(name, "custom_attribute:")
		if !custom {
			return target.Lookup(ctx, tx, name)
		}
		if fence == nil {
			// Snapshot selection is only a route hint. Never resolve a custom
			// value in the read-only transaction, including with escaped braces.
			return "", errNeedsDeclarationVariableFence
		}
		fence.custom = true
		return fence.lookup(ctx, tx, target, name, id)
	}, skip)
	if errors.Is(err, configvariable.ErrUnresolved) {
		if fence != nil && fence.custom {
			return nil, errFencedVariableUnresolved
		}
		return nil, errDeclarationVariableUnresolved
	}
	if err != nil {
		return nil, err
	}
	if !changed {
		return raw, nil
	}
	return expanded, nil
}

// Bind the read to the authentication generation admitted by check-in, in
// the same snapshot as the assignment. User channels cannot resolve device-target
// declaration variables.
func readDeclarationVariableTarget(ctx context.Context, tx pgx.Tx, request Request, opener configvariable.EmailOpener) (*configvariable.Target, error) {
	if request.Channel.Type != "device" {
		return nil, errDeclarationVariableUnresolved
	}
	if request.AuthenticationGeneration == uuid.Nil {
		return nil, ErrDeclarationNotFound
	}
	var serial, udid string
	err := tx.QueryRow(ctx, `SELECT COALESCE(device.serial_number,''),COALESCE(device.hardware_udid,'')
FROM mdm_enrolments enrolment JOIN mdm_devices device USING (device_channel_id)
WHERE enrolment.id=$1 AND enrolment.normalised_id=$2 AND enrolment.device_channel_id=$3
  AND enrolment.enrolment_type='device' AND enrolment.enabled AND NOT enrolment.checked_out
  AND device.authentication_generation=$4
  AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels WHERE device_channel_id=enrolment.device_channel_id)`,
		pgconv.ZeroToNullUUID(request.EnrolmentID), request.Channel.NormalisedID, request.Channel.DeviceChannelID,
		pgconv.ZeroToNullUUID(request.AuthenticationGeneration)).Scan(&serial, &udid)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrDeclarationNotFound
	}
	if err != nil {
		return nil, err
	}
	return configvariable.NewTarget(request.EnrolmentID, request.Channel.DeviceChannelID, serial, udid, opener, protectedReadBudget), nil
}

func isProtectedReference(value string) bool {
	_, ok := protectedReference(value)
	return ok
}

// dataAssetHasTemplateMarker reports whether a hosted com.apple.asset.data
// file carries template markers in a structured or text media type. Hosted
// data assets are served by the isolated asset listener without per-target
// variable rendering yet, so any templated hosted data asset fails closed here
// rather than advertising a hash of literal placeholders.
func dataAssetHasTemplateMarker(ctx context.Context, tx pgx.Tx, raw []byte) (bool, error) {
	var document struct {
		Authentication struct {
			Type string `json:"Type"`
		} `json:"Authentication"`
		Reference struct {
			DataURL string `json:"DataURL"`
		} `json:"Reference"`
	}
	if err := json.Unmarshal(raw, &document); err != nil || document.Authentication.Type != "MDM" {
		return false, nil
	}
	_, segment, ok := strings.Cut(document.Reference.DataURL, hostedDataAssetPathPrefix)
	if !ok {
		return false, nil
	}
	locator, err := canonicalid.Read(segment)
	if err != nil {
		return false, nil
	}
	var contentType string
	var content []byte
	err = tx.QueryRow(ctx, selectHostedDataAssetSQL, locator).Scan(&contentType, &content)
	if errors.Is(err, pgx.ErrNoRows) {
		err = tx.QueryRow(ctx, selectHostedDataAssetRevisionSQL, locator).Scan(&contentType, &content)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return configvariable.HasDataAssetMarker(contentType, content), nil
}
