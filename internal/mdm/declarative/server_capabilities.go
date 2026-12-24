package declarative

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

const (
	managementClass        = "management"
	serverCapabilitiesType = "com.apple.management.server-capabilities"
	// serverCapabilitiesIdentifier names the one server-capabilities declaration
	// every compatible channel is served. Declaration identifiers are per
	// enrolment on the device, so one name serves them all.
	serverCapabilitiesIdentifier = "com.brewmdm.server-capabilities"
	// declarativeProtocolVersion is the declarative management protocol version
	// this server speaks.
	declarativeProtocolVersion = "1.0.0"
	// #nosec G101 -- this is a public domain-separation label, not a credential.
	serverCapabilitiesTokenDomain = "brewmdm.ddm.server-capabilities.v1"
)

// ErrServerCapabilitiesReserved refuses a write to the server-capabilities
// declaration: only the server knows what it supports, so no operator authors it.
var ErrServerCapabilitiesReserved = errors.New("server capabilities declaration is reserved to the server")

// serverFeature is one optional protocol feature this server implements.
type serverFeature struct {
	// parameters is the value Apple's schema puts beside the feature name.
	parameters map[string]any
	// negotiated marks a feature that works only when the client supports it
	// too: it is advertised only to a client that lists it in supported-features.
	negotiated bool
}

// serverFeatures is every optional protocol feature this build implements, by
// its wire name. Apple's pinned schema defines none (SupportedFeatures is a
// free-form dictionary), so the accurate set is empty. Adding an entry here
// changes the declaration's payload and server token on every channel that
// receives it, and the maintenance sweep or the next device read brings the
// stored manifest up to date.
var serverFeatures = map[string]serverFeature{}

// BuildServerCapabilitiesPayload is the server-capabilities payload one channel
// is served, or nil where the channel cannot take it: the client must advertise
// the declaration type and the protocol version, and Apple's schema must offer
// the type on the target.
func BuildServerCapabilitiesPayload(capabilities ClientCapabilities, target schema.Target) ([]byte, error) {
	if !capabilities.Permits(managementClass, serverCapabilitiesType) || !capabilities.SupportsVersion(declarativeProtocolVersion) {
		return nil, nil
	}
	if schema.Validate(schema.FamilyDeclaration, serverCapabilitiesType, target) != nil {
		return nil, nil
	}
	return serverCapabilitiesPayload(capabilities)
}

func serverCapabilitiesPayload(capabilities ClientCapabilities) ([]byte, error) {
	features := map[string]map[string]any{}
	for name, feature := range serverFeatures {
		if feature.negotiated && !capabilities.SupportsFeature(name) {
			continue
		}
		features[name] = feature.parameters
		if feature.parameters == nil {
			features[name] = map[string]any{}
		}
	}
	return json.Marshal(struct {
		Version           string
		SupportedFeatures map[string]map[string]any
	}{declarativeProtocolVersion, features})
}

// serverCapabilitiesRow is the manifest row of a server-capabilities payload. It
// is derived, not stored: its server token is a digest of the payload, so any
// change to what the server supports is a new revision to the device.
func serverCapabilitiesRow(payload []byte) mdmdb.GetMDMDeclarativeManifestRow {
	hash := sha256.New()
	for _, part := range []string{serverCapabilitiesTokenDomain, serverCapabilitiesIdentifier, string(payload)} {
		_, _ = hash.Write([]byte(part))
		_, _ = hash.Write([]byte{'\x1f'})
	}
	return mdmdb.GetMDMDeclarativeManifestRow{
		DeclarationClass: managementClass, DeclarationType: serverCapabilitiesType, Identifier: serverCapabilitiesIdentifier,
		ServerToken: hex.EncodeToString(hash.Sum(nil)), Payload: payload,
	}
}

// readServerCapabilities returns the row an enrolment is served, or nil where
// declarative management is not enabled on a live channel or the channel is not
// compatible. An unknown target is errEligibilityUnavailable: it says nothing
// about what the channel takes.
func readServerCapabilities(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID, capabilities ClientCapabilities, target schema.Target) (*mdmdb.GetMDMDeclarativeManifestRow, error) {
	if !capabilities.Permits(managementClass, serverCapabilitiesType) || !capabilities.SupportsVersion(declarativeProtocolVersion) {
		return nil, nil
	}
	enabled, err := queries.GetMDMStatusSubscriptionEligibility(ctx, enrolmentID)
	if err != nil || !enabled.Valid || !enabled.Bool {
		return nil, err
	}
	if err := schema.Validate(schema.FamilyDeclaration, serverCapabilitiesType, target); targetLevelValidationFailure(err) {
		return nil, fmt.Errorf("%w: %w", errEligibilityUnavailable, err)
	}
	payload, err := BuildServerCapabilitiesPayload(capabilities, target)
	if err != nil || payload == nil {
		return nil, err
	}
	row := serverCapabilitiesRow(payload)
	// The same rules a stored row is judged by, key by key.
	eligible, err := EligibleManifestRows([]mdmdb.GetMDMDeclarativeManifestRow{row}, capabilities, target)
	if err != nil || len(eligible) == 0 {
		return nil, err
	}
	return &row, nil
}

// listedServerCapabilities is the revision the last evaluated manifest lists,
// nil when it lists none. The payload is not stored; it is nil when this build
// cannot produce the one that was listed.
func listedServerCapabilities(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID) (*mdmdb.GetMDMDeclarativeManifestRow, error) {
	stored, err := queries.GetMDMEnrolmentDeclarationManifest(ctx, enrolmentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	token, err := listedServerCapabilitiesToken(stored.Manifest)
	if err != nil || token == "" {
		return nil, err
	}
	payload, err := listedServerCapabilitiesPayload(token)
	if err != nil {
		return nil, err
	}
	return &mdmdb.GetMDMDeclarativeManifestRow{
		DeclarationClass: managementClass, DeclarationType: serverCapabilitiesType, Identifier: serverCapabilitiesIdentifier,
		ServerToken: token, Payload: payload,
	}, nil
}

func listedServerCapabilitiesToken(rawManifest []byte) (string, error) {
	var manifest Manifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		return "", err
	}
	for _, item := range manifest.Declarations.Management {
		if item.Identifier == serverCapabilitiesIdentifier {
			return item.ServerToken, nil
		}
	}
	return "", nil
}

// listedServerCapabilitiesPayload finds the payload a listed server token is the
// digest of. A payload differs between clients only in which negotiated features
// it offers, so every combination this build can serve is tried: a handful of
// hashes while few features are negotiated, and one while none is.
func listedServerCapabilitiesPayload(token string) ([]byte, error) {
	negotiated := []string{}
	for name, feature := range serverFeatures {
		if feature.negotiated {
			negotiated = append(negotiated, name)
		}
	}
	for combination := range uint64(1) << len(negotiated) {
		client := ClientCapabilities{SupportedFeatures: map[string]struct{}{}}
		for position, name := range negotiated {
			if combination&(1<<position) != 0 {
				client.SupportedFeatures[name] = struct{}{}
			}
		}
		payload, err := serverCapabilitiesPayload(client)
		if err != nil {
			return nil, err
		}
		if serverCapabilitiesRow(payload).ServerToken == token {
			return payload, nil
		}
	}
	return nil, nil
}

// servedServerCapabilities is servedRow for the server-capabilities declaration.
// When eligibility cannot be judged, the revision the last evaluated manifest
// lists is served, and no other.
func servedServerCapabilities(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID) (mdmdb.GetMDMDeclarativeManifestRow, error) {
	var served *mdmdb.GetMDMDeclarativeManifestRow
	basis, err := readServedEligibility(ctx, queries, enrolmentID)
	if err == nil {
		// The manifest the device reads is judged whole, so this is too.
		served = basis.serverCapabilities
		_, err = eligibleRows(ctx, queries, enrolmentID, basis)
	}
	if errors.Is(err, errEligibilityUnavailable) {
		served, err = listedServerCapabilities(ctx, queries, enrolmentID)
	}
	if err != nil {
		return mdmdb.GetMDMDeclarativeManifestRow{}, err
	}
	if served == nil || served.Payload == nil {
		return mdmdb.GetMDMDeclarativeManifestRow{}, ErrDeclarationNotFound
	}
	return *served, nil
}

func reservedServerCapabilities(declarationType, identifier string) bool {
	return declarationType == serverCapabilitiesType || identifier == serverCapabilitiesIdentifier
}

// ServerDerived reports whether a manifest item is one the server derives
// itself. No operator assigns it, and nothing about it is stored.
func ServerDerived(class, identifier string) bool {
	return class == managementClass && identifier == serverCapabilitiesIdentifier
}

// withServerCapabilities adds the row this build derives to the eligible rows.
func (basis eligibility) withServerCapabilities(eligible []mdmdb.GetMDMDeclarativeManifestRow) []mdmdb.GetMDMDeclarativeManifestRow {
	if basis.serverCapabilities == nil {
		return eligible
	}
	return append(eligible, *basis.serverCapabilities)
}

// withoutReservedRows leaves out any stored row in the server's place (one saved
// before the type was reserved): the derived row is served instead.
func withoutReservedRows(rows []mdmdb.GetMDMDeclarativeManifestRow) []mdmdb.GetMDMDeclarativeManifestRow {
	return slices.DeleteFunc(slices.Clone(rows), func(row mdmdb.GetMDMDeclarativeManifestRow) bool {
		return reservedServerCapabilities(row.DeclarationType, row.Identifier)
	})
}
