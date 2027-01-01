// Command ownerdevicefixture encodes the Owner device projection into the
// canonical console fixture. It intentionally imports the server projection so
// JSON tags, including newly added fields, cannot be copied by hand.
package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/devicefacts"
	"github.com/m7kni/brewmdm-control-plane/internal/devicefactsrecord"
	"github.com/m7kni/brewmdm-control-plane/internal/diagnostics"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenance"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settingoverlap"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/packagerollup"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const outputPath = "web/e2e/fixtures/owner-device-fixture.json"

func main() {
	write := flag.Bool("write", false, "write the generated fixture")
	check := flag.Bool("check", false, "fail when the generated fixture is stale")
	flag.Parse()
	if *write == *check {
		fatal(errors.New("pass exactly one of --write or --check"))
	}

	root, err := repositoryRoot()
	if err != nil {
		fatal(err)
	}
	generated, err := fixtureSource()
	if err != nil {
		fatal(err)
	}
	path := filepath.Join(root, outputPath)
	if *check {
		// #nosec G304 -- outputPath is a compile-time repository-relative constant.
		current, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(current, generated) {
			fatal(fmt.Errorf("%s is stale; run go generate ./tools/ownerdevicefixture", outputPath))
		}
		return
	}
	// #nosec G306 -- this generated fixture is a checked-in, non-secret test artifact.
	if err := os.WriteFile(path, generated, 0o644); err != nil {
		fatal(err)
	}
}

func fixtureSource() ([]byte, error) {
	encoded, err := json.MarshalIndent(struct {
		OwnerDevice    ownerread.Device    `json:"ownerDevice"`
		OwnerResponses map[string]any      `json:"ownerResponses"`
		AuthResponses  map[string]any      `json:"authResponses"`
		WireShape      map[string][]string `json:"wireShape"`
	}{
		OwnerDevice:    ownerDeviceFixture(),
		OwnerResponses: ownerResponseFixtures(),
		AuthResponses:  authResponseFixtures(),
		WireShape:      ownerDeviceWireShape(),
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

// liveDeviceJSON was captured from the stage Owner devices response on 2026-09-07.
// Device, owner, name and serial values are redacted to stable test identifiers.
//
//go:embed live-device.json
var liveDeviceJSON []byte

func ownerDeviceFixture() ownerread.Device {
	var device ownerread.Device
	if err := json.Unmarshal(liveDeviceJSON, &device); err != nil {
		panic(fmt.Sprintf("decode captured Owner device fixture: %v", err))
	}
	return device
}

func ownerDeviceWireShape() map[string][]string {
	required := make([]string, 0)
	optional := make([]string, 0)
	for index := range reflect.TypeFor[ownerread.Device]().NumField() {
		field := reflect.TypeFor[ownerread.Device]().Field(index)
		tag := strings.Split(field.Tag.Get("json"), ",")
		if tag[0] == "" || tag[0] == "-" {
			continue
		}
		if len(tag) > 1 && tag[1] == "omitempty" {
			optional = append(optional, tag[0])
		} else {
			required = append(required, tag[0])
		}
	}
	sort.Strings(required)
	sort.Strings(optional)
	return map[string][]string{"required": required, "optional": optional}
}

// authResponseFixtures holds auth-client responses. They are kept apart from
// ownerResponses, whose keys are exactly the strict-parsed Owner API client
// operations. Capabilities come from server authority, never the client's
// accepted vocabulary; the persisted-auth composition test compares this
// fixture with the actual /session projection before client/browser ingress.
func authResponseFixtures() map[string]any {
	now := time.Date(2026, time.August, 8, 10, 0, 0, 0, time.UTC)
	return map[string]any{
		"getSession": map[string]any{
			"authenticated": true, "userId": "33333333-3333-4333-8333-333333333333", "displayName": nil,
			"role":         authz.Owner,
			"capabilities": authz.Capabilities(authz.Owner), "scope": "general",
			"ownerAuthority": true, "idleExpiresAt": now.Add(time.Hour),
			"absoluteExpiresAt": now.Add(2 * time.Hour),
		},
	}
}

// ownerResponseFixtures exercises every Owner read projection emitted directly
// from ownerread. The values are encoded by the server's own response structs;
// the console contract test must route each fixture through its parser.
func ownerResponseFixtures() map[string]any {
	now := time.Date(2026, time.August, 8, 10, 0, 0, 0, time.UTC)
	fixtureDevice := ownerDeviceFixture()
	macStatusItems := declarative.StatusItemsForTarget(schema.Target{OS: "macOS", Platform: "macos"})
	// Constructed from the pinned Apple software-update schemas. The captured
	// live-device input above is unchanged and has no recorded DDM projection.
	document, err := statusfacts.Apply(statusfacts.DeviceFacts{}, []statusfacts.ItemValue{
		{Name: "softwareupdate.device-id", Value: json.RawMessage(`"ConstructedModel"`)},
		{Name: "softwareupdate.install-state", Value: json.RawMessage(`"prepared"`)},
		{Name: "softwareupdate.install-reason", Value: json.RawMessage(`{"reason":["declaration"],"declaration-id":"constructed-update"}`)},
		{Name: "softwareupdate.pending-version", Value: json.RawMessage(`{"os-version":"26.1","build-version":"25B","target-local-date-time":"2026-11-01T18:30:00"}`)},
		{Name: "softwareupdate.failure-reason", Value: json.RawMessage(`{"count":1,"reason":"Constructed failure","timestamp":"2026-08-08T09:30:00+01:00"}`)},
	}, true, uuid.MustParse("77777777-7777-4777-8777-777777777777"), now, macStatusItems)
	if err != nil {
		panic(err)
	}
	// The owner read presents a correlated Mac the view of the Mac subscription,
	// not the whole current document, so the fixture is that view.
	document, _ = statusfacts.PlatformView(document, macStatusItems)
	fixtureDevice.DDMFacts = &statusfacts.EnrolmentFacts{EnrolmentID: "88888888-8888-4888-8888-888888888888", DeviceFacts: document}
	// A schema-constructed readback over the same typed DDM fixture. No
	// background registration or firewall observation is manufactured from
	// its software-update facts, nor attributed to the recorded device input.
	baseline, err := statusfacts.BuildSecurityBaseline(document, nil)
	if err != nil {
		panic(err)
	}
	securityBaseline := httpapi.MDMSecurityBaselineRead{DeviceID: fixtureDevice.ID, Status: "observed", Channels: []httpapi.MDMSecurityBaselineChannel{{EnrolmentID: fixtureDevice.DDMFacts.EnrolmentID, Channel: "device", Baseline: baseline}}}
	evaluation := ownerread.LivenessEvaluation{
		PolicyRevision: 1,
		EvaluatedAt:    now,
		StaleCutoff:    now.Add(-24 * time.Hour),
	}
	deviceDetail := fixtureDevice
	deviceDetail.LivenessEvaluation = &evaluation
	deviceID := fixtureDevice.ID
	macRecord := deviceread.LinkRecord{SerialNumber: "SYNTHETIC", ModelIdentifier: "Mac1,1", OSVersion: "27.0", LastContactAt: &now, EnrolledAt: now}
	observationID := "22222222-2222-4222-8222-222222222222"
	executionID := "33333333-3333-4333-8333-333333333333"
	identity := "homebrew/core/tree"
	workbrewVersion := "5.0.0"
	version := "2.0.0"
	policyID := "44444444-4444-4444-8444-444444444444"
	ownerID := "33333333-3333-4333-8333-333333333333"
	retirement := device.OwnerRetirementReceipt{ReceiptID: "55555555-5555-4555-8555-555555555555", RetiredByOwnerUserID: ownerID, RetiredAt: now, Members: []device.OwnerRetirementMember{{DeviceID: deviceID, AuthorityVersion: 1}}}
	facts := deviceFactsFixture(now)
	policy := retention.RuntimePolicy{RawEvidenceRetentionDays: 30, HistoryRetentionDays: 90, MaintenanceCadenceSeconds: 3600, MaintenanceBatchSize: 10, Revision: 1}
	return map[string]any{
		"listCommands":   command.OwnerCommandListResponse([]command.CommandInvocation{{ID: "66666666-6666-4666-8666-666666666666", Subcommand: command.CommandInfo, TargetEndpointIDs: []string{deviceID}, Target: &protocol.HomebrewPackageReferenceV1{Kind: "formula", Identity: identity}, Results: []command.CommandResultProjection{{EndpointID: deviceID, ExitStatus: 0, TargetState: "succeeded", OutputManifestDigest: "sha256:fixture", Truncated: false, CompletedAt: now, OutputSummary: &protocol.OperationOutputSummaryV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputSummaryV1SchemaID, ProtocolVersion: 1}, StdoutCategories: []string{"text"}, StderrCategories: []string{"none"}, Termination: "succeeded"}, Output: "{}"}}}}, ""),
		"createCommand":  command.CommandInvocation{ID: "66666666-6666-4666-8666-666666666666", Subcommand: command.CommandInfo, TargetEndpointIDs: []string{deviceID}, Target: &protocol.HomebrewPackageReferenceV1{Kind: "formula", Identity: identity}, Results: []command.CommandResultProjection{{EndpointID: deviceID, ExitStatus: 0, TargetState: "succeeded", OutputManifestDigest: "sha256:fixture", Truncated: false, CompletedAt: now, OutputSummary: &protocol.OperationOutputSummaryV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputSummaryV1SchemaID, ProtocolVersion: 1}, StdoutCategories: []string{"text"}, StderrCategories: []string{"none"}, Termination: "succeeded"}, Output: "{}"}}},
		"listDevices":    ownerread.DevicePage{Items: []ownerread.Device{fixtureDevice}, NextCursor: nil, LivenessEvaluation: evaluation},
		"getDevice":      deviceDetail,
		"getDeviceFacts": devicefacts.Current{DeviceID: deviceID, ObservationID: observationID, CollectedAt: now, AcceptedAt: now, Facts: devicefactsrecord.FromV1(facts)},
		"getDeviceMDM": deviceread.Device{DeviceID: deviceID, MDM: deviceread.MDMSource{
			Status:       "unavailable",
			SupportFlags: []deviceread.EnrolmentSupportFlag{},
			Profiles:     deviceread.MDMProfiles{Status: "unavailable", Items: []deviceread.MDMProfile{}},
			Declarative: deviceread.MDMDeclarative{
				Status:   "unavailable",
				Channels: []deviceread.MDMDeclarativeChannel{},
			},
		}},
		"getDeviceSecurityBaseline": securityBaseline,
		// Server-typed unavailable provenance, not a device-effect witness.
		"getMDMConfiguration": layerread.Configuration{EnrolmentID: fixtureDevice.DDMFacts.EnrolmentID, Status: "unavailable", Entries: []layerread.Entry{}, Intents: []layerread.Intent{}, Withheld: []layerread.Withheld{}, Conflicts: []layerread.Conflict{}, SettingOverlaps: []settingoverlap.Overlap{}, SingleCopyClashes: []settingoverlap.Clash{}},
		"getMDMLinkSuggestions": map[string]any{"items": []deviceread.LinkSuggestion{{
			EnrolmentID: uuid.MustParse(fixtureDevice.DDMFacts.EnrolmentID), DeviceChannelID: "review-mac", Status: "high", Enrolment: macRecord,
			Agents: []deviceread.LinkClaimant{{DeviceID: uuid.MustParse(deviceID), Name: fixtureDevice.Name, LastReportAt: now, LinkRecord: macRecord}},
		}}},
		"reviewMDMLink": deviceread.Correlation{Status: "verified", Confidence: "verified", Evidence: deviceread.CorrelationEvidence{Basis: "complete-current-tuple", Tuple: "complete"}, EvaluatedAt: now},
		"getUncorrelatedMDMEnrolments": struct {
			Enrolments []deviceread.UncorrelatedEnrolment `json:"enrolments"`
		}{Enrolments: []deviceread.UncorrelatedEnrolment{{SupportFlags: []deviceread.EnrolmentSupportFlag{}, Correlation: deviceread.Correlation{Status: "uncorrelated", Confidence: "none", Evidence: deviceread.CorrelationEvidence{Basis: "current-correlation-evaluation", Tuple: "unavailable"}, EvaluatedAt: now}}}},
		"retireDevices": httpapi.OwnerRetirementResponse(retirement),
		"getHomebrewInventory": ownerread.InventoryPage{
			DeviceID: deviceID, CollectedAt: now, AcceptedAt: now,
			CatalogueMetadata: []protocol.HomebrewInventoryCatalogueMetadataEntryV2{{Kind: "formula", Identity: identity, DisplayName: "tree", Availability: protocol.HomebrewInventoryCatalogueAvailabilityV2{Platform: "macos", Architecture: "arm64", Status: "no-bottle"}}}, CatalogueMetadataComplete: true,
			Items: []ownerread.InventoryItem{{Kind: "formula", Tap: stringPtr("homebrew/core"), Token: "tree", InstalledVersions: []string{version}, CurrentVersion: &version, Outdated: false}}, ItemsComplete: true, NextCursor: nil,
		},
		"getHomebrewCompliance":       compliance.DeviceCompliance{DeviceID: deviceID, Status: "compliant", FirstViolationAt: nil, LastViolationAt: nil, LatestExecutionID: &executionID, LatestOutcome: stringPtr("executed-contained")},
		"getFleetDiagnosticsLevels":   httpapi.OwnerDiagnosticsResponse(diagnostics.Configuration{Levels: diagnostics.Levels{Daemon: "info", Containment: "debug", RootHelper: "error"}, IssuedAt: now, ExpiresAt: now.Add(time.Hour), Source: diagnostics.SourceFleet}, true),
		"listDiagnosticsOverrides":    httpapi.OwnerDiagnosticsOverrideResponse(diagnostics.OverridePage{Groups: []diagnostics.OverrideEntry{{ID: "11111111-1111-4111-8111-111111111111", Name: "Lab group", Levels: diagnostics.Levels{Daemon: "info", Containment: "error", RootHelper: "error"}, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}}, Devices: []diagnostics.OverrideEntry{{ID: deviceID, Name: fixtureDevice.Name, Levels: diagnostics.Levels{Daemon: "debug", Containment: "info", RootHelper: "error"}, IssuedAt: now, ExpiresAt: now.Add(time.Hour)}}}),
		"getDeviceDiagnosticsLevels":  httpapi.OwnerDiagnosticsResponse(diagnostics.Configuration{Levels: diagnostics.Levels{Daemon: "info", Containment: "debug", RootHelper: "error"}, IssuedAt: now, ExpiresAt: now.Add(time.Hour), Source: diagnostics.SourceDevice}, true),
		"getHomebrewInventoryHistory": ownerread.InventoryHistoryPage{DeviceID: deviceID, Items: []ownerread.InventoryHistoryItem{{ObservationID: observationID, CollectedAt: now, AcceptedAt: now, LastSeenCollectedAt: now, LastSeenAcceptedAt: now, AgentVersion: "0.3.47", HomebrewVersion: "4.6.0", WorkbrewVersion: &workbrewVersion, ProjectionOutcome: "advanced-changed", ChangesComplete: true}}, NextCursor: nil},
		"getHomebrewInventoryHistoryDiff": ownerread.InventoryHistoryDiff{
			DeviceID: deviceID, FromObservationID: observationID, ToObservationID: executionID,
			ChangesComplete: true, Changes: []ownerread.InventoryPackageChange{{Kind: "formula", Identity: identity, ChangeKind: "added", BeforeInstalledVersions: []string{}, AfterInstalledVersions: []string{version}, BeforeInstalledVersionCount: 0, AfterInstalledVersionCount: 1, VersionsComplete: true}}, NextCursor: nil,
		},
		"getPackageCurrentDevices": ownerread.PackageCurrentDevicePage{Kind: "formula", Identity: identity, Items: []ownerread.PackageCurrentDevice{{DeviceID: deviceID, DeviceName: "Lab Mac", FirstObservedAt: now}}, NextCursor: nil},
		"getPackageHistory":        ownerread.PackageHistoryEventPage{Kind: "formula", Identity: identity, Items: []ownerread.PackageHistoryEvent{{DeviceID: deviceID, DeviceName: "Lab Mac", ObservationID: observationID, ChangeKind: "added", OccurredAt: now, BeforeInstalledVersions: []string{}, AfterInstalledVersions: []string{version}, BeforeInstalledVersionCount: 0, AfterInstalledVersionCount: 1, VersionsComplete: true}}, NextCursor: nil},
		"getFleetPackages":         packagerollup.Page{Items: []packagerollup.Package{{Kind: "formula", Identity: identity, DevicesInstalled: 1, OutdatedDevices: 0, DependencyCount: 1, DependentCount: 1, Installation: packagerollup.InstallationExplicit, AsOf: now}}, Truncated: false},
		"getFleetPackage":          packagerollup.Detail{Kind: "formula", Identity: identity, Devices: []packagerollup.Device{{DeviceID: deviceID, DeviceName: "Lab Mac", InstalledVersions: []string{version}, Outdated: false, CurrentVersion: &version, Installation: packagerollup.InstallationExplicit, AsOf: now}}, Truncated: false},
		"listObservedTaps":         ownerread.ObservedTapPage{Items: []ownerread.ObservedTap{{Name: "homebrew/core", Devices: 1, Packages: 1}}, Truncated: false},
		"getLicenseRollups":        packagerollup.LicensePage{Items: []packagerollup.License{{License: stringPtr("MIT"), Devices: 1, Formulae: 1}}},
		"getInvalidDeclarations":   ownerread.InvalidDeclarationPage{Total: 1, Items: []ownerread.InvalidDeclarationRow{{EnrolmentID: deviceID, Device: "Fixture Mac", Name: "Office Wi-Fi", Class: "configuration", Identifier: "test.invalid", ObservedAt: now}}},
		"getFleetDashboard": ownerread.Dashboard{
			OutdatedPackages:     &ownerread.DashboardOutdatedPackages{Count: 1, ObservedAt: &now, Packages: []ownerread.DashboardPackage{{Kind: "formula", Identity: identity, DeviceCount: 1}}},
			AgentReleaseMismatch: &ownerread.DashboardCount{Count: 1, ObservedAt: &now},
			Liveness: &ownerread.DashboardLiveness{Current: 1, NeverSeen: int64Ptr(0), ObservedAt: &now,
				CurrentByManagement: &ownerread.DashboardManagementCounts{AgentOnly: 1}, StaleByManagement: &ownerread.DashboardManagementCounts{}},
			PolicyDeviation: &ownerread.DashboardPolicyDeviation{DashboardCount: ownerread.DashboardCount{Count: 1, ObservedAt: &now}, ByManagement: &ownerread.DashboardManagementCounts{AgentOnly: 1}},
			Operations:      &ownerread.DashboardOperations{CompletedFailures: &ownerread.DashboardCount{Count: 1, ObservedAt: &now}, Running: 1, Queued: 1, RecentlyFailed: 1, ObservedAt: &now},
		},
		"getHomebrewComplianceHistory": ownerread.ComplianceHistoryPage{DeviceID: deviceID, Items: []ownerread.ComplianceHistoryItem{{ExecutionID: executionID, Operation: "install", TargetKind: "formula", TargetIdentity: identity, EffectiveRevision: 1, Outcome: "executed-contained", Status: "compliant", AcceptedAt: now}}, NextCursor: nil},
		"getDeviceTimeline":            ownerread.TimelinePage{DeviceID: deviceID, Items: []ownerread.TimelineItem{{Kind: "enrollment", OccurredAt: now}}, NextCursor: nil},
		"getPackageAdoption":           ownerread.PackageAdoptionPage{DeviceID: deviceID, Items: []ownerread.PackageAdoptionItem{{Kind: "formula", Identity: identity, State: "adopted", ObservedVersions: []string{"1.0.0"}, ObservedTaps: []string{"homebrew/core"}, EffectiveRevision: 1, DecidedAt: now, ConfirmedAt: now}}},
		"getPolicy": ownerread.PolicyResponse{Policy: ownerread.Policy{ID: &policyID, Revision: 1, ActivatedAt: &now, ActivatedByOwnerUserID: &ownerID,
			Formulae: ownerread.PolicySection{Admission: "allowlist", Allowed: []string{identity}, Required: []string{"homebrew/core/bash"}, Prohibited: []string{"homebrew/core/wget"}},
			Casks:    ownerread.PolicySection{Admission: "open", Allowed: []string{"homebrew/cask/firefox"}, Required: []string{"homebrew/cask/iterm2"}, Prohibited: []string{"homebrew/cask/flash"}}, AdministratorContact: &ownerread.AdministratorContact{Email: "owner@example.test"},
			ForbiddenLicences: []string{"GPL-3.0"}, ForbiddenPackages: []ownerread.PolicyPackageReference{{Kind: "formula", Identity: "homebrew/core/wget"}}, AllowedTaps: []string{"homebrew/core"}, TapTrustTerms: []protocol.TapTrustPairV1{}}},
		// #nosec G101 -- these are opaque synthetic custody locators, not credential material.
		"getOIDCConnection":     oidc.OwnerConnectionResponse(&oidc.Connection{Issuer: "https://issuer.example.test", ClientID: "fixture-client", ClientSecretReference: "secret://oidc/fixture", ClientSecretVersionLocator: "version/1", RedirectURI: "https://console.example.test/api/v1/auth/oidc/callback", JITEnabled: true, ConfigRevision: 1}),
		"getAdmissionQuota":     quota.OwnerQuotaStatusResponse(quota.AdmissionQuotaStatusView{Items: []quota.AdmissionQuotaStatus{{Surface: quota.AdmissionQuotaSurfaceOIDCAuthorization, State: quota.AdmissionQuotaStateLimited, RetryAt: &now}}, Usage: []quota.AccountQuotaUsage{{Scope: quota.AccountQuotaScopeEmailSends, Consumption: 1, Ceiling: 2, WindowEndsAt: &now}}}),
		"getRetentionPolicy":    retention.OwnerRuntimePolicyResponse(policy),
		"getRetentionPreview":   retention.RetentionPreview{Policy: policy, Items: []retention.RetentionPreviewItem{{RetentionClass: retention.RawInventoryEvidence, CutoffAt: now, AffectedCount: 1}, {RetentionClass: retention.NormalizedInventoryHistory, CutoffAt: now, AffectedCount: 1}}},
		"getMaintenanceHealth":  maintenance.HealthView{Domains: maintenanceFixtureDomains(now)},
		"updateRetentionPolicy": retention.RuntimePolicyUpdateResult{Status: retention.RuntimePolicyUpdated, Policy: policy},
	}
}

func stringPtr(value string) *string { return &value }
func int64Ptr(value int64) *int64    { return &value }

func deviceFactsFixture(now time.Time) protocol.DeviceFactsV1 {
	truth := true
	physicalMemory := uint64(18_000_000_000)
	capacity := uint64(1_000_000_000_000)
	free := uint64(500_000_000_000)
	uptime := uint64(3600)
	model, marketing, chip, serial := "Mac15,6", "Lab Mac", "Apple M3 Pro", "SERIAL"
	boot, locale, zone, secureBoot, xprotect := now.Format(time.RFC3339), "en_GB", "Europe/London", "full", "5294"
	return protocol.DeviceFactsV1{HashRevision: "brewmdm.device-facts/v1", CollectedAt: now.Format(time.RFC3339), OperatingSystem: protocol.DeviceOperatingSystemV1{Name: "macOS", Version: "26.0", Build: "25A100"}, Hardware: protocol.DeviceHardwareV1{ModelIdentifier: &model, MarketingName: &marketing, Architecture: "arm64", Chip: &chip, PhysicalMemoryBytes: &physicalMemory, StorageCapacityBytes: &capacity, StorageFreeBytes: &free, SerialNumber: &serial}, Runtime: protocol.DeviceRuntimeV1{UptimeSeconds: &uptime, LastBootAt: &boot, Locale: &locale, TimeZone: &zone}, Security: protocol.DeviceSecurityV1{SystemIntegrityProtectionEnabled: &truth, FileVaultEnabled: &truth, GatekeeperEnabled: &truth, FirewallEnabled: &truth, SecureBoot: &secureBoot, XprotectVersion: &xprotect}}
}

func maintenanceFixtureDomains(now time.Time) []maintenance.HealthDomain {
	domains := []string{"external_device_metadata", "invitation", "quota", "retention", "transient"}
	result := make([]maintenance.HealthDomain, 0, len(domains))
	for _, domain := range domains {
		result = append(result, maintenance.HealthDomain{Domain: domain, ReceiptState: "recorded", LastCompletedAt: &now, CursorState: "scheduled", LeaseState: "none", DueState: "scheduled", LastErrorClass: "none", LastErrorAt: nil, BacklogState: "not-indicated"})
	}
	return result
}

func repositoryRoot() (string, error) {
	directory, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(directory, "go.mod")); err == nil {
			return directory, nil
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			return "", errors.New("could not find repository root")
		}
		directory = parent
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
