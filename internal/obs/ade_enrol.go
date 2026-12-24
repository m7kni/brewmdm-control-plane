package obs

import (
	"context"
	"errors"

	"go.opentelemetry.io/otel/attribute"
)

// The ADE enrolment surface is the Apple-facing POST /mdm/v1/ade/enroll route.
// Every refusal on it names one closed step (where in the request pipeline it
// happened) and one closed cause (why), recorded on a step span, the
// brewmdm.refusals counter and one warn log. No cause is free text, and none
// ever carries a serial, UDID, IMEI, certificate, token or MachineInfo byte.
// The public HTTP response is unchanged by recording.
const (
	SurfaceADEEnrol Surface = "ade-enrol"

	StepADEEnrolRequest         Step = "request"
	StepADEEnrolMachineInfo     Step = "machineinfo-verify"
	StepADEEnrolMinimumOS       Step = "minimum-os"
	StepADEEnrolPlatformSSO     Step = "platform-sso"
	StepADEEnrolPushPrepare     Step = "push-prepare"
	StepADEEnrolIssuerNew       Step = "issuer-new"
	StepADEEnrolIssuerAdmit     Step = "issuer-admit"
	StepADEEnrolCredential      Step = "credential-prepare" // #nosec G101 -- closed pipeline step, not credential material.
	StepADEEnrolAssignmentRead  Step = "assignment-read"
	StepADEEnrolBridgeReserve   Step = "bridge-reserve"
	StepADEEnrolProfileSelect   Step = "profile-select"
	StepADEEnrolIssuanceReserve Step = "issuance-reserve"
	StepADEEnrolProfileSign     Step = "profile-sign"
	StepADEEnrolCommit          Step = "commit"

	// Request admission.
	CauseADEEnrolRequestInvalid   Cause = "request-invalid"
	CauseADEEnrolContextUnbounded Cause = "context-unbounded"
	CauseADEEnrolRequestCancelled Cause = "request-cancelled"
	CauseADEEnrolBodyEmpty        Cause = "body-empty"
	CauseADEEnrolBodyTooLarge     Cause = "body-too-large"
	CauseADEEnrolBodyReadFailed   Cause = "body-read-failed"

	// MachineInfo verification, by the stage of the verifier that refused.
	CauseADEEnrolMachineInfoEncoding     Cause = "machineinfo-encoding"
	CauseADEEnrolMachineInfoCMSStructure Cause = "machineinfo-cms-structure"
	CauseADEEnrolMachineInfoAlgorithm    Cause = "machineinfo-algorithm"
	CauseADEEnrolMachineInfoChain        Cause = "machineinfo-chain"
	CauseADEEnrolMachineInfoSignature    Cause = "machineinfo-signature"
	CauseADEEnrolMachineInfoDocument     Cause = "machineinfo-document"
	CauseADEEnrolMachineInfoBudget       Cause = "machineinfo-budget"
	CauseADEEnrolMachineInfoClaimsProof  Cause = "machineinfo-claims-proof"
	CauseADEEnrolMachineInfoUnavailable  Cause = "machineinfo-unavailable"

	// The macOS minimum-OS floor.
	CauseADEEnrolMinimumOSVersionUnavailable      Cause = "minimum-os-version-unavailable"
	CauseADEEnrolMinimumOSUpdateNotSupported      Cause = "minimum-os-update-not-supported"
	CauseADEEnrolMinimumOSUpdateDeviceUnavailable Cause = "minimum-os-update-device-unavailable"
	CauseADEEnrolMinimumOSCatalogueUnavailable    Cause = "minimum-os-catalogue-unavailable"
	CauseADEEnrolMinimumOSNoEligibleRelease       Cause = "minimum-os-no-eligible-release"
	CauseADEEnrolMinimumOSUpdateRequired          Cause = "minimum-os-update-required"
	CauseADEEnrolMinimumOSCheckUnavailable        Cause = "minimum-os-check-unavailable"
	CauseADEEnrolMinimumOSAssignmentUnavailable   Cause = "minimum-os-assignment-unavailable"

	// Setup Assistant Platform SSO (com.apple.psso.required). Required is the
	// challenge itself; the others refuse a continuation, an authentication
	// start or completion, or record a dependency that could not answer.
	CauseADEEnrolPlatformSSORequired             Cause = "platform-sso-required"
	CauseADEEnrolPlatformSSOContinuationInvalid  Cause = "platform-sso-continuation-invalid"
	CauseADEEnrolPlatformSSOContinuationRefused  Cause = "platform-sso-continuation-refused"
	CauseADEEnrolPlatformSSOChallengeOutstanding Cause = "platform-sso-challenge-outstanding"
	CauseADEEnrolPlatformSSOStartRefused         Cause = "platform-sso-start-refused"
	CauseADEEnrolPlatformSSOCompletionRefused    Cause = "platform-sso-completion-refused"
	CauseADEEnrolPlatformSSOAssignmentChanged    Cause = "platform-sso-assignment-changed"
	CauseADEEnrolPlatformSSOUnavailable          Cause = "platform-sso-unavailable"

	// Push inputs, issuer construction and issuer admission.
	CauseADEEnrolPushInputsInvalid         Cause = "push-inputs-invalid"
	CauseADEEnrolPushCustodyChanged        Cause = "push-custody-changed"
	CauseADEEnrolPushCertificateNotCurrent Cause = "push-certificate-not-current"
	CauseADEEnrolIdentifierGeneration      Cause = "identifier-generation-failed"
	CauseADEEnrolIssuerDependencies        Cause = "issuer-dependencies-invalid"
	CauseADEEnrolIssuerSignerMissing       Cause = "issuer-signer-missing"
	CauseADEEnrolIssuerConfiguration       Cause = "issuer-configuration-invalid"
	CauseADEEnrolIssuerPushCertificate     Cause = "issuer-push-certificate-invalid"
	CauseADEEnrolIssuerSigningChain        Cause = "issuer-signing-chain-invalid"
	CauseADEEnrolIssuerNotReady            Cause = "issuer-not-ready"

	// Assignment readback and profile selection.
	CauseADEEnrolAssignmentInputInvalid   Cause = "assignment-input-invalid"
	CauseADEEnrolDeviceNotAssigned        Cause = "device-not-assigned"
	CauseADEEnrolAssignmentProfileInvalid Cause = "assignment-profile-invalid"
	CauseADEEnrolAssignmentPlatform       Cause = "assignment-platform-mismatch"
	CauseADEEnrolDevicePlatformUnknown    Cause = "device-platform-unknown"
	CauseADEEnrolProfileNotDefined        Cause = "profile-not-defined"
	CauseADEEnrolProfilePlatform          Cause = "profile-platform-mismatch"
	CauseADEEnrolSignInRequired           Cause = "sign-in-required"

	// Issue, sign and commit.
	CauseADEEnrolProfileConfiguration  Cause = "profile-configuration-invalid"
	CauseADEEnrolProfileGeneration     Cause = "profile-generation-failed"
	CauseADEEnrolProfileVerification   Cause = "profile-verification-failed"
	CauseADEEnrolIssuanceRecordChanged Cause = "issuance-record-changed"

	// Shared fallbacks for a dependency failure that is not a verdict.
	CauseADEEnrolDependencyUnavailable Cause = "dependency-unavailable"

	// ADE bridge reservation and lifecycle checks. Bridge causes are shared by
	// every step that calls the bridge core.
	CauseADEEnrolBridgePrecondition        Cause = "bridge-precondition"
	CauseADEEnrolBridgeRecheck             Cause = "bridge-recheck"
	CauseADEEnrolBridgeResourcesChanged    Cause = "bridge-resources-changed"
	CauseADEEnrolBridgeSchemaUnavailable   Cause = "bridge-schema-unavailable"
	CauseADEEnrolBridgeAssignmentUnproven  Cause = "bridge-assignment-unproven"
	CauseADEEnrolBridgeAssignmentEvidence  Cause = "bridge-assignment-evidence-missing"
	CauseADEEnrolBridgeLockUnavailable     Cause = "bridge-lock-unavailable"
	CauseADEEnrolBridgeCandidatesChanged   Cause = "bridge-candidates-changed"
	CauseADEEnrolBridgeDeviceRetired       Cause = "bridge-device-retired"
	CauseADEEnrolBridgeExpired             Cause = "bridge-expired"
	CauseADEEnrolBridgePendingUnresolved   Cause = "bridge-pending-unresolved"
	CauseADEEnrolBridgeStateUnavailable    Cause = "bridge-state-unavailable"
	CauseADEEnrolBridgeLifecycleMismatch   Cause = "bridge-lifecycle-mismatch"
	CauseADEEnrolBridgeOperationDuplicated Cause = "bridge-operation-duplicate"
)

func validADEEnrolStep(step Step) bool {
	switch step {
	case StepADEEnrolRequest, StepADEEnrolMachineInfo, StepADEEnrolMinimumOS, StepADEEnrolPlatformSSO, StepADEEnrolPushPrepare, StepADEEnrolIssuerNew, StepADEEnrolIssuerAdmit, StepADEEnrolCredential, StepADEEnrolAssignmentRead, StepADEEnrolBridgeReserve, StepADEEnrolProfileSelect, StepADEEnrolIssuanceReserve, StepADEEnrolProfileSign, StepADEEnrolCommit:
		return true
	}
	return false
}

// ADEEnrolCauses lists the closed ADE enrolment cause vocabulary, for
// exhaustiveness checks and documentation. It is not a producer API.
func ADEEnrolCauses() []Cause {
	return []Cause{
		CauseADEEnrolRequestInvalid, CauseADEEnrolContextUnbounded, CauseADEEnrolRequestCancelled, CauseADEEnrolBodyEmpty, CauseADEEnrolBodyTooLarge, CauseADEEnrolBodyReadFailed,
		CauseADEEnrolMachineInfoEncoding, CauseADEEnrolMachineInfoCMSStructure, CauseADEEnrolMachineInfoAlgorithm, CauseADEEnrolMachineInfoChain, CauseADEEnrolMachineInfoSignature, CauseADEEnrolMachineInfoDocument, CauseADEEnrolMachineInfoBudget, CauseADEEnrolMachineInfoClaimsProof, CauseADEEnrolMachineInfoUnavailable,
		CauseADEEnrolMinimumOSVersionUnavailable, CauseADEEnrolMinimumOSUpdateNotSupported, CauseADEEnrolMinimumOSUpdateDeviceUnavailable, CauseADEEnrolMinimumOSCatalogueUnavailable, CauseADEEnrolMinimumOSNoEligibleRelease, CauseADEEnrolMinimumOSUpdateRequired, CauseADEEnrolMinimumOSCheckUnavailable, CauseADEEnrolMinimumOSAssignmentUnavailable,
		CauseADEEnrolPlatformSSORequired, CauseADEEnrolPlatformSSOContinuationInvalid, CauseADEEnrolPlatformSSOContinuationRefused, CauseADEEnrolPlatformSSOChallengeOutstanding, CauseADEEnrolPlatformSSOStartRefused, CauseADEEnrolPlatformSSOCompletionRefused, CauseADEEnrolPlatformSSOAssignmentChanged, CauseADEEnrolPlatformSSOUnavailable,
		CauseADEEnrolPushInputsInvalid, CauseADEEnrolPushCustodyChanged, CauseADEEnrolPushCertificateNotCurrent, CauseADEEnrolIdentifierGeneration, CauseADEEnrolIssuerDependencies, CauseADEEnrolIssuerSignerMissing, CauseADEEnrolIssuerConfiguration, CauseADEEnrolIssuerPushCertificate, CauseADEEnrolIssuerSigningChain, CauseADEEnrolIssuerNotReady,
		CauseADEEnrolAssignmentInputInvalid, CauseADEEnrolDeviceNotAssigned, CauseADEEnrolAssignmentProfileInvalid, CauseADEEnrolAssignmentPlatform, CauseADEEnrolDevicePlatformUnknown, CauseADEEnrolProfileNotDefined, CauseADEEnrolProfilePlatform, CauseADEEnrolSignInRequired,
		CauseADEEnrolProfileConfiguration, CauseADEEnrolProfileGeneration, CauseADEEnrolProfileVerification, CauseADEEnrolIssuanceRecordChanged,
		CauseADEEnrolDependencyUnavailable,
		CauseADEEnrolBridgePrecondition, CauseADEEnrolBridgeRecheck, CauseADEEnrolBridgeResourcesChanged, CauseADEEnrolBridgeSchemaUnavailable, CauseADEEnrolBridgeAssignmentUnproven, CauseADEEnrolBridgeAssignmentEvidence, CauseADEEnrolBridgeLockUnavailable, CauseADEEnrolBridgeCandidatesChanged, CauseADEEnrolBridgeDeviceRetired, CauseADEEnrolBridgeExpired, CauseADEEnrolBridgePendingUnresolved, CauseADEEnrolBridgeStateUnavailable, CauseADEEnrolBridgeLifecycleMismatch, CauseADEEnrolBridgeOperationDuplicated,
	}
}

func validADEEnrolCause(cause Cause) bool {
	for _, known := range ADEEnrolCauses() {
		if cause == known {
			return true
		}
	}
	return false
}

// ClosedCauseCarrier is implemented by a domain error that names the closed
// ADE enrolment cause it represents, without naming the pipeline step: the
// caller that knows the step attaches it. The method returns vocabulary only.
type ClosedCauseCarrier interface {
	ClosedCause() Cause
}

// CauseOf returns the closed ADE enrolment cause an error chain carries, when
// one does and the vocabulary admits it. It never inspects error text.
func CauseOf(err error) (Cause, bool) {
	var carrier ClosedCauseCarrier
	if err == nil || !errors.As(err, &carrier) {
		return "", false
	}
	cause := carrier.ClosedCause()
	if !validADEEnrolCause(cause) {
		return "", false
	}
	return cause, true
}

// adeEnrolBridgeCauses is the part of the vocabulary produced by the ADE bridge
// core. A refusal on another surface (the SCEP route) records one of these as
// its bridge cause, so an operator can tell which bridge check refused.
var adeEnrolBridgeCauses = []Cause{
	CauseADEEnrolBridgePrecondition, CauseADEEnrolBridgeRecheck, CauseADEEnrolBridgeResourcesChanged, CauseADEEnrolBridgeSchemaUnavailable, CauseADEEnrolBridgeAssignmentUnproven, CauseADEEnrolBridgeAssignmentEvidence, CauseADEEnrolBridgeLockUnavailable, CauseADEEnrolBridgeCandidatesChanged, CauseADEEnrolBridgeDeviceRetired, CauseADEEnrolBridgeExpired, CauseADEEnrolBridgePendingUnresolved, CauseADEEnrolBridgeStateUnavailable, CauseADEEnrolBridgeLifecycleMismatch, CauseADEEnrolBridgeOperationDuplicated,
}

func validADEBridgeCause(cause Cause) bool {
	for _, known := range adeEnrolBridgeCauses {
		if cause == known {
			return true
		}
	}
	return false
}

// BridgeCauseOf returns the closed ADE bridge cause an error chain carries,
// when it carries one. A MachineInfo, dependency or other cause is not a bridge
// cause. It never inspects error text.
func BridgeCauseOf(err error) (Cause, bool) {
	cause, ok := CauseOf(err)
	if !ok || !validADEBridgeCause(cause) {
		return "", false
	}
	return cause, true
}

// Span and log attributes for the extra closed evidence on a refusal. They are
// never metric dimensions: the refusals counter keeps its three labels.
const (
	attributeADEBridgeCause          = "brewmdm.ade.bridge_cause"
	attributeADEReadbackAgeSeconds   = "brewmdm.ade.readback_age_seconds"
	attributeADEReadbackBoundSeconds = "brewmdm.ade.readback_bound_seconds"
	attributeADEPlatform             = "brewmdm.ade.platform"
)

// recordRefusalWithDetail records one refusal exactly as recordRefusal does,
// with extra closed attributes on its step span and on its warn log. The step
// span is the active matching one when the caller started it, else a fresh
// child that ends with the refusal; the attributes are written under the same
// step lock as the refusal, so a racing End cannot drop them. Detail is never a
// metric dimension.
func recordRefusalWithDetail(ctx context.Context, refusal Refusal, operation SCEPOperation, messageType SCEPMessageType, detail []attribute.KeyValue) bool {
	if len(detail) == 0 || ctx == nil || !validRefusal(refusal) || readCancellation(refusal) {
		return recordRefusal(ctx, refusal, operation, messageType, nil)
	}
	logger := loggerFromContext(ctx)
	if logger == nil {
		return false
	}
	args := make([]any, 0, 2*len(detail))
	for _, kv := range detail {
		args = append(args, string(kv.Key), kv.Value.AsInterface())
	}
	return recordRefusal(WithLogger(ctx, logger.With(args...)), refusal, operation, messageType, detail)
}

// ADEEnrolReadback is the age of a serial's latest synced assignment readback
// and the observation bound, in whole seconds. It is numeric evidence for the
// operator, never an admission input: a refusal carries it, it never decides.
type ADEEnrolReadback struct {
	// AgeSeconds is meaningful only when HasAge: a serial with no readback has
	// no age.
	AgeSeconds int64
	HasAge     bool
	// BoundSeconds is the configured observation bound (the limits file's
	// assignmentObservationAgeSeconds). Zero means unknown, and nothing is
	// recorded.
	BoundSeconds int64
}

// ADEEnrolReadbackCarrier is implemented by a domain error that carries the
// readback age evidence of the refusal it represents.
type ADEEnrolReadbackCarrier interface {
	ADEEnrolReadback() ADEEnrolReadback
}

// ReadbackOf returns the readback evidence an error chain carries.
func ReadbackOf(err error) (ADEEnrolReadback, bool) {
	var carrier ADEEnrolReadbackCarrier
	if err == nil || !errors.As(err, &carrier) {
		return ADEEnrolReadback{}, false
	}
	readback := carrier.ADEEnrolReadback()
	return readback, readback.BoundSeconds > 0
}

func readbackCause(cause Cause) bool {
	return cause == CauseADEEnrolDeviceNotAssigned || cause == CauseADEEnrolBridgeAssignmentUnproven
}

// RecordADEEnrolRefusalWithReadback records an ADE enrolment refusal and, for
// the two assignment causes, the readback age and bound as numeric span and log
// attributes. Any other refusal records exactly as RecordRefusal does.
func RecordADEEnrolRefusalWithReadback(ctx context.Context, refusal Refusal, readback ADEEnrolReadback) bool {
	var detail []attribute.KeyValue
	if refusal.Surface == SurfaceADEEnrol && readbackCause(refusal.Cause) && readback.BoundSeconds > 0 {
		if readback.HasAge && readback.AgeSeconds >= 0 {
			detail = append(detail, attribute.Int64(attributeADEReadbackAgeSeconds, readback.AgeSeconds))
		}
		detail = append(detail, attribute.Int64(attributeADEReadbackBoundSeconds, readback.BoundSeconds))
	}
	return recordRefusalWithDetail(ctx, refusal, "", "", detail)
}

// ADEEnrolPlatform is the closed platform an admitted ADE enrolment was issued
// for. One iOS value covers iPhone and iPad.
type ADEEnrolPlatform string

const (
	ADEEnrolPlatformMacOS ADEEnrolPlatform = "macOS"
	ADEEnrolPlatformIOS   ADEEnrolPlatform = "iOS"
)

// RecordADEEnrolAdmitted logs one info line for an admitted ADE enrolment with
// its closed platform and nothing else: no serial, identity or profile byte.
// A platform outside the vocabulary records nothing.
func RecordADEEnrolAdmitted(ctx context.Context, platform ADEEnrolPlatform) bool {
	if platform != ADEEnrolPlatformMacOS && platform != ADEEnrolPlatformIOS {
		return false
	}
	logger := loggerFromContext(ctx)
	if logger == nil {
		return false
	}
	logger.InfoContext(ctx, "brewmdm.ade.enrol.admitted", requestAttributes(ctx, []any{"event.kind", "admission", "brewmdm.surface", string(SurfaceADEEnrol), attributeADEPlatform, string(platform)})...)
	return true
}
