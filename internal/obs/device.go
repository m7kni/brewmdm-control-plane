package obs

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

const (
	SurfaceSCEP             Surface = "mdm-scep"
	SurfaceMDMServiceConfig Surface = "mdm-service-config"
	SurfaceMDMAsset         Surface = "mdm-asset"
	StepDeviceRequest       Step    = "request"

	CauseSCEPPath                 Cause = "scep-path-not-found"
	CauseSCEPAuthority            Cause = "scep-authority-unavailable"
	CauseSCEPMethod               Cause = "scep-method-not-allowed"
	CauseSCEPOperation            Cause = "scep-operation-unsupported"
	CauseSCEPTooLarge             Cause = "scep-request-too-large"
	CauseSCEPRead                 Cause = "scep-request-read-failed"
	CauseSCEPParse                Cause = "scep-message-invalid"
	CauseSCEPMessageType          Cause = "scep-message-type-unsupported"
	CauseSCEPEnvelope             Cause = "scep-envelope-invalid"
	CauseSCEPKey                  Cause = "scep-key-invalid"
	CauseSCEPChallengeUnavailable Cause = "scep-challenge-unavailable"
	CauseSCEPChallengeRejected    Cause = "scep-challenge-rejected"
	CauseSCEPIdentityUnavailable  Cause = "scep-identity-unavailable"
	CauseSCEPIdentityUnauthorized Cause = "scep-identity-unauthorized"
	CauseSCEPIssuance             Cause = "scep-issuance-unavailable"
	CauseSCEPPersistence          Cause = "scep-persistence-unavailable"
	// The relayed external issuer. A request for an external token that asks
	// for more than its own common name, or that repeats inside the attempt
	// interval, is refused before any call to the operator's CA.
	CauseSCEPExternalRequest  Cause = "scep-external-request-refused"
	CauseSCEPExternalInterval Cause = "scep-external-attempt-limited"
	// Outcomes of the call to the operator's CA, and of the checks on the
	// certificate it returned. The set matches the issuer's stored failure
	// causes; enrol.ExternalUpstreamCause maps one to the other.
	CauseSCEPUpstreamDNS          Cause = "scep-upstream-dns"
	CauseSCEPUpstreamConnect      Cause = "scep-upstream-connect"
	CauseSCEPUpstreamTLS          Cause = "scep-upstream-tls"
	CauseSCEPUpstreamTimeout      Cause = "scep-upstream-timeout"
	CauseSCEPUpstreamHTTPStatus   Cause = "scep-upstream-http-status"
	CauseSCEPUpstreamNotSCEP      Cause = "scep-upstream-not-scep"
	CauseSCEPUpstreamCapabilities Cause = "scep-upstream-capabilities"
	CauseSCEPUpstreamCAUntrusted  Cause = "scep-upstream-ca-untrusted"
	CauseSCEPUpstreamRejected     Cause = "scep-upstream-rejected"
	CauseSCEPUpstreamPending      Cause = "scep-upstream-pending"
	CauseSCEPUpstreamBadReply     Cause = "scep-upstream-bad-reply"
	CauseSCEPUpstreamLeafKey      Cause = "scep-upstream-leaf-key"
	CauseSCEPUpstreamLeafChain    Cause = "scep-upstream-leaf-chain"
	CauseSCEPUpstreamLeafValidity Cause = "scep-upstream-leaf-validity"
	CauseSCEPUpstreamLeafShape    Cause = "scep-upstream-leaf-shape"
	CauseServiceConfigPath        Cause = "service-config-path-not-found"
	CauseServiceConfigMethod      Cause = "service-config-method-not-allowed"
	// The asset selector deliberately cannot distinguish identity from assignment
	// refusal. Reuse the unclassified vocabulary, never infer a historical cause.
	CauseAssetUnclassified Cause = "refused-unclassified"
	CauseAssetRequest      Cause = "asset-request-invalid"
	CauseAssetUnavailable  Cause = "asset-delivery-unavailable"
)

type SCEPOperation string
type SCEPMessageType string

const (
	SCEPOperationUnknown   SCEPOperation   = "unknown"
	SCEPOperationGetCACaps SCEPOperation   = "GetCACaps"
	SCEPOperationGetCACert SCEPOperation   = "GetCACert"
	SCEPOperationPKI       SCEPOperation   = "PKIOperation"
	SCEPMessageUnknown     SCEPMessageType = "unknown"
	SCEPMessagePKCSReq     SCEPMessageType = "PKCSReq"
	SCEPMessageRenewalReq  SCEPMessageType = "RenewalReq"
	SCEPMessageUpdateReq   SCEPMessageType = "UpdateReq"
	SCEPMessageCertRep     SCEPMessageType = "CertRep"
)

func validSCEPDetails(operation SCEPOperation, messageType SCEPMessageType) bool {
	switch operation {
	case SCEPOperationUnknown, SCEPOperationGetCACaps, SCEPOperationGetCACert, SCEPOperationPKI:
	default:
		return false
	}
	switch messageType {
	case SCEPMessageUnknown, SCEPMessagePKCSReq, SCEPMessageRenewalReq, SCEPMessageUpdateReq, SCEPMessageCertRep:
		return operation == SCEPOperationPKI || messageType == SCEPMessageUnknown
	default:
		return false
	}
}

func scepAttributes(operation SCEPOperation, messageType SCEPMessageType) []attribute.KeyValue {
	return []attribute.KeyValue{attribute.String("brewmdm.scep.operation", string(operation)), attribute.String("brewmdm.scep.message_type", string(messageType))}
}

// RecordSCEPDetails records only normalized protocol values, never raw query or
// ASN.1 values. Unknown input must be mapped to the explicit unknown sentinel.
func RecordSCEPDetails(ctx context.Context, operation SCEPOperation, messageType SCEPMessageType) {
	if ctx != nil && validSCEPDetails(operation, messageType) {
		trace.SpanFromContext(ctx).SetAttributes(scepAttributes(operation, messageType)...)
	}
}

// RecordSCEPRefusal extends the closed recorder without a metadata escape hatch.
// Protocol details are span/log fields only, not metric dimensions.
func RecordSCEPRefusal(ctx context.Context, cause Cause, status StatusCode, operation SCEPOperation, messageType SCEPMessageType) bool {
	if !validSCEPDetails(operation, messageType) {
		return false
	}
	return recordRefusal(ctx, Refusal{Surface: SurfaceSCEP, Step: StepDeviceRequest, Cause: cause, Status: status}, operation, messageType, nil)
}

// RecordSCEPRefusalWithBridgeCause is RecordSCEPRefusal for a refusal an ADE
// bridge check caused: it also records the bridge's closed cause as a span and
// log attribute, never as a metric label. A cause that is not a bridge cause
// is dropped and the refusal still records.
func RecordSCEPRefusalWithBridgeCause(ctx context.Context, cause Cause, status StatusCode, operation SCEPOperation, messageType SCEPMessageType, bridge Cause) bool {
	if !validSCEPDetails(operation, messageType) {
		return false
	}
	var detail []attribute.KeyValue
	if validADEBridgeCause(bridge) {
		detail = append(detail, attribute.String(attributeADEBridgeCause, string(bridge)))
	}
	return recordRefusalWithDetail(ctx, Refusal{Surface: SurfaceSCEP, Step: StepDeviceRequest, Cause: cause, Status: status}, operation, messageType, detail)
}

func validDeviceCause(surface Surface, cause Cause) bool {
	switch surface {
	case SurfaceSCEP:
		switch cause {
		case CauseSCEPPath, CauseSCEPAuthority, CauseSCEPMethod, CauseSCEPOperation, CauseSCEPTooLarge, CauseSCEPRead, CauseSCEPParse, CauseSCEPMessageType, CauseSCEPEnvelope, CauseSCEPKey, CauseSCEPChallengeUnavailable, CauseSCEPChallengeRejected, CauseSCEPIdentityUnavailable, CauseSCEPIdentityUnauthorized, CauseSCEPIssuance, CauseSCEPPersistence,
			CauseSCEPExternalRequest, CauseSCEPExternalInterval,
			CauseSCEPUpstreamDNS, CauseSCEPUpstreamConnect, CauseSCEPUpstreamTLS, CauseSCEPUpstreamTimeout, CauseSCEPUpstreamHTTPStatus,
			CauseSCEPUpstreamNotSCEP, CauseSCEPUpstreamCapabilities, CauseSCEPUpstreamCAUntrusted, CauseSCEPUpstreamRejected, CauseSCEPUpstreamPending,
			CauseSCEPUpstreamBadReply, CauseSCEPUpstreamLeafKey, CauseSCEPUpstreamLeafChain, CauseSCEPUpstreamLeafValidity, CauseSCEPUpstreamLeafShape:
			return true
		}
		return false
	case SurfaceMDMServiceConfig:
		return cause == CauseServiceConfigPath || cause == CauseServiceConfigMethod
	case SurfaceMDMAsset:
		return cause == CauseAssetUnclassified || cause == CauseAssetRequest || cause == CauseAssetUnavailable
	}
	return false
}
