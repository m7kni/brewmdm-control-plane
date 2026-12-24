package enrol

import (
	"net/http"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/smallstep/scep"
)

func closedSCEPOperation(value string) obs.SCEPOperation {
	switch value {
	case "GetCACaps":
		return obs.SCEPOperationGetCACaps
	case "GetCACert":
		return obs.SCEPOperationGetCACert
	case "PKIOperation":
		return obs.SCEPOperationPKI
	default:
		return obs.SCEPOperationUnknown
	}
}

func closedSCEPMessageType(value scep.MessageType) obs.SCEPMessageType {
	switch value {
	case scep.PKCSReq:
		return obs.SCEPMessagePKCSReq
	case scep.RenewalReq:
		return obs.SCEPMessageRenewalReq
	case scep.UpdateReq:
		return obs.SCEPMessageUpdateReq
	case scep.CertRep:
		return obs.SCEPMessageCertRep
	default:
		return obs.SCEPMessageUnknown
	}
}

// writeSCEPPersistenceRefusal is writeSCEPRefusal for a persistence failure: when
// the error chain carries an ADE bridge cause, that closed cause is recorded as
// a span and log attribute too. The response is the same either way.
func writeSCEPPersistenceRefusal(response http.ResponseWriter, request *http.Request, operation obs.SCEPOperation, messageType obs.SCEPMessageType, body string, status int, cause obs.Cause, err error) {
	if bridge, ok := obs.BridgeCauseOf(err); ok {
		obs.RecordSCEPRefusalWithBridgeCause(request.Context(), cause, obs.StatusCode(status), operation, messageType, bridge)
		http.Error(response, body, status)
		return
	}
	writeSCEPRefusal(response, request, operation, messageType, body, status, cause)
}

func writeSCEPRefusal(response http.ResponseWriter, request *http.Request, operation obs.SCEPOperation, messageType obs.SCEPMessageType, body string, status int, cause obs.Cause) {
	obs.RecordSCEPRefusal(request.Context(), cause, obs.StatusCode(status), operation, messageType)
	http.Error(response, body, status)
}
