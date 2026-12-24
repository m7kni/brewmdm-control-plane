package httpapi

import (
	"bytes"
	"net/http"
)

func remoteOperationRequest(token, csrf []byte, body, key string) *http.Request {
	r := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/mdm/enrolments/33333333-3333-4333-8333-333333333333/remote-operations", bytes.NewBufferString(body), token, csrf)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", ownerEnrollmentTestOrigin)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	r.Header.Set("Idempotency-Key", key)
	return r
}
