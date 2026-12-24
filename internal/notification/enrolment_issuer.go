package notification

import (
	"context"
	"encoding/hex"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
)

// enrolmentIssuerCauses says why the operator's CA could not be used. The
// console words the same closed causes on the issuer page.
var enrolmentIssuerCauses = map[string]string{
	"dns":           "Its host name could not be resolved",
	"connect":       "The server could not connect to it",
	"tls":           "Its web server certificate is not trusted",
	"timeout":       "It did not answer in time",
	"http-status":   "It answered with an HTTP error",
	"not-scep":      "The address did not answer as a SCEP service",
	"capabilities":  "It does not offer the SCEP capabilities needed",
	"ca-untrusted":  "Its certificates do not chain to the uploaded root",
	"rejected":      "It refused the request",
	"pending":       "It held the request for manual approval",
	"bad-reply":     "Its reply could not be read",
	"leaf-key":      "It returned a certificate for a different key",
	"leaf-chain":    "It returned a certificate that does not chain to the uploaded root",
	"leaf-validity": "It returned a certificate that is not valid now or expires too soon",
	"leaf-shape":    "It returned a certificate that cannot be used as a device identity",
}

func (dispatcher *Dispatcher) enrolmentIssuerUnavailableSourceDetails(ctx context.Context, id uuid.UUID) (notificationSourceDetails, error) {
	var name, cause string
	var failures int64
	var raisedAt time.Time
	if err := dispatcher.pool.QueryRow(ctx, `SELECT issuer.display_name,outage.cause,outage.failures,outage.raised_at
 FROM mdm_enrolment_issuer_outages outage JOIN mdm_enrolment_issuers issuer ON issuer.id=outage.issuer_id WHERE outage.id=$1`, id).Scan(&name, &cause, &failures, &raisedAt); err != nil {
		return notificationSourceDetails{}, ErrUnavailable
	}
	reason, ok := enrolmentIssuerCauses[cause]
	if !ok {
		return notificationSourceDetails{}, ErrUnavailable
	}
	return notificationSourceDetails{
		Facts: []emailtmpl.Fact{
			{Label: "Certificate authority", Value: name}, {Label: "Last failure", Value: reason},
			{Label: "Failures in a row", Value: strconv.FormatInt(failures, 10)}, {Label: "Raised", Value: emailtmpl.FormatAbsolute(raisedAt)},
		},
		Link: consoleLink(dispatcher.publicOrigin, routeEnrolmentIssuer),
	}, nil
}

func (dispatcher *Dispatcher) enrolmentIssuerRevocationDueSourceDetails(ctx context.Context, id uuid.UUID) (notificationSourceDetails, error) {
	var name, cause string
	var serial []byte
	var notAfter time.Time
	if err := dispatcher.pool.QueryRow(ctx, `SELECT issuer.display_name,leaf.serial,leaf.not_after,leaf.cause
 FROM mdm_enrolment_issuer_unrecorded_leaves leaf JOIN mdm_enrolment_issuers issuer ON issuer.id=leaf.issuer_id WHERE leaf.id=$1`, id).Scan(&name, &serial, &notAfter, &cause); err != nil {
		return notificationSourceDetails{}, ErrUnavailable
	}
	reason := "It failed BrewMDM's checks"
	if cause == "record-failed" {
		reason = "It could not be recorded"
	}
	return notificationSourceDetails{
		Facts: []emailtmpl.Fact{
			{Label: "Certificate authority", Value: name}, {Label: "Serial number", Value: hex.EncodeToString(serial)},
			{Label: "Certificate expiry", Value: emailtmpl.FormatAbsolute(notAfter)}, {Label: "Reason", Value: reason},
		},
		Link: consoleLink(dispatcher.publicOrigin, routeEnrolmentIssuer),
	}, nil
}
