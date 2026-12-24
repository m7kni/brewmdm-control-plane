package inventory

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/micromdm/plist"
)

// Certificate sources: the imperative CertificateList reply and the
// declarative security.certificate.list status item.
const (
	CertificateSourceList        = "certificate-list"
	CertificateSourceDeclarative = "declarative"
)

// Certificate parse states. An unreadable certificate keeps what the device
// said about it (common name, is-identity, the fingerprint of the bytes it
// sent) and is stored, never dropped.
const (
	CertificateParsed     = "parsed"
	CertificateUnreadable = "unreadable"
)

// Certificate expiry states as the device page and the API show them.
const (
	CertificateExpired  = "expired"
	CertificateExpiring = "expiring"
	CertificateValid    = "valid"
	CertificateUnknown  = "unknown"
)

// declarativeCertificateItem is the DDM status item the declarative source
// reads.
const declarativeCertificateItem = "security.certificate.list"

// Certificate is one certificate a device reported, parsed from the DER bytes
// Apple sends. Key identifies it within its source: the list index of a
// CertificateList reply, or the status item identifier.
type Certificate struct {
	Source                string
	Key                   string
	State                 string
	CommonName            *string
	Subject               *string
	Issuer                *string
	SerialNumber          *string
	NotBefore             *time.Time
	NotAfter              *time.Time
	IsIdentity            *bool
	SHA256                *string
	DeclarationIdentifier *string
}

// ExpiryState classifies a certificate against now and the warning window:
// expired at or after not-after, expiring when not-after falls inside the
// window, otherwise valid. A certificate with no readable expiry is unknown.
func ExpiryState(notAfter *time.Time, now time.Time, window time.Duration) string {
	if notAfter == nil {
		return CertificateUnknown
	}
	if !now.Before(*notAfter) {
		return CertificateExpired
	}
	if notAfter.Sub(now) <= window {
		return CertificateExpiring
	}
	return CertificateValid
}

// CertificateAlarmBatch is how many certificates one expiry alarm pass takes.
func CertificateAlarmBatch() int { return limits.CertificateAlarmBatch }

// CertificateExpiryWindow is the shipped expiry warning window.
func CertificateExpiryWindow() time.Duration {
	return time.Duration(limits.CertificateExpiryWarningSeconds) * time.Second
}

// ParseCertificateList reads a CertificateList reply: each item carries
// CommonName, IsIdentity and Data (DER). ok is false when the reply has no
// list at all. Every certificate is kept; observed is what the device reported.
func ParseCertificateList(raw []byte) (certificates []Certificate, observed int, ok bool) {
	var root map[string]any
	if len(raw) == 0 || plist.Unmarshal(raw, &root) != nil {
		return nil, 0, false
	}
	list, isList := root["CertificateList"].([]any)
	if !isList {
		return nil, 0, false
	}
	observed = len(list)
	certificates = make([]Certificate, 0, len(list))
	for index, element := range list {
		item, _ := element.(map[string]any)
		certificate := Certificate{Source: CertificateSourceList, Key: strconv.Itoa(index)}
		if name, ok := item["CommonName"].(string); ok {
			certificate.CommonName = boundedText(name)
		}
		if identity, ok := item["IsIdentity"].(bool); ok {
			certificate.IsIdentity = &identity
		}
		data, _ := item["Data"].([]byte)
		certificates = append(certificates, describeCertificate(certificate, data))
	}
	return certificates, observed, true
}

// declarativeCertificate is one element of the security.certificate.list
// status item value.
type declarativeCertificate struct {
	Identifier            *string `json:"identifier"`
	DeclarationIdentifier *string `json:"declaration-identifier"`
	SubjectSummary        *string `json:"subject-summary"`
	IsIdentity            *bool   `json:"is-identity"`
	Data                  *string `json:"data"`
	Removed               *bool   `json:"_removed"`
}

// ParseDeclarativeCertificates reads the security.certificate.list value.
// Removed lists the identifiers an incremental report withdrew. ok is false
// when the value is not a list of identified elements.
func ParseDeclarativeCertificates(value json.RawMessage) (certificates []Certificate, removed []string, ok bool) {
	var elements []declarativeCertificate
	if json.Unmarshal(value, &elements) != nil || elements == nil {
		return nil, nil, false
	}
	seen := map[string]bool{}
	for _, element := range elements {
		if element.Identifier == nil || *element.Identifier == "" || seen[*element.Identifier] {
			return nil, nil, false
		}
		seen[*element.Identifier] = true
		// An identifier longer than the stored key bound cannot be kept: the
		// element is skipped, never stored truncated under another name.
		if len(*element.Identifier) > limits.CertificateItemKeyBytes || !utf8.ValidString(*element.Identifier) || strings.ContainsRune(*element.Identifier, 0) {
			continue
		}
		if element.Removed != nil && *element.Removed {
			removed = append(removed, *element.Identifier)
			continue
		}
		certificate := Certificate{Source: CertificateSourceDeclarative, Key: *element.Identifier, IsIdentity: element.IsIdentity}
		if element.SubjectSummary != nil {
			certificate.CommonName = boundedText(*element.SubjectSummary)
		}
		if element.DeclarationIdentifier != nil && *element.DeclarationIdentifier != "" {
			certificate.DeclarationIdentifier = boundedText(*element.DeclarationIdentifier)
		}
		var der []byte
		if element.Data != nil {
			// A decode error can still return a complete DER prefix. Keep the
			// inventory item unreadable rather than qualifying that prefix.
			if decoded, err := base64.StdEncoding.Strict().DecodeString(*element.Data); err == nil {
				der = decoded
			}
		}
		certificates = append(certificates, describeCertificate(certificate, der))
	}
	return certificates, removed, true
}

// describeCertificate parses DER and fills the fields Apple never sends
// separately. The fingerprint covers the bytes the device sent, so an
// unreadable certificate can still be matched.
func describeCertificate(certificate Certificate, der []byte) Certificate {
	certificate.State = CertificateUnreadable
	if len(der) == 0 {
		return certificate
	}
	digest := sha256.Sum256(der)
	fingerprint := hex.EncodeToString(digest[:])
	certificate.SHA256 = &fingerprint
	parsed, err := x509.ParseCertificate(der)
	if err != nil || parsed.SerialNumber == nil {
		return certificate
	}
	subject, issuer := distinguishedName(parsed.Subject), distinguishedName(parsed.Issuer)
	serial := serialHex(parsed.SerialNumber)
	// A serial longer than the stored bound (RFC 5280 allows 20 octets; a
	// device can report more) makes the certificate unreadable rather than
	// failing the whole reply: its fingerprint and device values remain.
	if len(strings.TrimPrefix(serial, "-")) > limits.CertificateSerialHexDigits {
		return certificate
	}
	notBefore, notAfter := parsed.NotBefore.UTC(), parsed.NotAfter.UTC()
	certificate.State = CertificateParsed
	certificate.Subject, certificate.Issuer, certificate.SerialNumber = boundedText(subject), boundedText(issuer), &serial
	certificate.NotBefore, certificate.NotAfter = &notBefore, &notAfter
	if certificate.CommonName == nil && parsed.Subject.CommonName != "" {
		certificate.CommonName = boundedText(parsed.Subject.CommonName)
	}
	return certificate
}

func distinguishedName(name pkix.Name) string { return name.String() }

// serialHex is the colon-free upper-case hexadecimal form administrators and
// certificate authorities quote; a negative serial (invalid, but parsed by
// Go) keeps its sign.
func serialHex(serial *big.Int) string {
	if serial.Sign() < 0 {
		return "-" + strings.ToUpper(new(big.Int).Neg(serial).Text(16))
	}
	return strings.ToUpper(serial.Text(16))
}

// boundedText keeps valid UTF-8 up to the stored text bound and drops
// anything else rather than store bytes a reader cannot show.
func boundedText(value string) *string {
	if value == "" || len(value) > limits.CertificateTextBytes || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
		return nil
	}
	return &value
}

// RecordCertificateList replaces the enrolment's CertificateList certificates
// with this acknowledged reply, inside the authenticated command-result
// transaction. A reply with no list leaves the previous record alone. Every
// certificate in the reply is kept.
func RecordCertificateList(ctx context.Context, tx pgx.Tx, enrolmentID, commandID uuid.UUID, observedAt time.Time, raw []byte) error {
	var root map[string]any
	if plist.Unmarshal(raw, &root) != nil {
		return nil
	}
	if _, isList := root["CertificateList"].([]any); !isList {
		return nil
	}
	certificates, _, _ := ParseCertificateList(raw)
	prior, err := priorCertificateExpiryReceipts(ctx, tx, enrolmentID, CertificateSourceList, observedAt, certificates)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM mdm_device_certificates WHERE enrolment_id=$1 AND source=$2`, enrolmentID, CertificateSourceList); err != nil {
		return err
	}
	receiptID := uuid.New()
	for _, certificate := range certificates {
		if err := insertCertificate(ctx, tx, enrolmentID, &commandID, nil, observedAt, certificate, receiptID, prior); err != nil {
			return err
		}
	}
	return nil
}

// CurrentCertificatePredicate returns a SQL boolean expression that is true
// only for a stored certificate (row alias) the enrolment's current
// authentication generation reported. A declarative row needs its status
// report to carry the device channel's current, non-NULL generation, the
// shared statusfacts predicate; a CertificateList row needs its command still
// acknowledged on the enrolment's queue, which every Authenticate clears. An
// enrolment UUID that survives reauthentication or re-enrolment therefore
// never shows the previous generation's certificates.
func CurrentCertificatePredicate(alias string) string {
	fact := statusfacts.CurrentGenerationFactPredicate(alias)
	return fmt.Sprintf(`((%[1]s.source='declarative' AND %[2]s) OR (%[1]s.source='certificate-list' AND EXISTS (
 SELECT 1 FROM mdm_enrolment_queue certificate_queue
 JOIN mdm_command_results certificate_result ON certificate_result.queue_id=certificate_queue.id AND certificate_result.status='Acknowledged'
 WHERE certificate_queue.enrolment_id=%[1]s.enrolment_id AND certificate_queue.command_id=%[1]s.command_id AND certificate_queue.state='acknowledged')))`, alias, fact)
}

// CurrentDeclarativeReportPredicate returns a SQL boolean expression that is
// true when the enrolment named by enrolmentExpr has stored a status report of
// its device channel's current authentication generation that carries a
// security.certificate.list item that ParseDeclarativeCertificates accepts (flat or
// nested wire encoding, an array of objects with unique identifiers and
// correctly typed fields, and no device error for the item). The item
// may be empty or hold only removals: the report still says what the device
// has, so the certificate read treats it as observed with no rows. A report of
// an earlier generation never counts.
func CurrentDeclarativeReportPredicate(enrolmentExpr string) string {
	return fmt.Sprintf(`EXISTS (
 SELECT 1 FROM mdm_declaration_status_reports dcr
 JOIN mdm_enrolments dce ON dce.id=dcr.enrolment_id
 JOIN mdm_devices dcd ON dcd.device_channel_id=dce.device_channel_id
 WHERE dcr.enrolment_id=%s
 AND dcd.authentication_generation IS NOT NULL
 AND dcr.authentication_generation=dcd.authentication_generation
 AND public.mdm_status_report_carries_certificates(dcr.report))`, enrolmentExpr)
}

// RecordDeclarativeCertificates applies one status report's
// security.certificate.list value. A full report replaces the declarative
// certificates; an incremental one updates the elements it names and deletes
// those it marks removed. A value that is not a list (the device could not
// return the item) changes nothing.
func RecordDeclarativeCertificates(ctx context.Context, tx pgx.Tx, enrolmentID, reportID uuid.UUID, observedAt time.Time, value json.RawMessage, fullReport bool) error {
	certificates, removed, ok := ParseDeclarativeCertificates(value)
	if !ok {
		return nil
	}
	// Rows a previous authentication generation reported are not this
	// device's any more: drop them before merging, so neither the merge nor
	// the bound counts them.
	if _, err := tx.Exec(ctx, `DELETE FROM mdm_device_certificates c WHERE c.enrolment_id=$1 AND c.source=$2 AND NOT `+CurrentCertificatePredicate("c"), enrolmentID, CertificateSourceDeclarative); err != nil {
		return err
	}
	prior, err := priorCertificateExpiryReceipts(ctx, tx, enrolmentID, CertificateSourceDeclarative, observedAt, certificates)
	if err != nil {
		return err
	}
	if fullReport {
		if _, err := tx.Exec(ctx, `DELETE FROM mdm_device_certificates WHERE enrolment_id=$1 AND source=$2`, enrolmentID, CertificateSourceDeclarative); err != nil {
			return err
		}
	} else {
		keys := make([]string, 0, len(removed)+len(certificates))
		keys = append(keys, removed...)
		for _, certificate := range certificates {
			keys = append(keys, certificate.Key)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM mdm_device_certificates WHERE enrolment_id=$1 AND source=$2 AND item_key=ANY($3::text[])`, enrolmentID, CertificateSourceDeclarative, keys); err != nil {
			return err
		}
	}
	receiptID := uuid.New()
	for _, certificate := range certificates {
		if err := insertCertificate(ctx, tx, enrolmentID, nil, &reportID, observedAt, certificate, receiptID, prior); err != nil {
			return err
		}
	}
	return nil
}

// RecordDeclarativeReport records the security.certificate.list item of one
// applied status report. A report without the item, or one carrying the
// device's error for it, leaves the declarative certificates as they were.
func RecordDeclarativeReport(ctx context.Context, tx pgx.Tx, enrolmentID, reportID uuid.UUID, observedAt time.Time, items []statusfacts.ItemValue, fullReport bool) error {
	for _, item := range items {
		if item.Name == declarativeCertificateItem && item.Value != nil {
			return RecordDeclarativeCertificates(ctx, tx, enrolmentID, reportID, observedAt, item.Value, fullReport)
		}
	}
	return nil
}

func insertCertificate(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID, commandID, reportID *uuid.UUID, observedAt time.Time, certificate Certificate, receiptID uuid.UUID, prior map[string]positiveExpiryReceipt) error {
	var positiveID *uuid.UUID
	var positiveAt *time.Time
	if certificate.State == CertificateParsed {
		if observedAt.Before(*certificate.NotAfter) {
			positiveID, positiveAt = &receiptID, &observedAt
		} else if previous, ok := prior[*certificate.SHA256]; ok {
			positiveID, positiveAt = &previous.id, &previous.at
		}
	}
	_, err := tx.Exec(ctx, `
WITH certificate AS (
    INSERT INTO mdm_device_certificates (enrolment_id, source, item_key, state, common_name, subject, issuer, serial_number,
        not_before, not_after, is_identity, sha256_fingerprint, declaration_identifier, command_id, report_id, observed_at)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
    RETURNING enrolment_id, source, item_key, state, observed_at, report_id
)
INSERT INTO mdm_device_certificate_expiry_receipts (enrolment_id, source, item_key, receipt_id, observed_at, last_positive_receipt_id, last_positive_at)
SELECT c.enrolment_id, c.source, c.item_key, $17, c.observed_at, $18, $19 FROM certificate c
WHERE c.state='parsed' AND (c.source='certificate-list' OR `+statusfacts.CurrentGenerationFactPredicate("c")+`)`,
		enrolmentID, certificate.Source, certificate.Key, certificate.State, certificate.CommonName, certificate.Subject, certificate.Issuer, certificate.SerialNumber,
		certificate.NotBefore, certificate.NotAfter, certificate.IsIdentity, certificate.SHA256, certificate.DeclarationIdentifier, commandID, reportID, observedAt,
		receiptID, positiveID, positiveAt)
	if err != nil {
		return fmt.Errorf("record device certificate: %w", err)
	}
	return nil
}
