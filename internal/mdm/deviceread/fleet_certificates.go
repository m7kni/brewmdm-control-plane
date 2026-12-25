package deviceread

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// FleetCertificate is the safe fleet projection of a current parsed receipt.
// Issuer and Profile are opaque grouping keys. Only the common-name
// components of distinguished names are exposed for in-scope device enrolments.
type FleetCertificate struct {
	DeviceName   *string   `json:"deviceName"`
	LogicalName  *string   `json:"logicalName"`
	ModelName    *string   `json:"modelName"`
	SerialNumber *string   `json:"serialNumber"`
	EnrolmentID  uuid.UUID `json:"enrolmentId"`
	Fingerprint  string    `json:"fingerprint"`
	Issuer       *string   `json:"issuer"`
	Profile      *string   `json:"profile"`
	ExpiresAt    time.Time `json:"expiresAt"`
	ObservedAt   time.Time `json:"observedAt"`
	State        string    `json:"state"`
	SubjectCN    *string   `json:"subjectCommonName,omitempty"`
	IssuerCN     *string   `json:"issuerCommonName,omitempty"`
}

// FleetCertificatePage is ordered by expiry, enrolment and fingerprint. Each
// request sees a fresh snapshot; the cursor does not preserve old receipts.
type FleetCertificatePage struct {
	ThresholdDays int64              `json:"thresholdDays"`
	Items         []FleetCertificate `json:"items"`
	NextCursor    *string            `json:"nextCursor"`
}

// FleetCertificateFilter contains already-framed singleton query values. A
// zero field means absent; the HTTP caller must reject explicitly empty values.
type FleetCertificateFilter struct {
	State, Issuer, Profile, Cursor string
}

type fleetCertificateKey struct {
	expiry      *time.Time
	enrolment   uuid.UUID
	fingerprint string
}

func parseFleetCertificateCursor(value string) (fleetCertificateKey, bool) {
	if value == "" {
		return fleetCertificateKey{}, true
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != value {
		return fleetCertificateKey{}, false
	}
	expiry, tail, ok := strings.Cut(string(raw), "|")
	id, fingerprint, split := strings.Cut(tail, "|")
	if !ok || !split || !canonicalUUID(id) || !validCertificateReference(fingerprint) {
		return fleetCertificateKey{}, false
	}
	instant, err := time.Parse(time.RFC3339Nano, expiry)
	if err != nil || instant.UTC().Format(time.RFC3339Nano) != expiry {
		return fleetCertificateKey{}, false
	}
	enrolment, _ := canonicalid.Read(id)
	return fleetCertificateKey{expiry: &instant, enrolment: enrolment, fingerprint: fingerprint}, true
}

func validCertificateReference(value string) bool {
	if len(value) != 2*sha256.Size {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(decoded) == value
}

func (row FleetCertificate) cursor() string {
	return base64.RawURLEncoding.EncodeToString([]byte(row.ExpiresAt.Format(time.RFC3339Nano) + "|" + row.EnrolmentID.String() + "|" + row.Fingerprint))
}

// Valid checks the filter and continuation before the browser route dispatches.
func (filter FleetCertificateFilter) Valid(limits adminapi.Limits) bool {
	_, ok := filter.key(limits)
	return ok
}

func (filter FleetCertificateFilter) key(limits adminapi.Limits) (fleetCertificateKey, bool) {
	switch filter.State {
	case "", "valid", "expiring", "expired":
	default:
		return fleetCertificateKey{}, false
	}
	if limits.PageItems == 0 || limits.PageItems >= math.MaxInt32 || limits.ResponseBytes == 0 || limits.CursorUTF8Bytes == 0 ||
		uint64(len(filter.Cursor)) > limits.CursorUTF8Bytes ||
		(filter.Issuer != "" && !validCertificateReference(filter.Issuer)) ||
		(filter.Profile != "" && !validCertificateReference(filter.Profile)) {
		return fleetCertificateKey{}, false
	}
	return parseFleetCertificateCursor(filter.Cursor)
}

// FleetCertificates rechecks browser or full-access credential authority in
// the snapshot that projects the report. Narrow fleet read tokens do not
// cover it.
func (service *Service) FleetCertificates(ctx context.Context, session auth.Session, filter FleetCertificateFilter, limits adminapi.Limits, settings *runtimesettings.Store, threshold runtimesettings.FleetCertificateExpiryThreshold) (FleetCertificatePage, error) {
	if session.ReadGrant != nil {
		return FleetCertificatePage{}, ErrForbidden
	}
	after, ok := filter.key(limits)
	if !ok {
		return FleetCertificatePage{}, ErrInvalidInput
	}
	page := FleetCertificatePage{Items: []FleetCertificate{}}
	err := service.withFleetRead(ctx, session, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		days, window, err := threshold.Read(ctx, settings, tx)
		if err != nil {
			return ErrUnavailable
		}
		page.ThresholdDays = days
		inspection := mdmschema.AppleAccessRightBits["AllowInspection"]
		if inspection <= 0 {
			return ErrUnavailable
		}
		actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.FleetRead, auth.LockNone)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		qualified, err := auth.QualifyForList(ctx, tx, actor, auth.CapabilityOperation("mdm.deviceread.fleet-certificates", authz.FleetRead))
		if err != nil {
			return ErrForbidden
		}
		rows, err := tx.Query(ctx, `WITH chosen AS (
 SELECT DISTINCT ON (c.enrolment_id,c.sha256_fingerprint)
    c.enrolment_id,c.sha256_fingerprint,c.not_after,r.observed_at,c.subject,c.issuer,
    e.enrolment_type,
    encode(sha256(convert_to('brewmdm:certificate-issuer:'||NULLIF(c.issuer,''),'UTF8')),'hex') AS issuer_ref,
    encode(sha256(convert_to('brewmdm:certificate-profile:'||NULLIF(c.declaration_identifier,''),'UTF8')),'hex') AS profile_ref`+
			inventory.CurrentFleetCertificateReceiptsSQL()+`
 ORDER BY c.enrolment_id,c.sha256_fingerprint,(NULLIF(c.declaration_identifier,'') IS NOT NULL) DESC,
    r.observed_at DESC,c.source,c.item_key
), classified AS (
 SELECT *,CASE WHEN not_after<=$1::timestamptz THEN 'expired'
               WHEN not_after<=$3::timestamptz THEN 'expiring' ELSE 'valid' END AS expiry_state
 FROM chosen
), page AS MATERIALIZED (
 SELECT * FROM classified
 WHERE ($4::text='' OR expiry_state=$4)
   AND ($5::text='' OR issuer_ref=$5)
   AND ($6::text='' OR profile_ref=$6)
   AND ($7::timestamptz IS NULL OR (not_after,enrolment_id,sha256_fingerprint)>($7,$8::uuid,$9::text))
 ORDER BY not_after,enrolment_id,sha256_fingerprint LIMIT $10
), labels AS (
 SELECT *,enrolment_type='device' AND public.access_enrolment($11::uuid, $12::uuid[], false, NULL::uuid[], enrolment_id) AS show_labels FROM page
)
SELECT l.enrolment_id,l.sha256_fingerprint,l.issuer_ref,l.profile_ref,l.not_after,l.observed_at,l.expiry_state,
 names.device_name,names.logical_name,names.model_name,names.device_serial,
 CASE WHEN l.show_labels THEN l.subject END, CASE WHEN l.show_labels THEN l.issuer END
FROM labels l `+inventory.EnrolmentNames("l.enrolment_id")+`
ORDER BY l.not_after,l.enrolment_id,l.sha256_fingerprint`,
			now, inspection, now.Add(window), filter.State, filter.Issuer, filter.Profile, after.expiry, after.enrolment, after.fingerprint, limits.PageItems+1, actor.Principal.UserID, qualified)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var item FleetCertificate
			var subject, issuer *string
			if err := rows.Scan(&item.EnrolmentID, &item.Fingerprint, &item.Issuer, &item.Profile, &item.ExpiresAt, &item.ObservedAt, &item.State,
				&item.DeviceName, &item.LogicalName, &item.ModelName, &item.SerialNumber, &subject, &issuer); err != nil {
				return ErrUnavailable
			}
			item.SubjectCN, item.IssuerCN = certificateCommonName(subject), certificateCommonName(issuer)
			item.ExpiresAt, item.ObservedAt = item.ExpiresAt.UTC(), item.ObservedAt.UTC()
			page.Items = append(page.Items, item)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		return page.bound(limits)
	})
	if err != nil {
		return FleetCertificatePage{}, err
	}
	return page, nil
}

var (
	certificateNamePart   = regexp.MustCompile(`(?:^|[,+])((?:\\.|[^\\,+])+)`)
	certificateNameEscape = regexp.MustCompile(`\\(.)`)
)

// The stored DN is Go's pkix.Name.String form, which uses escaped separators.
// Do not use the device-supplied summary or exposed non-CN attributes as names.
func certificateCommonName(dn *string) *string {
	if dn != nil {
		for _, part := range certificateNamePart.FindAllStringSubmatch(*dn, -1) {
			if value, ok := strings.CutPrefix(part[1], "CN="); ok {
				name := strings.TrimSpace(certificateNameEscape.ReplaceAllString(value, "$1"))
				if name != "" {
					return &name
				}
			}
		}
	}
	return nil
}

func (page *FleetCertificatePage) bound(limits adminapi.Limits) error {
	setContinuation := func() bool {
		last := page.Items[len(page.Items)-1].cursor()
		page.NextCursor = &last
		return uint64(len(last)) <= limits.CursorUTF8Bytes
	}
	if uint64(len(page.Items)) > limits.PageItems {
		page.Items = page.Items[:limits.PageItems]
		if !setContinuation() {
			return ErrUnavailable
		}
	}
	for {
		body, err := json.Marshal(page)
		if err != nil {
			return ErrUnavailable
		}
		if uint64(len(body)) <= limits.ResponseBytes {
			return nil
		}
		if len(page.Items) <= 1 {
			return ErrUnavailable
		}
		page.Items = page.Items[:len(page.Items)-1]
		if !setContinuation() {
			return ErrUnavailable
		}
	}
}
