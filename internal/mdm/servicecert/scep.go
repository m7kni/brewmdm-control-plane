package servicecert

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/smallstep/scep"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/serviceca"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ServiceSCEPPath is separate from the enrolment identity issuer.
const ServiceSCEPPath = "/mdm/v1/service-ca/scep"

// UseBuiltInCA binds the device origin before the service starts handling requests.
func (s *Service) UseBuiltInCA(ca *BuiltInCA) { s.builtIn = ca }

// A re-fetch replaces an unused token but cannot re-arm a spent generation.
func (ca *BuiltInCA) deliveryToken(ctx context.Context, tx pgx.Tx, delivery uuid.UUID, protocol string) ([]byte, error) {
	raw := make([]byte, ca.limits.ServiceCATokenBytes)
	defer clear(raw)
	if _, err := io.ReadFull(ca.random, raw); err != nil {
		return nil, ErrUnavailable
	}
	token := base64.RawURLEncoding.AppendEncode(nil, raw)
	digest := sha256.Sum256(token)
	if _, err := tx.Exec(ctx, `DELETE FROM mdm_service_ca_issuance_tokens t USING mdm_service_certificate_deliveries d WHERE d.id=$1 AND (t.configuration_id,t.enrolment_id,t.generation)=(d.configuration_id,d.enrolment_id,d.generation) AND t.consumed_at IS NULL`, delivery); err != nil {
		return nil, ErrUnavailable
	}
	tag, err := tx.Exec(ctx, `INSERT INTO mdm_service_ca_issuance_tokens(token_sha256,enrolment_id,configuration_id,revision,generation,protocol,expires_at)
 SELECT $2,d.enrolment_id,d.configuration_id,d.revision,d.generation,$3,c.expires_at FROM mdm_service_certificate_deliveries d
 JOIN mdm_enrolment_queue q ON q.id=d.queue_id JOIN mdm_commands c ON c.id=q.command_id WHERE d.id=$1 ON CONFLICT DO NOTHING`, delivery, digest[:], protocol)
	if err != nil {
		return nil, ErrUnavailable
	}
	if tag.RowsAffected() != 1 {
		return nil, ErrConflict
	}
	return token, nil
}

// ServeSCEP issues service certificates only for a live InstallProfile delivery.
// No renewal by signer alone: renewal gets a fresh delivery and challenge.
func (ca *BuiltInCA) ServeSCEP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	op := r.URL.Query().Get("operation")
	if r.URL.Path != ServiceSCEPPath || r.URL.RawPath != "" || len(r.URL.Query()["operation"]) != 1 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodGet && op == "GetCACaps" {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "AES\nPOSTPKIOperation\nSCEPStandard\nSHA-256\n")
		return
	}
	discovery := r.Method == http.MethodGet && op == "GetCACert"
	if !discovery && (r.Method != http.MethodPost || op != "PKIOperation") {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	var id uuid.UUID
	var issuerDER, rootDER []byte
	if err := ca.pool.QueryRow(ctx, `SELECT id,issuer_der,root_der FROM mdm_service_ca_issuers WHERE state='active'`).Scan(&id, &issuerDER, &rootDER); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if discovery {
		issuer, err := x509.ParseCertificate(issuerDER)
		root, rootErr := x509.ParseCertificate(rootDER)
		if err != nil || rootErr != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		chain, err := scep.DegenerateCertificates([]*x509.Certificate{issuer, root})
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/x-x509-ca-ra-cert")
		_, _ = w.Write(chain)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(ca.limits.RequestBytes))) // #nosec G115 -- bounded by the limits reader.
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	message, err := enrol.ParseSCEPRequest(raw)
	if err != nil || message.MessageType != scep.PKCSReq {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	authority, err := ca.authority(ctx, nil, id)
	key, ok := authority.Signer.(*rsa.PrivateKey)
	if err != nil || !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if enrol.OpenSCEPRequest(message, authority.Issuer, key) != nil || message.ChallengePassword == "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var reply []byte
	err = store.WithTx(ctx, ca.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		digest := sha256.Sum256([]byte(message.ChallengePassword))
		leaf, err := ca.issueServiceLeaf(ctx, tx, id, authority, message.CSR, digest[:], IssuerSCEP, "")
		if err != nil {
			return err
		}
		reply, err = enrol.SCEPSuccessReply(authority.Issuer, key, message, raw, leaf)
		return err
	})
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/x-pki-message")
	_, _ = w.Write(reply)
}

func (ca *BuiltInCA) issueServiceLeaf(ctx context.Context, tx pgx.Tx, id uuid.UUID, authority serviceca.Authority, csr *x509.CertificateRequest, digest []byte, protocol, attestedSerial string) (*x509.Certificate, error) {
	var device, config uuid.UUID
	var revision, generation int64
	if err := tx.QueryRow(ctx, `SELECT enrolment_id,configuration_id,revision,generation FROM mdm_service_ca_issuance_tokens WHERE token_sha256=$1 AND protocol=$2 AND consumed_at IS NULL AND expires_at>clock_timestamp()`, digest, protocol).Scan(&device, &config, &revision, &generation); err != nil {
		return nil, ErrTarget
	}
	if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{device}}); err != nil {
		return nil, ErrTarget
	}
	target, facts, err := eligibleTarget(ctx, tx, device)
	if err != nil || target.Channel != ChannelDevice {
		return nil, ErrTarget
	}
	var raw []byte
	var action string
	err = tx.QueryRow(ctx, `SELECT r.settings,COALESCE(d.group_action,'') FROM mdm_service_certificate_deliveries d
 JOIN mdm_service_certificate_revisions r USING(configuration_id,revision)
 JOIN mdm_enrolment_queue q ON q.id=d.queue_id
 JOIN mdm_enrolments e ON e.id=d.enrolment_id
 JOIN mdm_service_ca_issuers i ON i.id=$5 AND i.state='active'
 WHERE d.configuration_id=$1 AND d.enrolment_id=$2 AND d.generation=$3 AND d.revision=$4 AND r.issuer='built-in'
 AND d.outcome='pending' AND q.state='in_flight' AND d.group_action IS DISTINCT FROM 'withdraw'
 AND NOT EXISTS(SELECT FROM mdm_device_channel_reinstatements h WHERE h.device_channel_id=e.device_channel_id AND h.retired_at>=d.created_at)
 AND NOT EXISTS(SELECT FROM mdm_service_certificate_revocations v WHERE v.configuration_id=$1 AND v.enrolment_id=$2 AND v.recorded_at>=d.created_at)
 FOR SHARE OF i,q`, config, device, generation, revision, id).Scan(&raw, &action)
	if err != nil {
		return nil, ErrTarget
	}
	settings, err := decodeSettings(raw)
	if err != nil || !settings.BuiltIn || settings.CAURL != ca.deviceOrigin+settings.builtInPath() || settings.IssuerProtocol() != protocol || settings.DeliveryChannel() != ChannelDevice {
		return nil, ErrTarget
	}
	switch pub := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		if protocol != IssuerSCEP || int64(pub.N.BitLen()) != settings.KeySize {
			return nil, ErrTarget
		}
	case *ecdsa.PublicKey:
		if protocol != IssuerACME || attestedSerial == "" || attestedSerial != facts.SerialNumber || int64(pub.Curve.Params().BitSize) != settings.KeySize || Validate(settings, ca.limits, ca.deviceOrigin) != nil {
			return nil, ErrTarget
		}
	default:
		return nil, ErrTarget
	}
	if action == groupInstall || action == groupRenew && !settings.SoleManagementRoute {
		var exact *int64
		if action == groupInstall {
			exact = &revision
		}
		if applies, err := groupStillApplies(ctx, tx, config, device, exact); err != nil || !applies {
			return nil, ErrTarget
		}
	}
	request, err := serviceRequest(settings, facts)
	if err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, `UPDATE mdm_service_ca_issuance_tokens SET consumed_at=clock_timestamp() WHERE token_sha256=$1 AND consumed_at IS NULL AND expires_at>clock_timestamp() RETURNING consumed_at`, digest).Scan(&request.Now); err != nil {
		return nil, ErrTarget
	}
	request.CSR = csr.Raw
	request.MinimumRSABits = int(ca.limits.ServiceCALeafRSAKeyBitsMinimum)             // #nosec G115 -- bounded by the limits reader.
	request.Backdate = time.Duration(ca.limits.ServiceCABackdateSeconds) * time.Second // #nosec G115 -- bounded by the limits reader.
	request.CRLURL, request.IssuerURL = ca.CRLURL(id), ca.IssuerURL(id)
	issued, err := authority.Issue(ca.random, request)
	if err != nil {
		return nil, err
	}
	leaf := issued.Certificate
	serial := leaf.SerialNumber.Bytes()
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_service_ca_issued_certificates(serial,issuer_id,enrolment_id,configuration_id,revision,generation,protocol,not_before,not_after,issued_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, serial, id, device, config, revision, generation, protocol, leaf.NotBefore, leaf.NotAfter, request.Now); err != nil {
		return nil, ErrUnavailable
	}
	event, eventErr := audit.NewServiceLeafIssued(device, id, config, serial, revision, generation, protocol)
	return leaf, appendAudit(ctx, tx, event, eventErr)
}

// Only the key comes from the CSR. The Owner's templates determine every name.
func serviceRequest(settings Settings, facts DeviceFacts) (serviceca.Request, error) {
	req := serviceca.Request{Validity: days(settings.ValidityDays), KeyUsage: x509.KeyUsage(settings.KeyUsage)}
	attributes := map[string]int{"CN": 3, "O": 10, "OU": 11, "C": 6, "ST": 8, "L": 7}
	for _, attr := range settings.Subject {
		value, ok := expand(attr.Value, facts)
		if !ok || attributes[attr.Type] == 0 {
			return serviceca.Request{}, ErrTarget
		}
		req.Subject.ExtraNames = append(req.Subject.ExtraNames, pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, attributes[attr.Type]}, Value: value})
	}
	alt := settings.SubjectAltName
	for dest, template := range map[*string]string{
		&req.SubjectAltName.DNSName:                   alt.DNSName,
		&req.SubjectAltName.RFC822Name:                alt.RFC822Name,
		&req.SubjectAltName.UniformResourceIdentifier: alt.UniformResourceIdentifier,
		&req.SubjectAltName.NTPrincipalName:           alt.NTPrincipalName,
	} {
		if template != "" {
			value, ok := expand(template, facts)
			if !ok {
				return serviceca.Request{}, ErrTarget
			}
			*dest = value
		}
	}
	return req, nil
}
