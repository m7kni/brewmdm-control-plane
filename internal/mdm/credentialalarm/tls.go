package credentialalarm

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// tlsProbeTimeout bounds one observation across every origin: a maintenance
// tick must not wait on an unresponsive front end.
const tlsProbeTimeout = 30 * time.Second

// ErrTLSChainUnverified: an origin could not be observed. Either it presented
// no chain that verifies for its host against the trust roots at any instant
// inside the chain's validity, or the dial or handshake failed (including a
// server that cannot prove possession of the leaf key). Nothing is observed
// then, so a substituted certificate cannot postpone the alarm.
var ErrTLSChainUnverified = errors.New("TLS chain could not be verified")

// TLSChainSource observes the earliest expiry across the TLS chains the
// instance's public origins present.
type TLSChainSource interface {
	ChainExpiry(context.Context) (time.Time, error)
}

type tlsTarget struct{ host, address string }

// OriginProbe observes the TLS chain of each canonical HTTPS origin by
// handshake. The control plane terminates no TLS itself, so the chain devices
// and browsers rely on is only visible this way.
type OriginProbe struct {
	targets []tlsTarget
	// roots is nil in production: the system trust store, the same anchors
	// Apple devices and browsers use for a public origin.
	roots *x509.CertPool
	now   func() time.Time
}

// NewOriginProbe accepts only canonical HTTPS origins (scheme and host, with
// an optional explicit port) and probes each distinct one.
func NewOriginProbe(origins ...string) (*OriginProbe, error) {
	probe := &OriginProbe{now: time.Now}
	seen := map[string]struct{}{}
	for _, origin := range origins {
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" || parsed.User != nil || parsed.Hostname() == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, ErrInvalid
		}
		port := parsed.Port()
		if port == "" {
			port = "443"
		}
		address := net.JoinHostPort(parsed.Hostname(), port)
		if _, duplicate := seen[address]; duplicate {
			continue
		}
		seen[address] = struct{}{}
		probe.targets = append(probe.targets, tlsTarget{host: parsed.Hostname(), address: address})
	}
	if len(probe.targets) == 0 {
		return nil, ErrInvalid
	}
	return probe, nil
}

// ChainExpiry returns the earliest expiry across every origin's verified
// chain. Any origin that cannot be observed fails the whole observation: a
// partial answer could hide the chain that expires first.
func (probe *OriginProbe) ChainExpiry(ctx context.Context) (time.Time, error) {
	if probe == nil || ctx == nil || len(probe.targets) == 0 {
		return time.Time{}, ErrInvalid
	}
	var earliest time.Time
	for _, target := range probe.targets {
		expiry, err := probe.observe(ctx, target)
		if err != nil {
			return time.Time{}, err
		}
		if earliest.IsZero() || expiry.Before(earliest) {
			earliest = expiry
		}
	}
	return earliest, nil
}

func (probe *OriginProbe) observe(ctx context.Context, target tlsTarget) (time.Time, error) {
	var expiry time.Time
	dialer := &tls.Dialer{Config: &tls.Config{
		ServerName: target.host,
		MinVersion: tls.VersionTLS12,
		// Verification is not skipped: VerifyConnection verifies the chain for
		// the host against the trust roots. The default verifier would refuse
		// an already expired chain, which is exactly the chain that must alarm.
		InsecureSkipVerify: true, //nolint:gosec // Verified in VerifyConnection.
		VerifyConnection: func(state tls.ConnectionState) error {
			observed, err := verifiedChainExpiry(state.PeerCertificates, target.host, probe.roots, probe.now())
			if err != nil {
				return err
			}
			expiry = observed
			return nil
		},
	}}
	// VerifyConnection runs before the server proves possession of the leaf
	// key, so the captured expiry counts only once the whole handshake has
	// succeeded. Any dial or handshake failure is unverified and observes
	// nothing (fail closed): the caller then escalates on the stored expiry.
	// An origin that refuses a probe without a client certificate under TLS
	// 1.2 is therefore never observed.
	conn, err := dialer.DialContext(ctx, "tcp", target.address)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %w", ErrTLSChainUnverified, err)
	}
	_ = conn.Close()
	if expiry.IsZero() {
		return time.Time{}, ErrTLSChainUnverified
	}
	return expiry, nil
}

// verifiedChainExpiry verifies the presented chain for host and returns the
// earliest expiry along the best verified path. It verifies first at now; an
// expired chain fails that, so it is verified again just before the leaf's
// expiry and then just before the earliest presented expiry, instants at which
// the same chain was valid. Of the verified paths it reports the one that
// lasts longest, as a client would choose.
func verifiedChainExpiry(peers []*x509.Certificate, host string, roots *x509.CertPool, now time.Time) (time.Time, error) {
	if len(peers) == 0 || peers[0] == nil || host == "" || now.IsZero() {
		return time.Time{}, ErrTLSChainUnverified
	}
	intermediates := x509.NewCertPool()
	earliestPresented := peers[0].NotAfter
	for _, certificate := range peers[1:] {
		if certificate == nil {
			return time.Time{}, ErrTLSChainUnverified
		}
		intermediates.AddCert(certificate)
		if certificate.NotAfter.Before(earliestPresented) {
			earliestPresented = certificate.NotAfter
		}
	}
	// Only instants already past are tried: a chain that is not yet valid is
	// not the chain clients use and is never observed.
	instants := []time.Time{now}
	for _, at := range []time.Time{peers[0].NotAfter.Add(-time.Second), earliestPresented.Add(-time.Second)} {
		if at.Before(now) {
			instants = append(instants, at)
		}
	}
	for _, at := range instants {
		chains, err := peers[0].Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: intermediates, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		if err != nil {
			continue
		}
		var best time.Time
		for _, chain := range chains {
			var chainExpiry time.Time
			for _, certificate := range chain {
				if chainExpiry.IsZero() || certificate.NotAfter.Before(chainExpiry) {
					chainExpiry = certificate.NotAfter
				}
			}
			if chainExpiry.After(best) {
				best = chainExpiry
			}
		}
		if !best.IsZero() {
			return best.UTC(), nil
		}
	}
	return time.Time{}, ErrTLSChainUnverified
}

// ReportTLSChainExpiry observes the TLS chain, records the observation as the
// chain's current expiry, and emits at most one MDMCredentialExpiring
// notification per (chain expiry, window) on the shared schedule. Only the
// expiry instant is stored; no certificate, subject, issuer or host is.
//
// A failed observation records no new observation but still escalates on the
// last stored expiry: a chain last seen 10 days from expiry must still reach
// the 7-day and expired windows while the probe cannot see it. The
// observation error is returned so the caller logs it.
func ReportTLSChainExpiry(ctx context.Context, pool *pgxpool.Pool, source TLSChainSource, publisher Publisher) (bool, error) {
	if ctx == nil || pool == nil || source == nil || publisher == nil {
		return false, ErrInvalid
	}
	readCtx, cancel := context.WithTimeout(ctx, tlsProbeTimeout)
	observed, observeErr := source.ChainExpiry(readCtx)
	cancel()
	if observeErr == nil && observed.IsZero() {
		observeErr = ErrInvalid
	}
	// The observation and claims hold the microsecond projection PostgreSQL
	// stores, so the console read matches a claim to the observation exactly.
	observed = observed.UTC().Truncate(time.Microsecond)
	recorded := false
	err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		expiresAt := observed
		if observeErr == nil {
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_tls_chain_observations(singleton,expires_at,observed_at) VALUES(true,$1,$2) ON CONFLICT (singleton) DO UPDATE SET expires_at=EXCLUDED.expires_at,observed_at=EXCLUDED.observed_at`, expiresAt, now.UTC()); err != nil {
				return err
			}
		} else {
			err := tx.QueryRow(ctx, `SELECT expires_at FROM mdm_tls_chain_observations WHERE singleton`).Scan(&expiresAt)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			expiresAt = expiresAt.UTC()
		}
		window, alarming := WindowAt(now, expiresAt)
		if !alarming {
			return nil
		}
		id, claimed, err := Claim(ctx, tx, KindTLSChain, expiresAt, window, now)
		if err != nil || !claimed {
			return err
		}
		if err := publisher.PublishInTx(ctx, tx, notification.MDMCredentialExpiring, id.String()); err != nil {
			return err
		}
		recorded = true
		return nil
	})
	if err != nil {
		return false, errors.Join(observeErr, &tlsReportDatabaseError{err})
	}
	return recorded, observeErr
}

// tlsReportDatabaseError preserves transaction failure provenance even when a
// driver connection error also implements net.Error. Observation failures must
// never hide a failed escalation or be confused with its database connection.
type tlsReportDatabaseError struct{ error }

func (err *tlsReportDatabaseError) Unwrap() error { return err.error }

// ClassifyTLSFailure maps an error from ReportTLSChainExpiry onto the closed
// FailureCause vocabulary. It never reads error text: a handshake error can
// carry the host and certificate names.
func ClassifyTLSFailure(err error) FailureCause {
	var databaseError *tlsReportDatabaseError
	if errors.As(err, &databaseError) {
		cause := ClassifyADEFailure(databaseError.error)
		if cause == FailureCauseOther {
			return FailureCauseDatabase
		}
		return cause
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return FailureCauseDeadline
	}
	// The fail-closed sentinel covers every failed probe, including network
	// failures. Match their typed cause before the blanket sentinel; TLS
	// verification and key-possession failures do not implement net.Error.
	var networkError net.Error
	if errors.As(err, &networkError) {
		return FailureCauseNetwork
	}
	if errors.Is(err, ErrTLSChainUnverified) {
		return FailureCauseTLSUnverified
	}
	return ClassifyADEFailure(err)
}
