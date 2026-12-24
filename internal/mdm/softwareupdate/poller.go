package softwareupdate

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

const (
	pollerHTTPTimeout       = 30 * time.Second
	pollerCompletionTimeout = 30 * time.Second
	pollerRollbackTimeout   = 5 * time.Second
)

// PollerIOGrace is diagnostic IO grace, NOT a maximum Run or shutdown duration.
// It excludes parsing, body Close, entropy, logging, scheduling and dependency
// return latency. Callers must still join work after this grace expires.
func PollerIOGrace() time.Duration {
	return max(pollerRollbackTimeout, pollerHTTPTimeout+pollerCompletionTimeout+pollerRollbackTimeout)
}

type PollResult struct {
	Attempted  bool
	SnapshotID *uuid.UUID
	ErrorCode  *string
	// FailureClass is safe to log. ErrorCode retains the stored state contract.
	FailureClass string
}
type Poller struct {
	pool   *pgxpool.Pool
	client *http.Client
}

// NewPoller fixes the production origin, timeout and redirect policy. The sole
// replaceable network collaborator is the process-edge HTTP transport.
func NewPoller(pool *pgxpool.Pool, transport http.RoundTripper) *Poller {
	return &Poller{pool: pool, client: &http.Client{Transport: obs.OutboundTransport(transport), Timeout: pollerHTTPTimeout, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}}
}

// Classify wrapped verification errors without inspecting or returning their text.
func catalogueTransportFailureClass(err error) string {
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verification *tls.CertificateVerificationError
	switch {
	case errors.As(err, &unknown):
		return "tls-unknown-authority"
	case errors.As(err, &hostname):
		return "tls-hostname"
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return "tls-validity"
	case errors.As(err, &verification):
		return "tls-certificate"
	default:
		return "transport"
	}
}

// rollbackPollTransaction must still release locks when the request context was
// cancelled. Cleanup has its own finite deadline; pgx closes the connection if
// rollback fails, so a failed cleanup cannot return an open transaction to the pool.
// ErrTxClosed after a successful commit is intentionally harmless.
func rollbackPollTransaction(tx pgx.Tx) {
	ctx, cancel := context.WithTimeout(context.Background(), pollerRollbackTimeout)
	defer cancel()
	_ = tx.Rollback(ctx)
}

func (poller *Poller) PollIfDue(ctx context.Context) (PollResult, error) {
	if poller == nil || poller.pool == nil || poller.client == nil {
		return PollResult{}, errors.New("catalogue poller unavailable")
	}
	tx, err := poller.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return PollResult{}, err
	}
	defer rollbackPollTransaction(tx)
	var next *time.Time
	if err := tx.QueryRow(ctx, `SELECT next_attempt_at FROM mdm_software_update_catalogue_state WHERE singleton FOR UPDATE`).Scan(&next); err != nil {
		return PollResult{}, err
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return PollResult{}, err
	}
	if next != nil && now.Before(*next) {
		return PollResult{}, nil
	}
	// Reservation is committed before the process edge. Failures, cancellation and
	// process death cannot permit another request inside the rolling 24-hour slot.
	if _, err := tx.Exec(ctx, `UPDATE mdm_software_update_catalogue_state SET last_attempt_at=$1::timestamptz,next_attempt_at=$1::timestamptz+interval '24 hours' WHERE singleton`, now); err != nil {
		return PollResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return PollResult{}, err
	}
	result := PollResult{Attempted: true}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, CatalogueURL, nil)
	if err != nil {
		return result, err
	}
	response, err := poller.client.Do(request)
	var body []byte
	contentType := ""
	failure := ""
	if err != nil {
		failure = "transport"
		result.FailureClass = catalogueTransportFailureClass(err)
	} else {
		defer func() { _ = response.Body.Close() }()
		contentType = response.Header.Get("Content-Type")
		mediaType, _, mediaErr := mime.ParseMediaType(contentType)
		switch {
		case response.StatusCode != http.StatusOK:
			failure = "http-status"
		case mediaErr != nil || mediaType != "application/json":
			failure = "invalid-content-type"
		default:
			body, err = io.ReadAll(io.LimitReader(response.Body, MaximumCatalogueBytes+1))
			if err != nil {
				failure = "transport"
			} else if len(body) > MaximumCatalogueBytes {
				failure = "oversized"
			} else if _, err := ParseCatalogue(body); err != nil {
				failure = "malformed-catalogue"
			}
		}
	}
	// Bounded failure completion survives request cancellation without resurrecting
	// network work. No server body or failure dictionary enters error messages.
	completeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pollerCompletionTimeout)
	defer cancel()
	completeTx, err := poller.pool.BeginTx(completeCtx, pgx.TxOptions{})
	if err != nil {
		return result, err
	}
	defer rollbackPollTransaction(completeTx)
	var reserved time.Time
	if err := completeTx.QueryRow(completeCtx, `SELECT last_attempt_at FROM mdm_software_update_catalogue_state WHERE singleton FOR UPDATE`).Scan(&reserved); err != nil {
		return result, err
	}
	if !reserved.Equal(now) {
		return result, errors.New("catalogue reservation superseded")
	}
	if failure != "" {
		if _, err := completeTx.Exec(completeCtx, `UPDATE mdm_software_update_catalogue_state SET last_error_code=$1 WHERE singleton`, failure); err != nil {
			return result, err
		}
		result.ErrorCode = &failure
		if result.FailureClass == "" {
			result.FailureClass = failure
		}
	} else {
		var fetched time.Time
		if err := completeTx.QueryRow(completeCtx, `SELECT clock_timestamp()`).Scan(&fetched); err != nil {
			return result, err
		}
		id := uuid.New()
		digest := sha256.Sum256(body)
		if _, err := completeTx.Exec(completeCtx, `INSERT INTO mdm_software_update_catalogue_snapshots(id,source_url,fetched_at,response_status,content_type,body,body_sha256,parser_version) VALUES($1,$2,$3,200,$4,$5,$6,1)`, id, CatalogueURL, fetched, contentType, body, digest[:]); err != nil {
			return result, err
		}
		if _, err := completeTx.Exec(completeCtx, `UPDATE mdm_software_update_catalogue_state SET last_success_at=$1,current_snapshot_id=$2,last_error_code=NULL WHERE singleton`, fetched, id); err != nil {
			return result, err
		}
		result.SnapshotID = &id
	}
	if err := completeTx.Commit(completeCtx); err != nil {
		return result, err
	}
	return result, nil
}
