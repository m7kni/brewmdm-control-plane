package fleetconfig

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// Why the last scheduled comparison did not succeed.
const (
	GitRefreshAccessRefused    = "access-refused"
	GitRefreshInvalidFiles     = "invalid-files"
	GitRefreshNotFound         = "not-found"
	GitRefreshPlanRefused      = "plan-refused"
	GitRefreshRateLimited      = "rate-limited"
	GitRefreshTokenUnavailable = "token-unavailable" // #nosec G101 -- a reason, not credential material.
	GitRefreshUnavailable      = "unavailable"
	GitRefreshUnreachable      = "unreachable"
)

// GitRefreshCauses is the closed vocabulary in a stable order.
func GitRefreshCauses() []string {
	return []string{GitRefreshAccessRefused, GitRefreshInvalidFiles, GitRefreshNotFound, GitRefreshPlanRefused, GitRefreshRateLimited, GitRefreshTokenUnavailable, GitRefreshUnavailable, GitRefreshUnreachable}
}

// GitHub allows 60 requests an hour without a token, and one comparison makes
// 25. A plan that a person prepares makes as many, so only one comparison an hour
// leaves room for it. A push without a token therefore waits for the schedule.
const gitRefreshInterval = time.Hour

// GitRefreshRow is one resource of the last comparison. It carries no
// configuration, only what a plan would do.
type GitRefreshRow struct {
	Kind   string `json:"kind"`
	Key    string `json:"key"`
	Action string `json:"action"`
}

type gitRefreshResult struct {
	Resources      []GitRefreshRow    `json:"resources"`
	ADEDefinitions []GitADEDefinition `json:"adeDefinitions,omitempty"`
}

// GitRefresh is the last comparison of the saved connection. Commit, ObservedAt
// and the result belong to the last success. While FailingSince is set, they
// are out of date.
type GitRefresh struct {
	Repository  string    `json:"repository"`
	Ref         string    `json:"ref"`
	Environment string    `json:"environment"`
	AttemptedAt time.Time `json:"attemptedAt"`

	Commit     string     `json:"commit,omitempty"`
	ObservedAt *time.Time `json:"observedAt,omitempty"`
	gitRefreshResult

	FailingSince *time.Time `json:"failingSince,omitempty"`
	Cause        string     `json:"cause,omitempty"`
}

// GitRefreshStatus is empty until a repository and environment are saved, and
// has no Refresh until the first comparison ends.
type GitRefreshStatus struct {
	Connected bool        `json:"connected"`
	Refresh   *GitRefresh `json:"refresh"`
}

// ReadGitRefresh returns the last comparison of the connection as it is saved
// now. A comparison of an earlier repository, ref or environment is not shown.
func (service *Service) ReadGitRefresh(ctx context.Context, session auth.Session) (GitRefreshStatus, error) {
	var status GitRefreshStatus
	connection, err := service.settings.GitConnection(ctx)
	if err != nil {
		return status, failure("unavailable")
	}
	err = service.read(ctx, &session, authz.FleetConfigPlan, func(ctx context.Context, q Queryer) error {
		if connection.Repository == "" || connection.Environment == "" {
			return nil
		}
		status.Connected = true
		row := GitRefresh{Repository: connection.Repository, Ref: connection.Ref, Environment: connection.Environment}
		var result []byte
		err := q.QueryRow(ctx, `SELECT attempted_at,coalesce(commit_sha,''),observed_at,result,failing_since,coalesce(failure_cause,'')
FROM fleet_config_git_refresh WHERE repository=$1 AND ref=$2 AND environment=$3`, row.Repository, row.Ref, row.Environment).
			Scan(&row.AttemptedAt, &row.Commit, &row.ObservedAt, &result, &row.FailingSince, &row.Cause)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil || result != nil && json.Unmarshal(result, &row.gitRefreshResult) != nil {
			return failure("unavailable")
		}
		if row.Resources == nil {
			row.Resources = []GitRefreshRow{}
		}
		status.Refresh = &row
		return nil
	})
	if err != nil {
		return GitRefreshStatus{}, err
	}
	return status, nil
}

// RefreshGit compares the saved connection when a comparison is due and records
// the outcome. It never applies, adopts or suspends anything. A failure keeps
// the last result.
func (service *Service) RefreshGit(ctx context.Context, transport http.RoundTripper) error {
	connection, err := service.settings.GitConnection(ctx)
	if err != nil {
		return failure("unavailable")
	}
	if connection.Repository == "" || connection.Environment == "" {
		return nil
	}
	// The mark is cleared only once the outcome is recorded, so an interrupted
	// comparison is tried again.
	var pushed string
	if service.gitCredential != nil {
		if pushed, err = service.gitCredential.PendingGitComparison(ctx); err != nil {
			return failure("unavailable")
		}
	}
	due, err := service.gitRefreshDue(ctx, connection, pushed != "")
	if err != nil || !due {
		return err
	}
	if err = service.compareGit(ctx, connection, transport); err != nil || pushed == "" {
		return err
	}
	if service.gitCredential.FinishGitComparison(ctx, pushed) != nil {
		return failure("unavailable")
	}
	return nil
}

func (service *Service) compareGit(ctx context.Context, connection runtimesettings.GitConnection, transport http.RoundTripper) error {
	planned, err := service.planConnection(ctx, nil, connection, transport, nil)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return service.recordGitRefreshFailure(ctx, connection, gitRefreshCause(err))
	}
	return service.recordGitComparison(ctx, connection, planned)
}

// recordGitComparison keeps the latest successful comparison of a connection:
// what it would do, its commit and the digest of the bytes it planned. The
// console applies only those bytes.
func (service *Service) recordGitComparison(ctx context.Context, connection runtimesettings.GitConnection, planned GitPlan) error {
	result := gitRefreshResult{Resources: []GitRefreshRow{}, ADEDefinitions: planned.ADEDefinitions}
	for _, entry := range planned.Plan.Entries {
		result.Resources = append(result.Resources, GitRefreshRow{Kind: entry.Kind, Key: entry.Key, Action: entry.Action})
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return failure("unavailable")
	}
	digest, err := hex.DecodeString(planned.Plan.BundleDigest)
	if err != nil {
		return failure("unavailable")
	}
	if _, err = service.pool.Exec(ctx, `INSERT INTO fleet_config_git_refresh(repository,ref,environment,commit_sha,observed_at,result,attempted_at,bundle_digest)
VALUES($1,$2,$3,$4,statement_timestamp(),$5::jsonb,statement_timestamp(),$6)
ON CONFLICT (singleton) DO UPDATE SET repository=EXCLUDED.repository,ref=EXCLUDED.ref,environment=EXCLUDED.environment,
 commit_sha=EXCLUDED.commit_sha,observed_at=EXCLUDED.observed_at,result=EXCLUDED.result,attempted_at=EXCLUDED.attempted_at,
 bundle_digest=EXCLUDED.bundle_digest,failing_since=NULL,failure_cause=NULL`, connection.Repository, connection.Ref, connection.Environment, planned.Plan.SourceRevision, raw, digest); err != nil {
		return failure("unavailable")
	}
	return nil
}

// gitRefreshDue is true every interval, and at once after the connection or its
// token is saved, or a plan is applied. A push that GitHub reported is due at
// once with a repository token, and waits for the interval without one.
func (service *Service) gitRefreshDue(ctx context.Context, connection runtimesettings.GitConnection, pushed bool) (bool, error) {
	if pushed {
		token, err := service.gitCredential.Token(ctx)
		if err != nil || token != "" {
			// A token that does not open is reported by the comparison.
			return true, nil
		}
	}
	var recent bool
	err := service.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM fleet_config_git_refresh r
WHERE r.repository=$1 AND r.ref=$2 AND r.environment=$3 AND r.attempted_at>clock_timestamp()-$4::interval
 AND NOT EXISTS(SELECT 1 FROM runtime_settings s WHERE s.key='fleet.git.credential' AND s.updated_at>r.attempted_at)
 AND NOT EXISTS(SELECT 1 FROM fleet_config_apply_receipts a WHERE a.applied_at>r.attempted_at))`,
		connection.Repository, connection.Ref, connection.Environment, gitRefreshInterval).Scan(&recent)
	if err != nil {
		return false, failure("unavailable")
	}
	return !recent, nil
}

// recordGitRefreshFailure keeps the last result of the same connection. A result
// from another one is dropped.
func (service *Service) recordGitRefreshFailure(ctx context.Context, connection runtimesettings.GitConnection, cause string) error {
	if _, err := service.pool.Exec(ctx, `INSERT INTO fleet_config_git_refresh AS r(repository,ref,environment,attempted_at,failing_since,failure_cause)
VALUES($1,$2,$3,statement_timestamp(),statement_timestamp(),$4)
ON CONFLICT (singleton) DO UPDATE SET repository=EXCLUDED.repository,ref=EXCLUDED.ref,environment=EXCLUDED.environment,
 attempted_at=EXCLUDED.attempted_at,failure_cause=EXCLUDED.failure_cause,
 failing_since=CASE WHEN (r.repository,r.ref,r.environment)=(EXCLUDED.repository,EXCLUDED.ref,EXCLUDED.environment) THEN coalesce(r.failing_since,EXCLUDED.failing_since) ELSE EXCLUDED.failing_since END,
 commit_sha=CASE WHEN (r.repository,r.ref,r.environment)=(EXCLUDED.repository,EXCLUDED.ref,EXCLUDED.environment) THEN r.commit_sha END,
 observed_at=CASE WHEN (r.repository,r.ref,r.environment)=(EXCLUDED.repository,EXCLUDED.ref,EXCLUDED.environment) THEN r.observed_at END,
 result=CASE WHEN (r.repository,r.ref,r.environment)=(EXCLUDED.repository,EXCLUDED.ref,EXCLUDED.environment) THEN r.result END,
 bundle_digest=CASE WHEN (r.repository,r.ref,r.environment)=(EXCLUDED.repository,EXCLUDED.ref,EXCLUDED.environment) THEN r.bundle_digest END`,
		connection.Repository, connection.Ref, connection.Environment, cause); err != nil {
		return failure("unavailable")
	}
	return nil
}

func gitRefreshCause(err error) string {
	var source gitSourceError
	if errors.As(err, &source) {
		return source.cause
	}
	var refusal GitReferenceRefusal
	if errors.As(err, &refusal) {
		return GitRefreshPlanRefused
	}
	var known Error
	if errors.As(err, &known) {
		switch known.Code {
		case "invalid-request":
			return GitRefreshInvalidFiles
		case "unrepresentable-resource", "identity-kind-conflict":
			return GitRefreshPlanRefused
		}
	}
	return GitRefreshUnavailable
}
