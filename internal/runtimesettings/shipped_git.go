package runtimesettings

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

var (
	gitRepositoryPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]+/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*$`)
	gitRefPattern        = regexp.MustCompile(`^[a-zA-Z0-9_-][a-zA-Z0-9_.-]*(/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*)*$`)
)

// ValidGitRepository accepts a GitHub owner/repository, never a URL.
func ValidGitRepository(value string) bool { return gitRepositoryPattern.MatchString(value) }

// ValidGitRef accepts a branch, tag or commit that cannot leave its path segment.
func ValidGitRef(value string) bool {
	return gitRefPattern.MatchString(value) && !strings.Contains(value, "..")
}

// ValidGitEnvironment accepts the environment folders of a configuration repository.
func ValidGitEnvironment(value string) bool { return value == "preprod" || value == "prod" }

// The configuration repository this installation plans from. The environment
// belongs to the installation, not to a request, so a plan for one installation
// is never rendered from another's overlay. Read by the fleet configuration
// planner (internal/fleetconfig.Service.PlanGitConnection).
var (
	FleetGitRepository = gitSetting("repository", "Configuration repository",
		"The GitHub repository that holds this installation's configuration, as owner/repository. A private repository also needs a read token, saved below. Do not keep credentials or personal data in it. Leave blank to disconnect.", ValidGitRepository, "")
	FleetGitRef = gitSetting("ref", "Configuration branch",
		"The branch, tag or commit to read. Each plan is fixed to the commit it resolves to.", ValidGitRef, "main")
	FleetGitEnvironment = gitSetting("environment", "Configuration environment",
		"Which environment folder describes this installation: preprod or prod. Leave blank until you have chosen one.", ValidGitEnvironment, "")
)

func gitSetting(key, label, description string, valid func(string) bool, fallback string) Setting[string] {
	limits, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		panic(err)
	}
	metadata := Metadata{
		Key:         "fleet.git." + key,
		Group:       groupConfigurationGit,
		GroupLabel:  "Configuration from Git",
		Label:       label,
		Description: description,
		Scope:       "This installation",
		Applies:     "The next plan prepared from Git. Saving it changes no configuration.",
	}
	maximum := int(limits.GeneralStringUTF8Bytes) // #nosec G115 -- the limits authority bounds text below MaxInt.
	if fallback == "" {
		return OptionalText(Shipped, metadata, maximum, valid)
	}
	return Text(Shipped, metadata, maximum, valid, fallback)
}

// GitConnection is the saved configuration repository. An empty Repository or
// Environment means an Owner has not connected one.
type GitConnection struct{ Repository, Ref, Environment string }

// GitConnection reads the three settings in one query.
func (s *Store) GitConnection(ctx context.Context) (GitConnection, error) {
	source, err := s.read(ctx, gitConnectionKeys()...)
	if err != nil {
		return GitConnection{}, err
	}
	return gitConnection(ctx, source)
}

func gitConnectionKeys() []string {
	return []string{FleetGitRepository.Key(), FleetGitRef.Key(), FleetGitEnvironment.Key()}
}

func gitConnection(ctx context.Context, source Source) (GitConnection, error) {
	var err error
	var connection GitConnection
	for _, field := range []struct {
		setting Setting[string]
		target  *string
	}{{FleetGitRepository, &connection.Repository}, {FleetGitRef, &connection.Ref}, {FleetGitEnvironment, &connection.Environment}} {
		if *field.target, err = field.setting.Get(ctx, source); err != nil {
			return GitConnection{}, err
		}
	}
	return connection, nil
}

// HoldGitConnection takes a database connection on which the Git connection
// cannot be saved until release runs. Begin the transaction that reads it on
// that connection, so that the transaction's snapshot has the latest save.
func (s *Store) HoldGitConnection(ctx context.Context) (*pgxpool.Conn, func(), error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	release := func() {
		unlock, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(unlock, `SELECT pg_advisory_unlock_shared(hashtextextended('brewmdm.runtime-settings/' || key, 0)) FROM unnest($1::text[]) AS held(key)`, gitConnectionKeys()); err != nil {
			// A closed session holds no lock.
			_ = conn.Conn().Close(unlock)
		}
		conn.Release()
	}
	// The same lock a save of each setting takes.
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock_shared(hashtextextended('brewmdm.runtime-settings/' || key, 0)) FROM unnest($1::text[]) AS wanted(key)`, gitConnectionKeys()); err != nil {
		_ = conn.Conn().Close(context.WithoutCancel(ctx))
		conn.Release()
		return nil, nil, ErrUnavailable
	}
	return conn, release, nil
}

// GitConnectionTx reads the saved connection in the caller's transaction.
func (s *Store) GitConnectionTx(ctx context.Context, tx pgx.Tx) (GitConnection, error) {
	stored, err := readStoredValues(ctx, tx, gitConnectionKeys())
	if err != nil {
		return GitConnection{}, ErrUnavailable
	}
	source := readSource{}
	for _, key := range gitConnectionKeys() {
		source[key] = stored[key]
	}
	return gitConnection(ctx, source)
}
