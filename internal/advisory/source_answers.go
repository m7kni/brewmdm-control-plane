package advisory

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// answerSaveTimeout bounds storing one answer. The refresh may already be out of
// time when the answer arrives, and the answer is still worth keeping.
const answerSaveTimeout = 10 * time.Second

// sourceAnswer is what a source last said about one version. The zero times mean
// that the version was never asked about, or never answered.
type sourceAnswer struct {
	askedAt    time.Time
	answeredAt time.Time
	incomplete bool
	findings   []Finding
}

// stale reports whether the answer is too old to call a version clean or to
// say that a finding is gone.
func (answer sourceAnswer) stale(now time.Time) bool {
	return now.Sub(answer.answeredAt) > ProviderStaleAfter
}

// sourceAnswers keeps a source's answers between refreshes and servers.
type sourceAnswers interface {
	// current makes the record cover exactly these versions and returns what is
	// known about them.
	current(context.Context, []MappedPackage) (map[PackageIdentity]sourceAnswer, error)
	// answered replaces what is known about a version.
	answered(context.Context, PackageIdentity, sourceAnswer) error
	// asked ends a version's turn without an answer. Its last answer stays.
	asked(context.Context, PackageIdentity, time.Time) error
}

// noAnswers is a source without a record: every refresh starts afresh.
type noAnswers struct{}

func (noAnswers) current(context.Context, []MappedPackage) (map[PackageIdentity]sourceAnswer, error) {
	return map[PackageIdentity]sourceAnswer{}, nil
}
func (noAnswers) answered(context.Context, PackageIdentity, sourceAnswer) error { return nil }
func (noAnswers) asked(context.Context, PackageIdentity, time.Time) error       { return nil }

// storedAnswers keeps one ecosystem's answers in the database.
type storedAnswers struct {
	pool      *pgxpool.Pool
	ecosystem string
}

// answersFailed keeps a database failure from passing as an outage of the source.
func answersFailed(ctx context.Context, err error) error {
	if err != nil {
		// Fixed text only: a database error can carry row values.
		obs.Logger(ctx).WarnContext(ctx, "advisory source answers could not be read or stored")
	}
	return err
}

// storedFinding is the part of a finding that the source decides. The identity
// and the mapping come from the inventory at each refresh.
type storedFinding struct {
	AdvisoryID    string `json:"advisoryId"`
	Severity      string `json:"severity"`
	AffectedRange string `json:"affectedRange"`
	FixedVersion  string `json:"fixedVersion"`
	Source        string `json:"source"`
}

func (store storedAnswers) current(ctx context.Context, packages []MappedPackage) (map[PackageIdentity]sourceAnswer, error) {
	mappings := make(map[PackageIdentity]Mapping, len(packages))
	names, versions, targets := make([]string, 0, len(packages)), make([]string, 0, len(packages)), make([]string, 0, len(packages))
	for _, pkg := range packages {
		mappings[pkg.Identity] = pkg.Mapping
		names, versions, targets = append(names, pkg.Identity.Name), append(versions, pkg.Identity.Version), append(targets, pkg.Identity.Target)
	}
	rows, err := store.pool.Query(ctx, `WITH installed AS MATERIALIZED (
 SELECT DISTINCT name,version,target FROM unnest($2::text[],$3::text[],$4::text[]) AS i(name,version,target)
), gone AS (
 DELETE FROM advisory_source_answers a WHERE a.ecosystem=$1
  AND NOT EXISTS (SELECT FROM installed i WHERE (i.name,i.version,i.target)=(a.name,a.version,a.target))
), added AS (
 INSERT INTO advisory_source_answers(ecosystem,name,version,target)
 SELECT $1,name,version,target FROM installed ORDER BY name,version,target ON CONFLICT DO NOTHING
) SELECT a.name,a.version,a.target,a.asked_at,a.answered_at,a.incomplete,a.findings
 FROM advisory_source_answers a JOIN installed i ON (i.name,i.version,i.target)=(a.name,a.version,a.target)
 WHERE a.ecosystem=$1 AND a.asked_at IS NOT NULL`, store.ecosystem, names, versions, targets)
	if err != nil {
		return nil, answersFailed(ctx, err)
	}
	known := make(map[PackageIdentity]sourceAnswer, len(packages))
	identity := PackageIdentity{Ecosystem: store.ecosystem}
	var asked time.Time
	var answered *time.Time
	var incomplete bool
	var raw []byte
	_, err = pgx.ForEachRow(rows, []any{&identity.Name, &identity.Version, &identity.Target, &asked, &answered, &incomplete, &raw}, func() error {
		var stored []storedFinding
		if err := json.Unmarshal(raw, &stored); err != nil {
			return err
		}
		answer := sourceAnswer{askedAt: asked, incomplete: incomplete}
		if answered != nil {
			answer.answeredAt = *answered
		}
		for _, finding := range stored {
			answer.findings = append(answer.findings, Finding{
				AdvisoryID: finding.AdvisoryID, Severity: finding.Severity, AffectedRange: finding.AffectedRange, FixedVersion: finding.FixedVersion,
				Source: finding.Source, Identity: identity, MappingConfidence: mappings[identity].Confidence,
			})
		}
		known[identity] = answer
		return nil
	})
	return known, answersFailed(ctx, err)
}

func (store storedAnswers) answered(ctx context.Context, identity PackageIdentity, answer sourceAnswer) error {
	stored := make([]storedFinding, 0, len(answer.findings))
	for _, finding := range answer.findings {
		stored = append(stored, storedFinding{AdvisoryID: finding.AdvisoryID, Severity: finding.Severity, AffectedRange: finding.AffectedRange, FixedVersion: finding.FixedVersion, Source: finding.Source})
	}
	raw, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), answerSaveTimeout)
	defer cancel()
	_, err = store.pool.Exec(ctx, `INSERT INTO advisory_source_answers(ecosystem,name,version,target,asked_at,answered_at,incomplete,findings)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8)
 ON CONFLICT (ecosystem,name,version,target) DO UPDATE SET asked_at=excluded.asked_at,answered_at=excluded.answered_at,incomplete=excluded.incomplete,findings=excluded.findings`,
		identity.Ecosystem, identity.Name, identity.Version, identity.Target, answer.askedAt, answer.answeredAt, answer.incomplete, raw)
	return answersFailed(ctx, err)
}

func (store storedAnswers) asked(ctx context.Context, identity PackageIdentity, at time.Time) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), answerSaveTimeout)
	defer cancel()
	_, err := store.pool.Exec(ctx, `UPDATE advisory_source_answers SET asked_at=$5 WHERE (ecosystem,name,version,target)=($1,$2,$3,$4)`,
		identity.Ecosystem, identity.Name, identity.Version, identity.Target, at)
	return answersFailed(ctx, err)
}
