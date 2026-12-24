// Package packagetaxonomy derives reproducible catalogue categories and turns
// category authoring into the concrete identities accepted by signed policy.
package packagetaxonomy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

const DerivationVersion = "v1"

var (
	ErrInvalidInput = errors.New("package taxonomy input is invalid")
	ErrNotFound     = errors.New("package taxonomy package is unavailable")
	ErrForbidden    = errors.New("package taxonomy visibility is forbidden")
	ErrUnavailable  = errors.New("package taxonomy service is unavailable")
)

// PackageMetadata is the reproducible source record. The caller must retain
// the source snapshot separately; MetadataDigest identifies this exact input.
type PackageMetadata struct {
	Kind        string
	TapKey      string
	Token       string
	Description string
	Homepage    string
}

type PackageRef struct {
	Kind   string
	TapKey string
	Token  string
}

func (reference PackageRef) Identity() string {
	if reference.TapKey == "" {
		return reference.Token
	}
	return reference.TapKey + "/" + reference.Token
}

type Record struct {
	PackageRef
	Description    string
	Homepage       string
	MetadataDigest [sha256.Size]byte
	DerivedAt      time.Time
	AutomaticTags  []string
	EffectiveTags  []string
	OverrideTags   []string
}

type Override struct {
	Package PackageRef
	Tags    []string
}

type PackageView struct {
	PackageRef
	Identity         string
	Tags             []string
	InstalledDevices uint64
}

type TagCount struct {
	Tag              string
	InstalledDevices uint64
}

// CategorySelector is one kind-scoped authored category. The kind is carried
// explicitly because formula and cask terms occupy independent policy lists.
type CategorySelector struct {
	Kind string
	Tag  string
}

type PolicyTermSection struct {
	Allowed    []string
	Required   []string
	Prohibited []string
}

// PolicyTerms has exactly the identity-bearing fields which map to the
// existing effective-policy sections. It intentionally has no category value:
// all categories are expanded before the existing policy authoring path runs.
type PolicyTerms struct {
	Formulae PolicyTermSection
	Casks    PolicyTermSection
}

type CategoryTermSection struct {
	Allowed    []string
	Required   []string
	Prohibited []string
}

type CategoryPolicyTerms struct {
	Formulae CategoryTermSection
	Casks    CategoryTermSection
}

type Service struct{ pool *pgxpool.Pool }

func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool} }

// Derive produces the whole automatic tag set from normalized source metadata.
// Its fixed vocabulary and keyword rules are intentionally local and versioned
// so re-running the same version against the same record is reproducible.
func Derive(metadata PackageMetadata) ([]string, error) {
	if !validMetadata(metadata) {
		return nil, ErrInvalidInput
	}
	text := strings.ToLower(strings.Join([]string{metadata.Token, metadata.Description, metadata.Homepage}, "\n"))
	var tags []string
	for _, rule := range derivationRules {
		if containsAny(text, rule.keywords) {
			tags = append(tags, rule.tag)
		}
	}
	return normalizeTags(tags, true)
}

var derivationRules = []struct {
	tag      string
	keywords []string
}{
	{tag: "browsers", keywords: []string{"browser", "web client"}},
	{tag: "communication", keywords: []string{"communication", "messaging", "chat", "video conference", "email client"}},
	{tag: "databases", keywords: []string{"database", " sql", "postgres", "mysql", "sqlite", "redis"}},
	{tag: "developer-tools", keywords: []string{"developer", "development", "programming", "compiler", "source code", "editor", " ide"}},
	{tag: "security", keywords: []string{"security", "password manager", "encryption", "certificate", "firewall", "malware", " vpn"}},
}

func (service *Service) Upsert(ctx context.Context, metadata PackageMetadata) error {
	if service == nil || service.pool == nil || ctx == nil {
		return ErrUnavailable
	}
	tags, err := Derive(metadata)
	if err != nil {
		return err
	}
	digest := metadataDigest(metadata)
	_, err = service.pool.Exec(ctx, `INSERT INTO package_taxonomy_catalogue
		(package_kind,tap_key,token,description,upstream_homepage,metadata_digest,derivation_version,automatic_tags,derived_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,clock_timestamp())
		ON CONFLICT (package_kind,tap_key,token) DO UPDATE SET
		description=EXCLUDED.description, upstream_homepage=EXCLUDED.upstream_homepage,
		metadata_digest=EXCLUDED.metadata_digest, derivation_version=EXCLUDED.derivation_version,
		automatic_tags=EXCLUDED.automatic_tags, derived_at=EXCLUDED.derived_at`,
		metadata.Kind, metadata.TapKey, metadata.Token, metadata.Description, metadata.Homepage, digest[:], DerivationVersion, tags)
	if err != nil {
		return fmt.Errorf("upsert package taxonomy: %w", ErrUnavailable)
	}
	return nil
}

// RecordCatalogueMetadata derives and stores a report's metadata in the caller's transaction.
// Repeated identities are resolved by the last entry, so one statement never updates a row twice.
func RecordCatalogueMetadata(ctx context.Context, tx pgx.Tx, entries []PackageMetadata) error {
	if ctx == nil || tx == nil {
		return ErrUnavailable
	}
	type row struct {
		Kind        string   `json:"kind"`
		TapKey      string   `json:"tap_key"`
		Token       string   `json:"token"`
		Description string   `json:"description"`
		Homepage    string   `json:"homepage"`
		Digest      []byte   `json:"digest"`
		Tags        []string `json:"tags"`
	}
	rows := make([]row, 0, len(entries))
	indexes := make(map[PackageRef]int, len(entries))
	for _, entry := range entries {
		tags, err := Derive(entry)
		if err != nil {
			return err
		}
		digest := metadataDigest(entry)
		value := row{entry.Kind, entry.TapKey, entry.Token, entry.Description, entry.Homepage, digest[:], tags}
		ref := PackageRef{entry.Kind, entry.TapKey, entry.Token}
		if index, ok := indexes[ref]; ok {
			rows[index] = value
		} else {
			indexes[ref] = len(rows)
			rows = append(rows, value)
		}
	}
	if len(rows) == 0 {
		return nil
	}
	data, err := json.Marshal(rows)
	if err != nil {
		return ErrUnavailable
	}
	_, err = tx.Exec(ctx, `INSERT INTO package_taxonomy_catalogue
		(package_kind,tap_key,token,description,upstream_homepage,metadata_digest,derivation_version,automatic_tags,derived_at)
		SELECT r.kind,r.tap_key,r.token,r.description,r.homepage,decode(r.digest,'base64'),$2,
		       ARRAY(SELECT jsonb_array_elements_text(r.tags)),clock_timestamp()
		FROM jsonb_to_recordset($1::jsonb) AS r(kind text,tap_key text,token text,description text,homepage text,digest text,tags jsonb)
		ON CONFLICT (package_kind,tap_key,token) DO UPDATE SET
		description=EXCLUDED.description, upstream_homepage=EXCLUDED.upstream_homepage,
		metadata_digest=EXCLUDED.metadata_digest, derivation_version=EXCLUDED.derivation_version,
		automatic_tags=EXCLUDED.automatic_tags, derived_at=EXCLUDED.derived_at
		WHERE package_taxonomy_catalogue.metadata_digest IS DISTINCT FROM EXCLUDED.metadata_digest
		   OR package_taxonomy_catalogue.derivation_version IS DISTINCT FROM EXCLUDED.derivation_version`, data, DerivationVersion)
	if err != nil {
		return fmt.Errorf("record package taxonomy: %w", ErrUnavailable)
	}
	return nil
}

// SetOverride replaces the effective tags without mutating automatic evidence.
// An explicit empty list is valid: an operator can deliberately clear a false
// automatic classification while future metadata refreshes continue normally.
func (service *Service) SetOverride(ctx context.Context, override Override) error {
	if service == nil || service.pool == nil || ctx == nil || !validRef(override.Package) {
		return ErrInvalidInput
	}
	tags, err := normalizeTags(override.Tags, true)
	if err != nil {
		return err
	}
	command, err := service.pool.Exec(ctx, `INSERT INTO package_taxonomy_overrides
		(package_kind,tap_key,token,operator_tags,updated_at)
		VALUES($1,$2,$3,$4,clock_timestamp())
		ON CONFLICT (package_kind,tap_key,token) DO UPDATE SET operator_tags=EXCLUDED.operator_tags,updated_at=EXCLUDED.updated_at`,
		override.Package.Kind, override.Package.TapKey, override.Package.Token, tags)
	if err != nil {
		return fmt.Errorf("set package taxonomy override: %w", ErrUnavailable)
	}
	if command.RowsAffected() != 1 {
		return ErrNotFound
	}
	return nil
}

func (service *Service) Read(ctx context.Context, reference PackageRef) (Record, error) {
	if service == nil || service.pool == nil || ctx == nil || !validRef(reference) {
		return Record{}, ErrInvalidInput
	}
	return readRecord(ctx, service.pool, reference)
}

type taxonomyRowQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// readRecord reads on the caller's connection: the pool for Read, the open
// transaction for an authorised read.
func readRecord(ctx context.Context, db taxonomyRowQueryer, reference PackageRef) (Record, error) {
	var record Record
	var digest []byte
	err := db.QueryRow(ctx, `SELECT catalogue.package_kind,catalogue.tap_key,catalogue.token,catalogue.description,catalogue.upstream_homepage,catalogue.metadata_digest,catalogue.derived_at,catalogue.automatic_tags,
		COALESCE(override.operator_tags,catalogue.automatic_tags),override.operator_tags
		FROM package_taxonomy_catalogue AS catalogue
		LEFT JOIN package_taxonomy_overrides AS override USING (package_kind,tap_key,token)
		WHERE (catalogue.package_kind,catalogue.tap_key,catalogue.token)=($1,$2,$3)`, reference.Kind, reference.TapKey, reference.Token).
		Scan(&record.Kind, &record.TapKey, &record.Token, &record.Description, &record.Homepage, &digest, &record.DerivedAt, &record.AutomaticTags, &record.EffectiveTags, &record.OverrideTags)
	if errors.Is(err, pgx.ErrNoRows) {
		return Record{}, ErrNotFound
	}
	if err != nil || len(digest) != sha256.Size || !validRef(record.PackageRef) || record.DerivedAt.IsZero() {
		return Record{}, ErrUnavailable
	}
	copy(record.MetadataDigest[:], digest)
	record.DerivedAt = record.DerivedAt.UTC()
	return record, nil
}

// List returns package-view rows for a category filter, while installation
// counts always come from the current inventory projection.
func (service *Service) List(ctx context.Context, kind, tag string) ([]PackageView, error) {
	if service == nil || service.pool == nil || ctx == nil || (kind != "" && !validKind(kind)) || (tag != "" && !validTag(tag)) {
		return nil, ErrInvalidInput
	}
	return list(ctx, service.pool, kind, tag)
}

func (service *Service) ListForOwner(ctx context.Context, session auth.Session, kind, tag string) ([]PackageView, error) {
	if (kind != "" && !validKind(kind)) || (tag != "" && !validTag(tag)) {
		return nil, ErrInvalidInput
	}
	var items []PackageView
	err := service.authorized(ctx, session, func(tx pgx.Tx) error {
		var err error
		items, err = list(ctx, tx, kind, tag)
		return err
	})
	return items, err
}

// The installed-device joins below treat an empty inventory tap_key as the
// default tap (homebrew/core for formulae, homebrew/cask for casks): an agent
// reports no tap for those, while catalogue identities always carry one.
func list(ctx context.Context, db taxonomyQueryer, kind, tag string) ([]PackageView, error) {
	rows, err := db.Query(ctx, `WITH effective AS (
		SELECT catalogue.package_kind,catalogue.tap_key,catalogue.token,COALESCE(override.operator_tags,catalogue.automatic_tags) AS tags
		FROM package_taxonomy_catalogue AS catalogue
		LEFT JOIN package_taxonomy_overrides AS override USING (package_kind,tap_key,token)
	)
	SELECT effective.package_kind,effective.tap_key,effective.token,effective.tags,count(DISTINCT inventory.device_id)
	FROM effective
	LEFT JOIN device_homebrew_inventory_current_packages AS inventory
	  ON inventory.kind=effective.package_kind AND inventory.token=effective.token
	 AND (inventory.tap_key=effective.tap_key
	      OR (inventory.tap_key='' AND effective.tap_key=CASE effective.package_kind WHEN 'cask' THEN 'homebrew/cask' ELSE 'homebrew/core' END))
	WHERE ($1::text='' OR effective.package_kind=$1) AND ($2::text='' OR $2=ANY(effective.tags))
	GROUP BY effective.package_kind,effective.tap_key,effective.token,effective.tags
	ORDER BY effective.token,effective.tap_key,effective.package_kind`, kind, tag)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	items := []PackageView{}
	for rows.Next() {
		var count int64
		var item PackageView
		if err := rows.Scan(&item.Kind, &item.TapKey, &item.Token, &item.Tags, &count); err != nil || count < 0 || !validRef(item.PackageRef) {
			return nil, ErrUnavailable
		}
		item.Identity, item.InstalledDevices = item.PackageRef.Identity(), uint64(count)
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return items, nil
}

func (service *Service) TagCounts(ctx context.Context) ([]TagCount, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return nil, ErrUnavailable
	}
	return tagCounts(ctx, service.pool)
}

func (service *Service) TagCountsForOwner(ctx context.Context, session auth.Session) ([]TagCount, error) {
	var items []TagCount
	err := service.authorized(ctx, session, func(tx pgx.Tx) error {
		var err error
		items, err = tagCounts(ctx, tx)
		return err
	})
	return items, err
}

func tagCounts(ctx context.Context, db taxonomyQueryer) ([]TagCount, error) {
	rows, err := db.Query(ctx, `WITH effective AS (
		SELECT catalogue.package_kind,catalogue.tap_key,catalogue.token,COALESCE(override.operator_tags,catalogue.automatic_tags) AS tags
		FROM package_taxonomy_catalogue AS catalogue
		LEFT JOIN package_taxonomy_overrides AS override USING (package_kind,tap_key,token)
	)
	SELECT tag,count(DISTINCT inventory.device_id)
	FROM effective CROSS JOIN LATERAL unnest(effective.tags) AS tag
	LEFT JOIN device_homebrew_inventory_current_packages AS inventory
	  ON inventory.kind=effective.package_kind AND inventory.token=effective.token
	 AND (inventory.tap_key=effective.tap_key
	      OR (inventory.tap_key='' AND effective.tap_key=CASE effective.package_kind WHEN 'cask' THEN 'homebrew/cask' ELSE 'homebrew/core' END))
	GROUP BY tag ORDER BY tag`)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	items := []TagCount{}
	for rows.Next() {
		var count int64
		var item TagCount
		if err := rows.Scan(&item.Tag, &count); err != nil || !validTag(item.Tag) || count < 0 {
			return nil, ErrUnavailable
		}
		item.InstalledDevices = uint64(count)
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return items, nil
}

type taxonomyQueryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func (service *Service) authorized(ctx context.Context, session auth.Session, operation func(pgx.Tx) error) error {
	if service == nil || service.pool == nil || ctx == nil || operation == nil {
		return ErrForbidden
	}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetRead); err != nil {
			return ErrForbidden
		}
		return operation(tx)
	})
	if err != nil {
		if errors.Is(err, ErrForbidden) || errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrNotFound) {
			return err
		}
		return ErrUnavailable
	}
	return nil
}

// ExpandPolicyTerms turns category authoring into explicit identity lists. The
// root passes its result unchanged to policy.NewAuthoringInputWithTerms, so the
// existing signed activation and effective-policy evaluator remain the only
// policy path.
func (service *Service) ExpandPolicyTerms(ctx context.Context, explicit PolicyTerms, categories CategoryPolicyTerms) (PolicyTerms, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return PolicyTerms{}, ErrUnavailable
	}
	formulae, err := service.expandSection(ctx, "formula", explicit.Formulae, categories.Formulae)
	if err != nil {
		return PolicyTerms{}, err
	}
	casks, err := service.expandSection(ctx, "cask", explicit.Casks, categories.Casks)
	if err != nil {
		return PolicyTerms{}, err
	}
	return PolicyTerms{Formulae: formulae, Casks: casks}, nil
}

func (service *Service) ExpandCatalogueEntries(ctx context.Context, selectors []CategorySelector) ([]PackageRef, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return nil, ErrUnavailable
	}
	items := make(map[string]PackageRef)
	for _, selector := range selectors {
		if !validKind(selector.Kind) || !validTag(selector.Tag) {
			return nil, ErrInvalidInput
		}
		references, err := service.referencesForTag(ctx, selector.Kind, selector.Tag)
		if err != nil {
			return nil, err
		}
		for _, reference := range references {
			items[reference.Kind+"\x00"+reference.Identity()] = reference
		}
	}
	return sortedReferences(items), nil
}

func (service *Service) expandSection(ctx context.Context, kind string, explicit PolicyTermSection, categories CategoryTermSection) (PolicyTermSection, error) {
	allowed, err := service.mergeTerm(ctx, kind, explicit.Allowed, categories.Allowed)
	if err != nil {
		return PolicyTermSection{}, err
	}
	required, err := service.mergeTerm(ctx, kind, explicit.Required, categories.Required)
	if err != nil {
		return PolicyTermSection{}, err
	}
	prohibited, err := service.mergeTerm(ctx, kind, explicit.Prohibited, categories.Prohibited)
	if err != nil {
		return PolicyTermSection{}, err
	}
	return PolicyTermSection{Allowed: allowed, Required: required, Prohibited: prohibited}, nil
}

func (service *Service) mergeTerm(ctx context.Context, kind string, explicit, tags []string) ([]string, error) {
	values := make(map[string]struct{}, len(explicit))
	for _, identity := range explicit {
		if !validIdentity(identity) {
			return nil, ErrInvalidInput
		}
		values[identity] = struct{}{}
	}
	for _, tag := range tags {
		if !validTag(tag) {
			return nil, ErrInvalidInput
		}
		references, err := service.referencesForTag(ctx, kind, tag)
		if err != nil {
			return nil, err
		}
		for _, reference := range references {
			values[reference.Identity()] = struct{}{}
		}
	}
	output := make([]string, 0, len(values))
	for value := range values {
		output = append(output, value)
	}
	sort.Strings(output)
	return output, nil
}

func (service *Service) referencesForTag(ctx context.Context, kind, tag string) ([]PackageRef, error) {
	rows, err := service.pool.Query(ctx, `SELECT catalogue.package_kind,catalogue.tap_key,catalogue.token
		FROM package_taxonomy_catalogue AS catalogue
		LEFT JOIN package_taxonomy_overrides AS override USING (package_kind,tap_key,token)
		WHERE catalogue.package_kind=$1 AND $2=ANY(COALESCE(override.operator_tags,catalogue.automatic_tags))
		ORDER BY catalogue.token,catalogue.tap_key`, kind, tag)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	items := []PackageRef{}
	for rows.Next() {
		var item PackageRef
		if err := rows.Scan(&item.Kind, &item.TapKey, &item.Token); err != nil || !validRef(item) {
			return nil, ErrUnavailable
		}
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	if len(items) == 0 {
		return nil, ErrInvalidInput
	}
	return items, nil
}

func sortedReferences(values map[string]PackageRef) []PackageRef {
	items := make([]PackageRef, 0, len(values))
	for _, item := range values {
		items = append(items, item)
	}
	sort.Slice(items, func(left, right int) bool {
		if items[left].Kind != items[right].Kind {
			return items[left].Kind < items[right].Kind
		}
		return items[left].Identity() < items[right].Identity()
	})
	return items
}

func metadataDigest(metadata PackageMetadata) [sha256.Size]byte {
	return sha256.Sum256([]byte(strings.Join([]string{DerivationVersion, metadata.Kind, metadata.TapKey, metadata.Token, metadata.Description, metadata.Homepage}, "\x00")))
}

func containsAny(text string, values []string) bool {
	for _, value := range values {
		if strings.Contains(text, value) {
			return true
		}
	}
	return false
}

func normalizeTags(tags []string, allowEmpty bool) ([]string, error) {
	values := make(map[string]struct{}, len(tags))
	for _, tag := range tags {
		if !validTag(tag) {
			return nil, ErrInvalidInput
		}
		values[tag] = struct{}{}
	}
	if len(values) == 0 && !allowEmpty {
		return nil, ErrInvalidInput
	}
	output := make([]string, 0, len(values))
	for tag := range values {
		output = append(output, tag)
	}
	sort.Strings(output)
	return output, nil
}

func validMetadata(metadata PackageMetadata) bool {
	return validRef(PackageRef{Kind: metadata.Kind, TapKey: metadata.TapKey, Token: metadata.Token}) && validText(metadata.Description) && validText(metadata.Homepage)
}

func validRef(reference PackageRef) bool {
	return validKind(reference.Kind) && validText(reference.TapKey) && validIdentity(reference.Token)
}

func validKind(kind string) bool { return kind == "formula" || kind == "cask" }

func validTag(tag string) bool {
	if tag == "" || len(tag) > 64 {
		return false
	}
	for index, value := range tag {
		if (value < 'a' || value > 'z') && (value < '0' || value > '9' || index == 0) && value != '-' {
			return false
		}
	}
	return tag[0] >= 'a' && tag[0] <= 'z' && !strings.Contains(tag, "--") && tag[len(tag)-1] != '-'
}

func validText(value string) bool { return !strings.ContainsRune(value, '\x00') }

func validIdentity(value string) bool { return value != "" && validText(value) }
