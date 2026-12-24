package versionlock

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile/syntax"
	"github.com/m7kni/brewmdm-control-plane/internal/homebrewapi"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	protocol "github.com/m7kni/brewmdm-protocol/go/versionlock"
)

const authorVersion = "control-plane/version-lock-generator/v1"

// Author freezes a saved Brewfile against a Homebrew-signed Apple silicon
// snapshot. It creates only advisory metadata and does not assign it or read
// the state of any artefact store.
func (s *Service) Author(ctx context.Context, session auth.Session, brewfileID string, revision int64, signed []byte) (ManifestVisibility, error) {
	key, err := homebrewapi.PinnedKey()
	if err != nil {
		return ManifestVisibility{}, ErrUnavailable
	}
	return s.author(ctx, session, brewfileID, revision, signed, key)
}

func (s *Service) author(ctx context.Context, session auth.Session, brewfileID string, revision int64, signed []byte, key *rsa.PublicKey) (ManifestVisibility, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return ManifestVisibility{}, ErrUnavailable
	}
	actor, _, err := auth.OperationIdentity(session)
	if err != nil {
		return ManifestVisibility{}, ErrForbidden
	}
	id, err := parseID(brewfileID)
	if err != nil || revision <= 0 || int64(len(signed)) > adminapi.VersionLockSignedDocumentBytes() {
		return ManifestVisibility{}, ErrInvalidContract
	}
	var result ManifestVisibility
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if auth.RequireActorCapability(ctx, tx, session, now, authz.BrewfilesManage, auth.SignedIn) != nil {
			return ErrForbidden
		}
		var source, digest []byte
		var current int64
		err = tx.QueryRow(ctx, `SELECT source,source_digest,configuration_revision FROM brewfiles WHERE id=$1 FOR SHARE`, id).Scan(&source, &digest, &current)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return ErrUnavailable
		}
		if current != revision {
			return ErrConflict
		}
		payload, err := homebrewapi.VerifyDocument(signed, key)
		if err != nil {
			return ErrInvalidContract
		}
		manifest, err := authorManifest(id, source, digest, payload, sha256.Sum256(payload))
		if err != nil {
			return err
		}
		canonical, digestText, err := CanonicalManifest(manifest)
		if err != nil || uint64(len(canonical)) > protocol.ManifestIngressBytesV1 {
			return ErrInvalidContract
		}
		digestBytes, _ := hex.DecodeString(digestText)
		manifestID, _ := parseID(manifest.ManifestID)
		tag, err := tx.Exec(ctx, `INSERT INTO version_lock_manifests(manifest_id,brewfile_id,source_digest,snapshot_id,manifest_digest,canonical_document,created_by_user_id,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`, manifestID, id, digest, manifest.Snapshot.ID, digestBytes, canonical, actor, now)
		if err != nil {
			return ErrUnavailable
		}
		if tag.RowsAffected() == 0 {
			var existing []byte
			if err := tx.QueryRow(ctx, `SELECT canonical_document,created_at FROM version_lock_manifests WHERE manifest_id=$1 AND manifest_digest=$2 AND brewfile_id=$3`, manifestID, digestBytes, id).Scan(&existing, &now); err != nil || !bytes.Equal(existing, canonical) {
				return ErrConflict
			}
		}
		if err := auth.RecordAgentResource(ctx, tx, manifest.ManifestID); err != nil {
			return ErrUnavailable
		}
		result = ManifestVisibility{ManifestID: manifest.ManifestID, Digest: digestText, SnapshotID: manifest.Snapshot.ID, CreatedAt: now.UTC()}
		return nil
	})
	if err != nil {
		return ManifestVisibility{}, err
	}
	return result, nil
}

type authorSnapshot struct {
	TapCommit string `json:"formula_tap_git_head"`
	Metadata  struct {
		GeneratedAt int64  `json:"generated_at"`
		BottleTag   string `json:"bottle_tag"`
	} `json:"metadata"`
	Formulae   map[string]json.RawMessage `json:"formulae"`
	Aliases    map[string]string          `json:"formula_aliases"`
	Renames    map[string]string          `json:"formula_renames"`
	Migrations map[string]json.RawMessage `json:"formula_tap_migrations"`
}

type snapshotFormula struct {
	Version        string                     `json:"stable_version"`
	Revision       uint64                     `json:"revision"`
	Incompatible   bool                       `json:"incompatible"`
	Disabled       map[string]json.RawMessage `json:"disable_args"`
	BottleTag      string                     `json:"bottle_tag"`
	BottleChecksum string                     `json:"bottle_checksum"`
	Dependencies   []json.RawMessage          `json:"stable_dependencies"`
	UsesFromMacOS  []json.RawMessage          `json:"stable_uses_from_macos"`
	PourBottle     json.RawMessage            `json:"pour_bottle_args"`
}

var macOSReleaseOrder = []string{"high_sierra", "mojave", "catalina", "big_sur", "monterey", "ventura", "sonoma", "sequoia", "tahoe"}

func arm64MacOSRelease(tag string) (string, bool) {
	release, arm := strings.CutPrefix(tag, "arm64_")
	return release, arm && slices.Index(macOSReleaseOrder, release) >= slices.Index(macOSReleaseOrder, "big_sur")
}

func authorManifest(id uuid.UUID, source, expected, payload []byte, snapshotHash [sha256.Size]byte) (Manifest, error) {
	digest := sha256.Sum256(source)
	if !bytes.Equal(digest[:], expected) {
		return Manifest{}, ErrConflict
	}
	document, err := syntax.Parse(string(source))
	if err != nil {
		return Manifest{}, ErrInvalidContract
	}
	var snapshot authorSnapshot
	if json.Unmarshal(payload, &snapshot) != nil || !lowerHex(snapshot.TapCommit, protocol.TapCommitHexCharactersV1) || snapshot.Metadata.GeneratedAt <= 0 {
		return Manifest{}, ErrInvalidContract
	}
	tag := snapshot.Metadata.BottleTag
	release, supported := arm64MacOSRelease(tag)
	if !supported {
		return Manifest{}, ErrInvalidContract
	}
	snapshotTime := time.Unix(snapshot.Metadata.GeneratedAt, 0).UTC()
	snapshotTimestamp, err := snapshotTime.MarshalText()
	if err != nil {
		return Manifest{}, ErrInvalidContract
	}
	sourceDigest, snapshotID := hex.EncodeToString(digest[:]), hex.EncodeToString(snapshotHash[:])
	manifest := Manifest{
		SchemaID: ManifestSchemaID, SchemaVersion: 1,
		ManifestID: uuid.NewSHA1(id, []byte(authorVersion+":"+sourceDigest+":"+snapshotID)).String(),
		CreatedAt:  string(snapshotTimestamp), GeneratorVersion: authorVersion, BrewfileSourceDigest: sourceDigest,
		Snapshot: Snapshot{ID: snapshotID, TapCommit: snapshot.TapCommit}, Platforms: []Platform{{OS: "macos", Architecture: "arm64"}},
	}
	seen := map[string]bool{}
	var names []string
	add := func(name string) (string, bool) {
		name, ok := snapshot.resolve(name)
		if !ok {
			return "", false
		}
		if !seen[name] {
			if uint64(len(names)) >= protocol.FormulaEntriesV1 {
				return "", false
			}
			seen[name] = true
			names = append(names, name)
		}
		return coreFormulaPrefix + name, true
	}
	for _, entry := range document.Entries {
		if entry.Kind == syntax.KindTap {
			continue
		}
		if entry.Kind != syntax.KindBrew || entry.HasOptions {
			return Manifest{}, ErrInvalidContract
		}
		if _, ok := add(entry.Value); !ok {
			return Manifest{}, ErrInvalidContract
		}
	}
	for index := 0; index < len(names); index++ {
		name := names[index]
		record := snapshot.Formulae[name]
		var formula snapshotFormula
		if !knownSnapshotFormula(record) || json.Unmarshal(record, &formula) != nil || !formula.usable(release, snapshotTime) {
			return Manifest{}, ErrInvalidContract
		}
		deps, ok := formula.dependencies(release)
		if !ok {
			return Manifest{}, ErrInvalidContract
		}
		var dependencies []string
		for _, dependency := range deps {
			identity, ok := add(dependency)
			if !ok {
				return Manifest{}, ErrInvalidContract
			}
			dependencies = append(dependencies, identity)
		}
		slices.Sort(dependencies)
		bottleTag := strings.TrimPrefix(formula.BottleTag, ":")
		if bottleTag == "" {
			bottleTag = tag
		}
		manifest.Formulae = append(manifest.Formulae, Formula{Identity: coreFormulaPrefix + name, Version: formula.Version, Revision: formula.Revision, Dependencies: slices.Compact(dependencies), Bottles: []Bottle{{OS: "macos", Architecture: "arm64", Tag: bottleTag, UpstreamSHA256: formula.BottleChecksum}}})
	}
	slices.SortFunc(manifest.Formulae, func(a, b Formula) int { return strings.Compare(a.Identity, b.Identity) })
	if err := validateManifest(manifest); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func (snapshot authorSnapshot) resolve(value string) (string, bool) {
	name := strings.TrimPrefix(value, coreFormulaPrefix)
	if _, migrated := snapshot.Migrations[name]; migrated {
		return "", false
	}
	if !formulaIdentityPattern.MatchString(coreFormulaPrefix + name) {
		return "", false
	}
	if _, ok := snapshot.Formulae[name]; ok {
		return name, true
	}
	alias, rename := snapshot.Aliases[name], snapshot.Renames[name]
	if alias != "" && rename != "" && alias != rename {
		return "", false
	}
	target := alias
	if target == "" {
		target = rename
	}
	target = strings.TrimPrefix(target, coreFormulaPrefix)
	_, migrated := snapshot.Migrations[target]
	_, ok := snapshot.Formulae[target]
	return target, ok && !migrated && formulaIdentityPattern.MatchString(coreFormulaPrefix+target)
}

func (f snapshotFormula) usable(release string, at time.Time) bool {
	version, _, ok := splitInstalledFormula(f.Version)
	if !ok || version != f.Version || f.Revision > protocol.MaximumSafeIntegerV1 || f.Incompatible || len(f.PourBottle) != 0 || !lowerHex(f.BottleChecksum, protocol.DigestBytesV1*2) {
		return false
	}
	if f.BottleTag != "" && f.BottleTag != ":all" {
		// A signed override names the selected bottle, not the snapshot's target release.
		tag, symbol := strings.CutPrefix(f.BottleTag, ":")
		bottleRelease, supported := arm64MacOSRelease(tag)
		if !symbol || !supported || slices.Index(macOSReleaseOrder, bottleRelease) > slices.Index(macOSReleaseOrder, release) {
			return false
		}
	}
	if f.Disabled != nil {
		var text string
		if json.Unmarshal(f.Disabled[":date"], &text) != nil {
			return false
		}
		day, err := time.Parse(time.DateOnly, text)
		if err != nil || !day.After(at) {
			return false
		}
	}
	return true
}

func lowerHex(text string, length uint64) bool {
	_, err := hex.DecodeString(text)
	return uint64(len(text)) == length && err == nil && strings.ToLower(text) == text
}

// Pin the known formula fields to the input profile. In particular, a renamed
// dependency field cannot be treated as an omitted (empty) dependency list.
func knownSnapshotFormula(raw []byte) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return false
	}
	for key := range fields {
		switch key {
		case "aliases", "bottle_rebuild", "caveats", "compatibility_version", "conflicts", "deprecate_args", "desc", "disable_args", "executables", "head_dependencies", "head_url_args", "head_uses_from_macos", "homepage", "incompatible", "keg_only_args", "license", "link_overwrite_paths", "local_patch_checksums", "no_autobump_args", "oldnames", "post_install_defined", "post_install_steps", "pour_bottle_args", "revision", "ruby_source_checksum", "service_args", "service_name_args", "service_run_args", "service_run_kwargs", "stable_dependencies", "stable_patches", "stable_checksum", "stable_url_args", "stable_uses_from_macos", "stable_version", "version_scheme", "versioned_formulae", "bottle_tag", "bottle_cellar", "bottle_checksum", "bottle_manifest_checksum":
		default:
			return false
		}
	}
	return true
}

func (f snapshotFormula) dependencies(release string) ([]string, bool) {
	if uint64(len(f.Dependencies))+uint64(len(f.UsesFromMacOS)) > protocol.DependencyEntriesPerFormulaV1 {
		return nil, false
	}
	var deps []string
	for _, dep := range f.Dependencies {
		name, needed, _, ok := dependency(dep, release, false)
		if !ok {
			return nil, false
		}
		if needed {
			deps = append(deps, name)
		}
	}
	for _, raw := range f.UsesFromMacOS {
		var parts []json.RawMessage
		if json.Unmarshal(raw, &parts) != nil || len(parts) == 0 || len(parts) > 2 {
			return nil, false
		}
		name, needed, since, ok := dependency(parts[0], release, true)
		if !ok {
			return nil, false
		}
		if len(parts) == 2 {
			var bound map[string]string
			if since != "" || json.Unmarshal(parts[1], &bound) != nil || len(bound) != 1 || bound[":since"] == "" {
				return nil, false
			}
			since = bound[":since"]
		}
		if since == "" {
			continue
		}
		from := slices.Index(macOSReleaseOrder, strings.TrimPrefix(since, ":"))
		if from < 0 {
			return nil, false
		}
		if needed && slices.Index(macOSReleaseOrder, release) < from {
			deps = append(deps, name)
		}
	}
	return deps, true
}

func dependency(raw []byte, release string, system bool) (name string, needed bool, since string, ok bool) {
	var text string
	if json.Unmarshal(raw, &text) == nil && text != "" {
		if strings.HasPrefix(text, ":") {
			return "", false, "", !system && requirement(text, nil, release)
		}
		return text, true, "", true
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) == 0 {
		return "", false, "", false
	}
	needed = true
	for key, value := range fields {
		if key == ":since" && system {
			if json.Unmarshal(value, &since) != nil || since == "" {
				return "", false, "", false
			}
			continue
		}
		if strings.HasPrefix(key, ":") {
			var args []string
			return "", false, "", !system && len(fields) == 1 && json.Unmarshal(value, &args) == nil && requirement(key, args, release)
		}
		if name != "" {
			return "", false, "", false
		}
		name = key
		var tags []string
		if json.Unmarshal(value, &tags) != nil || tags == nil {
			var tag string
			if json.Unmarshal(value, &tag) != nil {
				return "", false, "", false
			}
			tags = []string{tag}
		}
		for _, tag := range tags {
			switch tag {
			case ":build", ":test", ":optional":
				needed = false
			case ":recommended", ":no_linkage":
			default:
				return "", false, "", false
			}
		}
	}
	return name, needed, since, name != ""
}

func requirement(name string, args []string, release string) bool {
	switch name {
	case ":linux", ":arch", ":macos", ":maximum_macos", ":xcode":
	default:
		return false
	}
	if slices.Contains(args, ":build") || slices.Contains(args, ":test") {
		return true
	}
	if len(args) == 0 {
		return name == ":macos"
	}
	if len(args) != 1 {
		return false
	}
	if name == ":arch" {
		return args[0] == ":arm64"
	}
	current, bound := slices.Index(macOSReleaseOrder, release), slices.Index(macOSReleaseOrder, strings.TrimPrefix(args[0], ":"))
	return bound >= 0 && (name == ":macos" && current >= bound || name == ":maximum_macos" && current <= bound)
}
