package fleetconfig

// Console settings and platform defaults from the configuration repository.
// Both already exist on every installation, so the first apply of one adopts
// it: there is nothing to create and omission leaves it alone.

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

const (
	gitSetting          = "Setting"
	gitPlatformDefault  = "PlatformDefault"
	settingClass        = runtimesettings.SettingResourceClass
	platformClass       = adeprofile.DefaultResourceClass
	settingKeyEchoBytes = 96
)

type gitSettingSpec struct {
	Setting string          `json:"setting"`
	Value   json.RawMessage `json:"value"`
}

type gitDefaultSpec struct {
	Platform   string `json:"platform"`
	Definition string `json:"definition"`
}

func settingRefusal(setting, cause string) error {
	if len(setting) > settingKeyEchoBytes {
		setting = setting[:settingKeyEchoBytes]
	}
	quoted := strconv.QuoteToASCII(setting)
	return GitReferenceRefusal{cause: "Setting " + quoted[1:len(quoted)-1] + ": " + cause + "."}
}

// canonicalGitSetting applies the console's own check to the value. A key the
// repository may not set is refused by name.
func canonicalGitSetting(v any) (gitSettingSpec, error) {
	var none gitSettingSpec
	fields, err := object(v, []string{"setting", "value"})
	if err != nil {
		return none, err
	}
	key, ok := fields["setting"].(string)
	if !ok || key == "" {
		return none, invalid()
	}
	definition, reason := runtimesettings.GitDefinition(key)
	if reason != "" {
		return none, settingRefusal(key, reason)
	}
	raw, err := json.Marshal(fields["value"])
	if err != nil {
		return none, invalid()
	}
	canonical, err := definition.Canonical(raw)
	if err != nil {
		return none, settingRefusal(key, "the console does not accept this value")
	}
	if _, err := parseJSON(canonical); err != nil {
		return none, settingRefusal(key, "Git cannot hold this value")
	}
	return gitSettingSpec{Setting: key, Value: canonical}, nil
}

func canonicalGitDefault(v any) (gitDefaultSpec, error) {
	fields, err := object(v, []string{"platform", "definition"})
	var spec gitDefaultSpec
	if err != nil || decodeValue(fields, &spec) != nil || !slices.Contains(adeprofile.DefaultPlatforms, spec.Platform) || !portableGitKey(spec.Definition) {
		return gitDefaultSpec{}, invalid()
	}
	return spec, nil
}

// declaredIdentity is what a document governs, apart from its Git key.
type declaredIdentity struct {
	key  string
	name string
	id   uuid.UUID
}

// declaredIdentities reads what each declared document of kind governs, in key
// order, and refuses two that govern the same thing or a change of Git key.
func (loader PostgresLoader) declaredIdentities(kind, class string, keys persistedKeys, name func(Resource) (string, error), id func(string) uuid.UUID, refuse func(string, string) error) ([]declaredIdentity, error) {
	declared := map[string]Resource{}
	for _, d := range loader.Documents {
		if d.Resource.Kind == kind && d.Resource.DesiredState == "present" {
			declared[d.Resource.Key] = d.Resource
		}
	}
	out, seen := []declaredIdentity{}, map[uuid.UUID]bool{}
	for _, key := range slices.Sorted(maps.Keys(declared)) {
		governed, err := name(declared[key])
		if err != nil {
			return nil, err
		}
		item := declaredIdentity{key: key, name: governed, id: id(governed)}
		if seen[item.id] {
			return nil, refuse(governed, "Git declares it more than once")
		}
		seen[item.id] = true
		if bound, ok := keys[class+"\x00"+item.id.String()]; ok && bound != key {
			return nil, refuse(governed, "it is already managed under the key "+bound+". Keep that key")
		}
		out = append(out, item)
	}
	return out, nil
}

// loadSettings adds the live value of every declared setting.
func (loader PostgresLoader) loadSettings(ctx context.Context, q Queryer, snapshot *Snapshot, keys persistedKeys, limits Limits) error {
	declared, err := loader.declaredIdentities(gitSetting, settingClass, keys, func(r Resource) (string, error) {
		var spec gitSettingSpec
		err := decodeSpec(r, &spec)
		return spec.Setting, err
	}, runtimesettings.SettingResourceID, settingRefusal)
	if err != nil || len(declared) == 0 {
		return err
	}
	proposed := map[string]json.RawMessage{}
	for _, d := range loader.Documents {
		if d.Resource.Kind != gitSetting || d.Resource.DesiredState != "present" {
			continue
		}
		var spec gitSettingSpec
		if err := decodeSpec(d.Resource, &spec); err != nil {
			return err
		}
		proposed[spec.Setting] = spec.Value
	}
	broken, err := runtimesettings.GitOutOfOrder(ctx, q, proposed)
	if err != nil {
		return failure("unavailable")
	}
	if broken != "" {
		return settingRefusal(broken, "the value is out of order with the setting it is paired with")
	}
	for _, item := range declared {
		definition, reason := runtimesettings.GitDefinition(item.name)
		if reason != "" {
			return settingRefusal(item.name, reason)
		}
		state, err := runtimesettings.ReadGit(ctx, q, definition)
		if err != nil {
			return failure("unavailable")
		}
		resource, err := canonicalLive(gitSetting, item.key, uint64(state.Revision)+1, item.key, gitSettingSpec{Setting: item.name, Value: state.Value}, limits) // #nosec G115 -- the schema keeps revisions positive.
		if err != nil {
			return err
		}
		resource.ID = item.id.String()
		_, bound := keys[settingClass+"\x00"+resource.ID]
		resource.adopting = !bound
		snapshot.Resources = append(snapshot.Resources, resource)
	}
	return nil
}

// loadPlatformDefaults adds the live default of every declared platform.
func (loader PostgresLoader) loadPlatformDefaults(ctx context.Context, q Queryer, snapshot *Snapshot, keys persistedKeys) error {
	refuse := func(platform, cause string) error {
		return GitReferenceRefusal{cause: "Platform default " + platform + ": " + cause + "."}
	}
	declared, err := loader.declaredIdentities(gitPlatformDefault, platformClass, keys, func(r Resource) (string, error) {
		var spec gitDefaultSpec
		err := decodeSpec(r, &spec)
		return spec.Platform, err
	}, adeprofile.DefaultResourceID, refuse)
	if err != nil || len(declared) == 0 {
		return err
	}
	server, err := adeprofile.RegisteredServer(ctx, q)
	if err != nil {
		return failure("unavailable")
	}
	for _, item := range declared {
		current, err := adeprofile.ReadDefault(ctx, q, server, item.name)
		if err != nil {
			return failure("unavailable")
		}
		// The live document is a reading, not a declaration: it may name a
		// console profile or nothing, so it is not canonicalised as one.
		spec, err := CanonicalJSON(current)
		if err != nil {
			return err
		}
		canonical, err := CanonicalJSON(Resource{APIVersion: APIVersion, Kind: gitPlatformDefault, Key: item.key, DesiredState: "present", Spec: spec})
		if err != nil {
			return err
		}
		var declaredSpec gitDefaultSpec
		for _, d := range loader.Documents {
			if d.Resource.Key == item.key {
				if err := decodeSpec(d.Resource, &declaredSpec); err != nil {
					return err
				}
			}
		}
		witness, err := adeprofile.DefaultWitness(ctx, q, server, item.name, declaredSpec.Definition)
		if err != nil {
			return failure("unavailable")
		}
		resource := LiveResource{Kind: gitPlatformDefault, Key: item.key, Revision: 1, Canonical: canonical, ID: item.id.String(), witness: witness}
		_, bound := keys[platformClass+"\x00"+resource.ID]
		resource.adopting = !bound
		snapshot.Resources = append(snapshot.Resources, resource)
	}
	return nil
}

// deferPlatformDefaults returns the defaults this plan has to leave out: the
// profile they name is not published here yet. Leaving one out changes nothing.
func deferPlatformDefaults(ctx context.Context, q Queryer, layer gitLayer) ([]GitADEDefinition, error) {
	out := []GitADEDefinition{}
	server := ""
	for _, key := range slices.Sorted(maps.Keys(layer)) {
		resource := layer[key].Resource
		if resource.Kind != gitPlatformDefault || resource.DesiredState != "present" {
			continue
		}
		var spec gitDefaultSpec
		if err := decodeSpec(resource, &spec); err != nil {
			return nil, err
		}
		if declared, ok := layer[spec.Definition]; !ok || declared.Resource.Kind != gitADEDefinition {
			return nil, GitReferenceRefusal{cause: "Platform default " + spec.Platform + ": Git has no ADE definition " + spec.Definition + " for this environment."}
		}
		var err error
		if server, err = adeprofile.RegisteredServer(ctx, q); err != nil {
			return nil, failure("unavailable")
		}
		if server == "" {
			out = append(out, GitADEDefinition{Key: key, State: "no-token"})
			continue
		}
		var platform string
		err = q.QueryRow(ctx, `SELECT c.platform FROM fleet_config_resource_keys k
JOIN fleet_config_ade_definitions d ON d.id=k.resource_id AND d.server_id=$1
JOIN mdm_ade_profile_changes c ON c.id=d.change_id
WHERE k.resource_class='ade_definition' AND k.resource_key=$2
 AND (c.outcome='completed' OR d.profile_uuid IS NOT NULL)`, server, spec.Definition).Scan(&platform)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			out = append(out, GitADEDefinition{Key: key, State: "default-waiting"})
		case err != nil:
			return nil, failure("unavailable")
		case platform != spec.Platform:
			return nil, GitReferenceRefusal{cause: "Platform default " + spec.Platform + ": ADE definition " + spec.Definition + " is for another platform."}
		}
	}
	return out, nil
}

// applySetting saves one setting through the console's checks and history.
func applySetting(ctx context.Context, tx pgx.Tx, write applyWrite, resource Resource) (string, error) {
	var spec gitSettingSpec
	if decodeSpec(resource, &spec) != nil {
		return "", failure("unavailable")
	}
	err := runtimesettings.ApplyGit(ctx, tx, runtimesettings.GitActor{User: write.actor, Session: write.session, Use: write.use}, spec.Setting, spec.Value)
	switch {
	case err == nil:
		return runtimesettings.SettingResourceID(spec.Setting).String(), nil
	case errors.Is(err, runtimesettings.ErrForbidden):
		return "", ErrForbidden
	case errors.Is(err, runtimesettings.ErrInvalidValue), errors.Is(err, runtimesettings.ErrUnknownSetting):
		return "", settingRefusal(spec.Setting, "this installation does not accept this value")
	default:
		return "", transactionFailure(err)
	}
}

func (service *ApplyService) applyPlatformDefault(ctx context.Context, tx pgx.Tx, write applyWrite, resource Resource) (string, error) {
	var spec gitDefaultSpec
	if decodeSpec(resource, &spec) != nil {
		return "", failure("unavailable")
	}
	refuse := func(cause string) error {
		return GitReferenceRefusal{cause: "Platform default " + spec.Platform + ": " + cause + "."}
	}
	if service.definitions == nil {
		return "", refuse("device management is not configured here")
	}
	if write.use != uuid.Nil {
		ctx = audit.WithAgentUse(ctx, write.use)
	}
	err := service.definitions.SetDefaultForApplyTx(ctx, tx, write.actor, spec.Platform, spec.Definition)
	switch {
	case err == nil:
		return adeprofile.DefaultResourceID(spec.Platform).String(), nil
	case errors.Is(err, adeprofile.ErrForbidden):
		return "", ownerRefusal(resource, false)
	case errors.Is(err, adeprofile.ErrNoToken), errors.Is(err, adeprofile.ErrNotFound), errors.Is(err, adeprofile.ErrInvalid):
		return "", refuse("its ADE definition is not published here. Prepare the plan again")
	default:
		return "", transactionFailure(err)
	}
}

// lockConsoleValues takes the locks a console save of the declared settings,
// platform defaults and package requirements takes, on this connection. None has
// a row that is sure to exist, so a row lock cannot show that one changed. Take them before the
// apply's transaction opens: its snapshot then has every save that finished, and
// a later save sees that Git owns the value. It never waits. The caller calls
// release after the transaction has ended. The naming template instead
// versions the group lease inside the transaction to reject stale snapshots.
func lockConsoleValues(ctx context.Context, conn *pgxpool.Conn, bundle ValidatedBundle) (release func(), err error) {
	settings, wanted := []string{}, []string{}
	for _, d := range bundle.Documents {
		if d.Resource.DesiredState != "present" {
			continue
		}
		switch d.Resource.Kind {
		case gitSetting:
			var spec gitSettingSpec
			if err := decodeSpec(d.Resource, &spec); err != nil {
				return nil, err
			}
			settings = append(settings, spec.Setting)
		case gitPlatformDefault:
			var spec gitDefaultSpec
			if err := decodeSpec(d.Resource, &spec); err != nil {
				return nil, err
			}
			wanted = append(wanted, adeprofile.DefaultLock(spec.Platform))
		case gitPackageAssignment:
			var spec gitPackageSpec
			if err := decodeSpec(d.Resource, &spec); err != nil {
				return nil, err
			}
			if spec.PrerequisiteInstallerIdentifier != "" {
				wanted = append(wanted, pkgcatalogue.PrerequisiteLock)
			}
		}
	}
	wanted = append(wanted, runtimesettings.GitLocks(settings)...)
	slices.Sort(wanted)
	held := []string{}
	release = func() {
		if len(held) == 0 {
			return
		}
		unlock, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(unlock, `SELECT pg_advisory_unlock(hashtextextended(name, 0)) FROM unnest($1::text[]) AS held(name)`, held); err != nil {
			// A closed session holds no lock.
			_ = conn.Conn().Close(unlock)
		}
	}
	for _, name := range slices.Compact(wanted) {
		var locked bool
		if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, name).Scan(&locked); err != nil {
			// The lock may have been taken before its answer was lost.
			_ = conn.Conn().Close(context.WithoutCancel(ctx))
			return nil, transactionFailure(err)
		}
		if !locked {
			release()
			return nil, failure("apply-conflict")
		}
		held = append(held, name)
	}
	return release, nil
}
