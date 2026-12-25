package fleetconfig

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// GitPlan is a plan for this installation from its saved repository. Bundle and
// Plan are the two members of a brewmdm-fleet plan file: apply takes exactly
// these bytes and never reads the repository again.
type GitPlan struct {
	GitSource
	Bundle PlanRequest `json:"bundle"`
	Plan   Plan        `json:"plan"`
	// ADEDefinitions lists definitions this plan leaves out or that Apple has not
	// published. It is a reading of this installation, not part of the plan.
	ADEDefinitions []GitADEDefinition `json:"adeDefinitions,omitempty"`
	// EnvironmentDifferences compares the two environments at this commit, so a
	// change can be promoted knowingly. It is not part of the plan.
	EnvironmentDifferences []GitEnvironmentDifference `json:"environmentDifferences"`
	// AssignmentEffects says how many devices each changed package or App Store
	// assignment reaches, and any licences it lacks. It is not part of the plan.
	AssignmentEffects []GitAssignmentEffect `json:"assignmentEffects,omitempty"`
}

// GitEnvironmentDifference is one key whose resource differs between the two
// environments in Git. A nil document is a key that environment does not have.
type GitEnvironmentDifference struct {
	Kind    string `json:"kind"`
	Key     string `json:"key"`
	Preprod []byte `json:"preprod"`
	Prod    []byte `json:"prod"`
}

func gitEnvironmentDifferences(layers map[string]gitLayer) []GitEnvironmentDifference {
	preprod, prod := layers["preprod"], layers["prod"]
	union := maps.Clone(preprod)
	maps.Copy(union, prod)
	out := []GitEnvironmentDifference{}
	for _, key := range slices.Sorted(maps.Keys(union)) {
		if !bytes.Equal(preprod[key].Canonical, prod[key].Canonical) {
			out = append(out, GitEnvironmentDifference{Kind: union[key].Resource.Kind, Key: key, Preprod: preprod[key].Canonical, Prod: prod[key].Canonical})
		}
	}
	return out
}

// DecodeGitPlanRequest recognises only the closed request for a plan from the
// saved connection and returns the keys whose existing resources it adopts. It
// names no repository or environment, so a caller cannot plan another
// environment's overlay for this installation.
func DecodeGitPlanRequest(raw []byte) ([]string, bool) {
	if !boundsAvailable() || uint64(len(raw)) > fleetBounds.RootBytes {
		return nil, false
	}
	parsed, err := parseJSON(raw)
	if err != nil {
		return nil, false
	}
	fields, err := object(parsed, []string{"source"}, "adopt")
	if err != nil || fields["source"] != "connection" {
		return nil, false
	}
	value, present := fields["adopt"]
	if !present {
		return nil, true
	}
	list, ok := value.([]any)
	if !ok || len(list) == 0 || uint64(len(list)) > fleetBounds.ResourceFiles {
		return nil, false
	}
	keys := make([]string, 0, len(list))
	for _, item := range list {
		key, ok := item.(string)
		if !ok || !validKey(key) || slices.Contains(keys, key) {
			return nil, false
		}
		keys = append(keys, key)
	}
	return keys, true
}

// PlanGitConnection renders the saved environment at one commit and plans its
// device groups, ADE definitions and assignments against live state. adopt names the keys
// whose existing group or assignment the plan binds. It changes no configuration
// and grants no ownership. It records the plan as the latest comparison, which is
// what the console may then apply.
func (service *Service) PlanGitConnection(ctx context.Context, session *auth.Session, transport http.RoundTripper, adopt []string) (GitPlan, error) {
	connection, err := service.settings.GitConnection(ctx)
	if err != nil {
		return GitPlan{}, failure("unavailable")
	}
	if connection.Repository == "" || connection.Environment == "" {
		return GitPlan{}, GitReferenceRefusal{cause: "Save the configuration repository and environment in Settings > Features first."}
	}
	planned, err := service.planConnection(ctx, session, connection, transport, adopt)
	if err != nil {
		return GitPlan{}, err
	}
	if err := service.requireDefaultWriter(ctx, session, planned.Plan); err != nil {
		return GitPlan{}, err
	}
	if err := service.recordGitComparison(ctx, connection, planned); err != nil {
		return GitPlan{}, err
	}
	return planned, nil
}

type planIssuerKey struct{}

// WithPlanIssuer names the person who issued the credential a plan is asked
// for with, when no session says so.
func WithPlanIssuer(ctx context.Context, user uuid.UUID) context.Context {
	return context.WithValue(ctx, planIssuerKey{}, user)
}

// requireDefaultWriter refuses a plan that only an Owner may apply, for anybody
// else, so that the plan says so before an apply does: it changes a platform
// default, or takes back a setting or default an Owner has suspended. It fails
// closed when nobody is named.
func (service *Service) requireDefaultWriter(ctx context.Context, session *auth.Session, plan Plan) error {
	entries, keys := []PlanEntry{}, []string{}
	for _, entry := range plan.Entries {
		if (entry.Kind == gitPlatformDefault || entry.Kind == gitSetting) && entry.Action != "unmanaged" {
			entries, keys = append(entries, entry), append(keys, entry.Key)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	if actor, delegated := auth.AdmittedAgent(ctx); delegated {
		session = &actor
	}
	issuer, _ := ctx.Value(planIssuerKey{}).(uuid.UUID)
	if session != nil {
		id, err := canonicalid.Read(session.UserID)
		if err != nil {
			return ErrForbidden
		}
		issuer = id
	}
	return service.read(ctx, session, authz.FleetConfigPlan, func(ctx context.Context, q Queryer) error {
		rows, err := q.Query(ctx, `SELECT resource_key FROM fleet_config_resource_ownership WHERE state='suspended' AND resource_key=ANY($1::text[])`, keys)
		if err != nil {
			return failure("unavailable")
		}
		suspended, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return failure("unavailable")
		}
		var refusal error
		for _, entry := range entries {
			held := slices.Contains(suspended, entry.Key)
			if !held && (entry.Kind != gitPlatformDefault || entry.Action == "noop") {
				continue
			}
			resource, err := resourceFromBytes(entry.After)
			if err != nil {
				return failure("unavailable")
			}
			refusal = ownerRefusal(resource, held)
			break
		}
		if refusal == nil {
			return nil
		}
		tx, ok := q.(transactionQueryer)
		if !ok || issuer == uuid.Nil {
			return ErrForbidden
		}
		principal, err := auth.ResolveActiveUserPrincipal(ctx, tx.tx, issuer, auth.LockNone)
		if err != nil {
			return refusal
		}
		decision, err := auth.Decide(ctx, tx.tx, auth.Actor{Principal: principal}, auth.CapabilityOperation("fleetconfig.git-plan.ade", adeprofile.WriteCapability))
		if err != nil || decision.Result != auth.Permit {
			return refusal
		}
		return nil
	})
}

func (service *Service) planConnection(ctx context.Context, session *auth.Session, connection runtimesettings.GitConnection, transport http.RoundTripper, adopt []string) (GitPlan, error) {
	source := GitSource{Repository: connection.Repository, Ref: connection.Ref, Environment: connection.Environment}
	token := ""
	if service.gitCredential != nil {
		var err error
		if token, err = service.gitCredential.Token(ctx); err != nil {
			return GitPlan{}, gitSourceError{cause: GitRefreshTokenUnavailable}
		}
	}
	commit, layers, err := source.fetchFiles(ctx, transport, token, connectionGitFiles, service.limits)
	if err != nil {
		return GitPlan{}, err
	}
	result := GitPlan{GitSource: source, EnvironmentDifferences: gitEnvironmentDifferences(layers)}
	err = service.read(ctx, session, authz.FleetConfigPlan, func(ctx context.Context, q Queryer) error {
		layer := layers[source.Environment]
		waiting, err := deferPlatformDefaults(ctx, q, layer)
		if err != nil {
			return err
		}
		if len(waiting) > 0 {
			layer = maps.Clone(layer)
			for _, note := range waiting {
				delete(layer, note.Key)
			}
		}
		refs, err := layer.resolveAdoptions(ctx, q, adopt)
		if err != nil {
			return err
		}
		// Name a group to adopt before anything that refers to it is resolved.
		if err := refuseTakenGroupNames(ctx, q, layer, adopt); err != nil {
			return err
		}
		if refs, err = layer.resolveSoftwareAdoptions(ctx, q, adopt, refs); err != nil {
			return err
		}
		bundle, plan, err := service.planGitLayer(ctx, q, layer, commit, refs)
		if err != nil {
			var refusal Error
			if len(refs) > 0 && errors.As(err, &refusal) && refusal.Code == "unrepresentable-resource" {
				return GitReferenceRefusal{cause: "A group in this plan has a rule here that Git cannot hold. Change that rule here, or do not adopt the group."}
			}
			return err
		}
		deferred, err := deferADEDefinitions(ctx, q, plan)
		if err != nil {
			return err
		}
		if len(deferred) > 0 {
			layer = maps.Clone(layer)
			for _, definition := range deferred {
				delete(layer, definition.Key)
			}
			if bundle, plan, err = service.planGitLayer(ctx, q, layer, commit, refs); err != nil {
				return err
			}
		}
		unpublished, err := unpublishedADEDefinitions(ctx, q, plan)
		if err != nil {
			return err
		}
		result.ADEDefinitions = slices.Concat(deferred, unpublished, waiting)
		if result.AssignmentEffects, err = softwareEffects(ctx, q, plan, refs); err != nil {
			return err
		}
		result.Bundle, result.Plan = bundle.transport(), plan
		return nil
	})
	if err != nil {
		return GitPlan{}, err
	}
	return result, nil
}

// resolveAdoptions finds the group or profile assignment each requested key
// adopts. The administrator chose the key. The name, or the group and profile,
// only locates it, and the plan then carries its identity, so a later rename or
// replacement cannot redirect the binding.
func (layer gitLayer) resolveAdoptions(ctx context.Context, q Queryer, keys []string) ([]AdoptRef, error) {
	refs := make([]AdoptRef, 0, len(keys))
	groups, names, dynamic := []string{}, []string{}, []bool{}
	assignments := []string{}
	for _, key := range keys {
		document, ok := layer[key]
		if !ok || document.Resource.DesiredState != "present" {
			return nil, GitReferenceRefusal{cause: "Key " + key + ": Git does not declare it for this environment, so nothing can be adopted."}
		}
		if document.Resource.Kind == gitSetting || document.Resource.Kind == gitPlatformDefault {
			return nil, GitReferenceRefusal{cause: "Key " + key + ": there is nothing to choose. Applying the plan takes it over."}
		}
		if document.Resource.Kind == gitADEDefinition {
			return nil, adeDefinitionRefusal(key, "an existing profile cannot be adopted. Applying the plan publishes this definition to Apple as a new profile")
		}
		if document.Resource.Kind == gitProfileAssignment {
			assignments = append(assignments, key)
			continue
		}
		if softwareKind(document.Resource.Kind) {
			continue // resolveSoftwareAdoptions runs once the groups are known.
		}
		name, err := entryName(document.Resource)
		if err != nil {
			return nil, err
		}
		groups, names, dynamic = append(groups, key), append(names, name), append(dynamic, document.Resource.Kind == gitDynamicGroup)
	}
	found, err := findAdoptableGroups(ctx, q, groups, names, dynamic)
	if err != nil {
		return nil, err
	}
	adopted := map[string]uuid.UUID{}
	for i, key := range groups {
		id, ok := found[key]
		if !ok {
			kind := "static"
			if dynamic[i] {
				kind = "dynamic"
			}
			return nil, GitReferenceRefusal{cause: "Group " + key + ": no " + kind + " group with this name is free to adopt. Prepare the plan again."}
		}
		adopted[key] = id
		refs = append(refs, AdoptRef{Key: key, From: importedKey(layer[key].Resource.Kind, id.String())})
	}
	for _, key := range assignments {
		ref, err := adoptAssignment(ctx, q, key, layer[key].Resource, adopted)
		if err != nil {
			return nil, err
		}
		refs = append(refs, ref)
	}
	return refs, nil
}

// findAdoptableGroups finds the unbound group of the same name and kind.
func findAdoptableGroups(ctx context.Context, q Queryer, keys, names []string, dynamic []bool) (map[string]uuid.UUID, error) {
	found := map[string]uuid.UUID{}
	if len(keys) == 0 {
		return found, nil
	}
	rows, err := q.Query(ctx, `SELECT desired.key,g.id FROM unnest($1::text[],$2::text[],$3::boolean[]) AS desired(key,name,dynamic)
JOIN device_groups g ON lower(g.name)=lower(desired.name) AND desired.dynamic=EXISTS (SELECT 1 FROM device_group_rules r WHERE r.group_id=g.id)
WHERE NOT EXISTS (SELECT 1 FROM fleet_config_resource_keys k WHERE k.resource_key=desired.key OR (k.resource_class='group' AND k.resource_id=g.id))`, keys, names, dynamic)
	if err != nil {
		return nil, failure("unavailable")
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var id uuid.UUID
		if rows.Scan(&key, &id) != nil {
			return nil, failure("unavailable")
		}
		found[key] = id
	}
	if rows.Err() != nil {
		return nil, failure("unavailable")
	}
	return found, nil
}

// refuseTakenGroupNames reports a name collision while the plan is reviewed.
// Group names are unique and keys are never matched by name, so apply would
// otherwise refuse the whole plan with a bare conflict. When every collision is
// with an unbound group of the same kind, the refusal offers those groups for adoption.
func refuseTakenGroupNames(ctx context.Context, q Queryer, layer gitLayer, adopted []string) error {
	keys, names, dynamic := []string{}, []string{}, []bool{}
	for key, document := range layer {
		resource := document.Resource
		if resource.Kind != gitDynamicGroup && resource.Kind != staticGroup || resource.DesiredState != "present" || slices.Contains(adopted, key) {
			continue
		}
		name, err := entryName(resource)
		if err != nil {
			return err
		}
		keys, names, dynamic = append(keys, key), append(names, name), append(dynamic, resource.Kind == gitDynamicGroup)
	}
	if len(keys) == 0 {
		return nil
	}
	rows, err := q.Query(ctx, `SELECT desired.key,g.name,(k.resource_key IS NULL AND NOT EXISTS (SELECT 1 FROM fleet_config_resource_keys used WHERE used.resource_key=desired.key) AND desired.dynamic=EXISTS (SELECT 1 FROM device_group_rules r WHERE r.group_id=g.id))
FROM unnest($1::text[],$2::text[],$3::boolean[]) AS desired(key,name,dynamic)
JOIN device_groups g ON lower(g.name)=lower(desired.name)
LEFT JOIN fleet_config_resource_keys k ON k.resource_class='group' AND k.resource_id=g.id
WHERE k.resource_key IS DISTINCT FROM desired.key ORDER BY desired.key`, keys, names, dynamic)
	if err != nil {
		return failure("unavailable")
	}
	defer rows.Close()
	adoptable, blocked := []AdoptableGroup{}, ""
	for rows.Next() {
		var group AdoptableGroup
		var free bool
		if rows.Scan(&group.Key, &group.Name, &free) != nil {
			return failure("unavailable")
		}
		if free {
			adoptable = append(adoptable, group)
		} else if blocked == "" {
			blocked = group.Key
		}
	}
	if rows.Err() != nil {
		return failure("unavailable")
	}
	switch {
	case blocked != "":
		return GitReferenceRefusal{cause: "Group " + blocked + ": another group here already has this name. Rename or delete it, or choose another name in Git."}
	case len(adoptable) > 0:
		return GitReferenceRefusal{cause: "Group " + adoptable[0].Key + ": another group here already has this name. Adopt it, rename or delete it, or choose another name in Git.", adoptable: adoptable}
	default:
		return nil
	}
}
