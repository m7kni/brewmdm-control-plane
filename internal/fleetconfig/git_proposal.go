package fleetconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ErrProposalChanged requires the editor to review the current definition.
var ErrProposalChanged = errors.New("the Git proposal changed")

// GitDraft is the winning Git definition, which can be ahead of the installation.
type GitDraft struct {
	GitSource
	Commit   string          `json:"commit"`
	Revision string          `json:"revision"`
	Shared   bool            `json:"shared"`
	Spec     json.RawMessage `json:"spec"`
}

// GitEdit names a layer, never a repository, file, author or branch.
type GitEdit struct {
	Revision string          `json:"revision"`
	Target   string          `json:"target"`
	Spec     json.RawMessage `json:"spec"`
}

// GitPullRequest links only to the saved repository.
type GitPullRequest struct {
	URL             string `json:"url"`
	AuditIncomplete bool   `json:"auditIncomplete,omitempty"`
}

type proposalBinding struct {
	runtimesettings.GitConnection
	file                   gitFile
	slot                   boundSoftware
	key                    string
	version, tokenRevision int64
}

type proposalSnapshot struct {
	GitDraft
	binding proposalBinding
	read    gitHubAPI
	tree    string
	files   map[string][]byte
}

func (s *Service) proposalBinding(ctx context.Context, tx pgx.Tx, id uuid.UUID, kind string) (proposalBinding, error) {
	var out proposalBinding
	var err error
	out.GitConnection, err = s.settings.GitConnectionTx(ctx, tx)
	if err != nil {
		return out, failure("unavailable")
	}
	if out.Repository == "" || out.Environment == "" {
		return out, GitReferenceRefusal{cause: "Save the configuration repository and environment in Settings > Features first."}
	}
	if kind != gitDynamicGroup && !softwareKind(kind) {
		return out, invalid()
	}
	for _, file := range connectionGitFiles {
		if file.kind == kind {
			out.file = file
			break
		}
	}
	owner, err := codeownership.ReadTx(ctx, tx, resourceClass(kind), id, nil)
	if err != nil {
		return out, failure("unavailable")
	}
	if owner == nil || owner.State != "code-owned" || !portableGitKey(owner.ResourceKey) {
		return out, GitReferenceRefusal{cause: "Only a resource managed in Git can be proposed."}
	}
	if kind == gitDynamicGroup {
		var dynamic bool
		if tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_group_rules WHERE group_id=$1)`, id).Scan(&dynamic) != nil {
			return out, failure("unavailable")
		}
		if !dynamic {
			return out, GitReferenceRefusal{cause: "Only a dynamic group managed in Git can be proposed."}
		}
	} else {
		rows, err := readBoundSoftware(ctx, transactionQueryer{tx: tx}, kind, []uuid.UUID{id})
		if err != nil {
			return out, err
		}
		row, ok := rows[id]
		if !ok || row.withdrawn {
			return out, GitReferenceRefusal{cause: "This assignment is no longer active."}
		}
		var key string
		if err := tx.QueryRow(ctx, `SELECT resource_key FROM fleet_config_resource_keys WHERE resource_class='group' AND resource_id=$1`, row.group).Scan(&key); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return out, GitReferenceRefusal{cause: "The assigned group has no Git key."}
			}
			return out, failure("unavailable")
		}
		row.pkg.GroupKey, row.app.GroupKey = key, key
		out.slot = row
	}
	out.tokenRevision, err = runtimesettings.GitProposalRevisionTx(ctx, tx)
	if err != nil {
		return out, failure("unavailable")
	}
	if out.tokenRevision == 0 {
		return out, GitReferenceRefusal{cause: "This resource is read-only. Save a proposal token in Settings > Features to open pull requests."}
	}
	out.key, out.version = owner.ResourceKey, owner.Version
	return out, nil
}

func (f gitFile) proposalPath(target string) string {
	if target == "base" {
		return "base/" + f.name
	}
	return "environments/" + target + "/" + f.name
}

func (s *Service) proposalSnapshot(ctx context.Context, session auth.Session, id uuid.UUID, kind string, transport http.RoundTripper) (proposalSnapshot, error) {
	var d proposalSnapshot
	err := s.read(ctx, &session, authz.FleetConfigApply, func(ctx context.Context, q Queryer) error {
		var err error
		d.binding, err = s.proposalBinding(ctx, q.Tx(), id, kind)
		return err
	})
	if err != nil {
		return d, err
	}
	if s.gitCredential == nil {
		return d, failure("unavailable")
	}
	token, err := s.gitCredential.Token(ctx)
	if err != nil {
		return d, GitReferenceRefusal{cause: "The repository read token could not be opened."}
	}
	b := d.binding
	d.GitSource = GitSource{Repository: b.Repository, Ref: b.Ref, Environment: b.Environment}
	if !d.valid() {
		return d, invalid()
	}
	d.read = newGitHubAPI(transport, d.Repository, token)
	d.Commit, d.tree, err = d.read.branch(ctx, d.Ref)
	if err != nil {
		return d, err
	}
	d.files = map[string][]byte{}
	var current Document
	for _, target := range []string{"base", d.Environment} {
		path := b.file.proposalPath(target)
		raw, err := d.read.get(ctx, "/contents/"+path+"?ref="+d.Commit, "application/vnd.github.raw+json")
		if b.file.optional && errors.Is(err, errGitFileMissing) {
			raw, err = []byte("[]"), nil
		}
		if err != nil {
			return d, proposalHostError(err, "GitHub could not read "+path+". Check the file and repository read token.")
		}
		layer, err := readGitFile(raw, path, kind, s.limits)
		if err != nil {
			return d, GitReferenceRefusal{cause: "Correct the definitions in " + path + " before proposing a change."}
		}
		d.files[target] = raw
		if doc, ok := layer[b.key]; ok {
			current = doc
			d.Shared = target == "base"
		}
	}
	if current.Resource.DesiredState != "present" {
		return d, GitReferenceRefusal{cause: "This resource is missing or marked for deletion in Git."}
	}
	if softwareKind(kind) {
		if same, err := b.slot.sameSlot(current.Resource); err != nil || !same {
			return d, GitReferenceRefusal{cause: "This assignment in Git names a different group or item."}
		}
	}
	d.Spec = current.Resource.Spec
	// Bind the edit to this installation's choice of repository and layer,
	// even when two branches or environments share a commit.
	d.Revision = hashHex(fmt.Appendf(nil, "%s:%s:%s:%s:%s:%s:%s:%d:%d:%d", kind, id, d.Repository, d.Ref, d.Environment, d.Commit, b.key, b.version, b.tokenRevision, b.slot.revision))
	return d, nil
}

// ReadGitDraft reads the saved branch using only the repository read token.
func (s *Service) ReadGitDraft(ctx context.Context, session auth.Session, id uuid.UUID, kind string, transport http.RoundTripper) (GitDraft, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(fleetBounds.DomainReadTimeoutSeconds)*time.Second) // #nosec G115 -- bounded by the limits authority.
	defer cancel()
	d, err := s.proposalSnapshot(ctx, session, id, kind, transport)
	if err != nil {
		return GitDraft{}, err
	}
	return d.GitDraft, nil
}

// A rename may preserve a local condition already present in the effective
// definition. Never include its value or a custom attribute ID in a refusal.
func checkProposalRule(before, after groups.Rule) error {
	original := before.Predicates()
	for _, p := range after.Predicates() {
		var label string
		switch p.Fact {
		case "serial_number", "device_name", "asset_tag":
			return GitReferenceRefusal{cause: "Remove device identifiers from the rule before proposing it."}
		case "device_group":
			label = "Device group"
		case "external_group":
			label = "Directory group"
		case "assigned_directory_group":
			label = "Assigned user's directory group"
		case "migration_wave":
			label = "Migration wave"
		case "custodian":
			label = "Custodian"
		default:
			if strings.HasPrefix(p.Fact, "ddm.device.identifier.") {
				return GitReferenceRefusal{cause: "Remove device identifiers from the rule before proposing it."}
			}
			if strings.HasPrefix(p.Fact, groups.CustomAttributeFactPrefix) {
				label = "Custom attribute"
			}
		}
		if label != "" && !slices.Contains(original, p) {
			return GitReferenceRefusal{cause: "The “" + label + "” condition is local to this installation. Remove it or keep it exactly as it is in Git."}
		}
	}
	return nil
}

func (d proposalSnapshot) edit(edit GitEdit, limits Limits) ([]byte, error) {
	if edit.Revision != d.Revision {
		return nil, ErrProposalChanged
	}
	if edit.Target != d.Environment && (!d.Shared || edit.Target != "base") {
		return nil, invalid()
	}
	r, canonical, err := CanonicalizeResource(Resource{APIVersion: APIVersion, Kind: d.binding.file.kind, Key: d.binding.key, DesiredState: "present", Spec: edit.Spec}, limits)
	if softwareKind(d.binding.file.kind) {
		if err != nil {
			return nil, GitReferenceRefusal{cause: "Check the assignment policy. Only portable settings are accepted."}
		}
		if same, err := d.binding.slot.sameSlot(r); err != nil || !same {
			return nil, GitReferenceRefusal{cause: "Keep the same group and item for this assignment."}
		}
	} else {
		var spec dynamicSpec
		if err != nil || decodeSpec(r, &spec) != nil {
			return nil, GitReferenceRefusal{cause: "Check the group name, description and rule."}
		}
		var previous dynamicSpec
		if json.Unmarshal(d.Spec, &previous) != nil {
			return nil, invalid()
		}
		if err := checkProposalRule(previous.Rule, spec.Rule); err != nil {
			return nil, err
		}
	}
	if bytes.Equal(r.Spec, d.Spec) {
		return nil, GitReferenceRefusal{cause: "Make a change first."}
	}
	raw, err := replaceGitResource(d.files[edit.Target], r.Key, canonical)
	if err != nil || uint64(len(raw)) > fleetBounds.ResourceBytes {
		return nil, invalid()
	}
	if _, err := readGitFile(raw, d.binding.file.proposalPath(edit.Target), d.binding.file.kind, limits); err != nil {
		return nil, err
	}
	return raw, nil
}

// A proposed pin or prerequisite must name a real catalogue entry. In
// particular, never publish free text from the installer identifier field.
// Keep existing references from a branch that is ahead of this installation.
func (d proposalSnapshot) checkPackageReferences(ctx context.Context, tx pgx.Tx, edit GitEdit) error {
	var before, after gitPackageSpec
	if json.Unmarshal(d.Spec, &before) != nil || json.Unmarshal(edit.Spec, &after) != nil {
		return invalid()
	}
	if before.ContentDigest == after.ContentDigest && before.PrerequisiteInstallerIdentifier == after.PrerequisiteInstallerIdentifier {
		return nil
	}
	// Resolve only the changed references against the local catalogue. The
	// original edit still supplies the complete document published to Git.
	if before.ContentDigest == after.ContentDigest {
		after.VersionPolicy = pkgcatalogue.PolicyFollowApproved
		after.ContentDigest = ""
	}
	if before.PrerequisiteInstallerIdentifier == after.PrerequisiteInstallerIdentifier {
		after.PrerequisiteInstallerIdentifier = ""
	}
	var target softwareTarget
	if _, err := target.resolvePackage(ctx, transactionQueryer{tx: tx}, d.binding.key, after); err != nil {
		var refusal GitReferenceRefusal
		if errors.As(err, &refusal) {
			return GitReferenceRefusal{cause: "Choose an approved revision and an available prerequisite from the package catalogue."}
		}
		return err
	}
	if target.targetID != d.binding.slot.target {
		return ErrProposalChanged
	}
	return nil
}

// ProposeGitChange can only publish a new branch. No apply or resource
// writer is involved. displayName comes from the authenticated browser view.
func (s *Service) ProposeGitChange(ctx context.Context, session auth.Session, id uuid.UUID, kind string, edit GitEdit, displayName string, transport http.RoundTripper) (GitPullRequest, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(fleetBounds.DomainReadTimeoutSeconds)*time.Second) // #nosec G115 -- bounded by the limits authority.
	defer cancel()
	var result GitPullRequest
	d, err := s.proposalSnapshot(ctx, session, id, kind, transport)
	if err != nil {
		return result, err
	}
	content, err := d.edit(edit, s.limits)
	if err != nil {
		return result, err
	}
	token, err := s.gitCredential.ProposalToken(ctx, d.Repository)
	if err != nil || token == "" {
		return result, GitReferenceRefusal{cause: "Save a proposal token for this repository in Settings > Features."}
	}
	proposal := uuid.New()
	user, _, err := auth.OperationIdentity(session)
	if err != nil || session.ReadGrant != nil {
		return result, ErrForbidden
	}
	record := func(ctx context.Context, number int64) error {
		return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if number == 0 {
				var err error
				displayName, err = s.authorizeProposal(ctx, tx, session, id, d.binding, displayName)
				if err != nil {
					return err
				}
				if kind == gitPackageAssignment {
					if err := d.checkPackageReferences(ctx, tx, edit); err != nil {
						return err
					}
				}
			}
			entry, err := audit.NewGitProposal(user, id, proposal, kind, d.Commit, edit.Target, number)
			if err != nil {
				return err
			}
			if session.AgentGrant != nil {
				ctx = audit.WithAgentUse(ctx, session.AgentGrant.UseID)
			}
			return audit.NewPostgresAppender().Append(ctx, tx, entry)
		})
	}
	if err := record(ctx, 0); err != nil {
		return result, err
	}
	writer := newGitHubAPI(transport, d.Repository, token)
	number, err := writer.publish(ctx, d, "brewmdm/proposal-"+proposal.String(), displayName, d.binding.file.proposalPath(edit.Target), content)
	if err != nil {
		return result, err
	}
	result.URL = fmt.Sprintf("https://github.com/%s/pull/%d", d.Repository, number)
	// The pull request exists. A disconnected browser must not suppress its
	// audit entry, and an audit outage must not invite a duplicate submission.
	auditCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Duration(fleetBounds.DomainReadTimeoutSeconds)*time.Second) // #nosec G115 -- bounded by the limits authority.
	defer stop()
	result.AuditIncomplete = record(auditCtx, number) != nil
	return result, nil
}

func (s *Service) authorizeProposal(ctx context.Context, tx pgx.Tx, session auth.Session, id uuid.UUID, expected proposalBinding, displayName string) (string, error) {
	user, sid, err := auth.OperationIdentity(session)
	if err != nil || session.ReadGrant != nil {
		return "", ErrForbidden
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return "", failure("unavailable")
	}
	if session.AgentGrant != nil {
		err = auth.RequireAgentGrant(ctx, tx, session, authz.FleetConfigApply, true)
	} else {
		err = auth.RequireFleetAdministrativeCapability(ctx, tx, user, sid, now, false, authz.FleetConfigApply)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return "", ErrForbidden
	}
	if err != nil {
		return "", failure("unavailable")
	}
	binding, err := s.proposalBinding(ctx, tx, id, expected.file.kind)
	if err != nil {
		return "", err
	}
	if binding != expected {
		return "", ErrProposalChanged
	}
	if displayName == "" || session.AgentGrant != nil {
		if tx.QueryRow(ctx, `SELECT coalesce(display_name,'') FROM users WHERE id=$1`, user).Scan(&displayName) != nil {
			return "", failure("unavailable")
		}
	}
	displayName = strings.TrimSpace(displayName)
	if displayName == "" && session.AgentGrant != nil {
		// Keep the issuer and credential in the audit log, never in Git.
		displayName = "BrewMDM agent"
	}
	if displayName == "" || strings.ContainsAny(displayName, "@<>") || strings.ContainsFunc(displayName, unicode.IsControl) {
		return "", GitReferenceRefusal{cause: "Set a display name without an email address before proposing a change."}
	}

	return displayName, nil
}
