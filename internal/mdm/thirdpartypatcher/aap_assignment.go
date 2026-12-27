package thirdpartypatcher

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// AssignmentChange replaces only the exact assignment seen by the caller.
// An omitted expectedId means the scope must currently be unassigned.
type AssignmentChange struct {
	TargetKind        string                    `json:"targetKind"`
	TargetID          string                    `json:"targetId"`
	ExpectedID        string                    `json:"expectedId,omitempty"`
	Effect            string                    `json:"effect"`
	PublicationPolicy string                    `json:"publicationPolicy,omitempty"`
	Review            *AppAutoPatchPreviewInput `json:"review,omitempty"`
	ContentSHA256     string                    `json:"contentSha256,omitempty"`
}

// reviewedTitle deliberately excludes all presentation and roster data.
type reviewedTitle struct {
	AppAutoPatchSelection
	TargetBundleIdentifier string  `json:"targetBundleIdentifier"`
	PublisherTeamID        string  `json:"publisherTeamId"`
	Install                Install `json:"install"`
}

func reviewBindings(titles []AppAutoPatchTitle) []reviewedTitle {
	out := make([]reviewedTitle, len(titles))
	for i, t := range titles {
		out[i] = reviewedTitle{AppAutoPatchSelection{t.ItemID, t.PatcherLabel}, t.TargetBundleIdentifier, t.PublisherTeamID, t.Install}
	}
	// Overlapping assignments compare the stored array as well as its digest.
	// Keep the order of old planning-only selections when replaying them.
	if slices.ContainsFunc(titles, refersToReviewedTitle) {
		slices.SortFunc(out, func(a, b reviewedTitle) int { return strings.Compare(a.ItemID, b.ItemID) })
	}
	return out
}

// Re-read the live bindings in the caller's transaction, both on approval and
// on resolution. Never use the older profile catalogue as a publication.
func (s *Service) currentReview(ctx context.Context, tx pgx.Tx, input AppAutoPatchPreviewInput) (AppAutoPatchPreview, error) {
	pin := aaprelease.Pinned()
	if input.GroupID != nil || input.IgnoreExternalDrives == nil {
		return AppAutoPatchPreview{}, ErrInvalid
	}
	if input.Release != AppAutoPatchPreviewRelease || input.Release != pin.Version+"-"+pin.Build {
		return AppAutoPatchPreview{}, ErrPreviewChanged
	}
	var titles []AppAutoPatchTitle
	if len(input.Titles) > 0 {
		var err error
		titles, err = s.previewCatalogueTitles(ctx, tx, input.Titles, pin)
		if err != nil {
			return AppAutoPatchPreview{}, err
		}
	}
	return s.renderReview(input, titles, nil)
}

func assignmentAuthority(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time) error {
	extra := []authz.Capability{ReadCapability, authz.DeviceGroupsRead, authz.FleetRead}
	if session.AgentGrant != nil {
		err := auth.RequireAgentGrant(ctx, tx, session, PublishCapability, true, extra...)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	for _, capability := range append(extra, PublishCapability) {
		if err := authorise(ctx, tx, session, now, capability); err != nil {
			return err
		}
	}
	return nil
}

// ChangeAssignment records consent, exclusion or withdrawal. The row itself
// records both actors. Neither replacing nor withdrawing a scope releases a
// title claim or changes a device.
func (s *Service) ChangeAssignment(ctx context.Context, session auth.Session, in AssignmentChange) (string, error) {
	if !s.ready(ctx) {
		return "", ErrUnavailable
	}
	user, sid, err := auth.OperationIdentity(session)
	if err != nil || session.ReadGrant != nil {
		return "", ErrForbidden
	}
	sessionID := uuid.NullUUID{UUID: sid, Valid: sid != uuid.Nil}
	var result string
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := assignmentAuthority(ctx, tx, session, now); err != nil {
			return err
		}
		// Follow the authoring lock order: recheck the actor first, then
		// serialise replacements including the empty-to-assigned transition.
		if err := lockProfile(ctx, tx); err != nil {
			return err
		}
		now, err = store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		target, err := canonicalid.Read(in.TargetID)
		if err != nil || (in.TargetKind != "group" && in.TargetKind != "enrolment") {
			return ErrInvalid
		}
		if in.Effect != "include" && (in.Review != nil || in.ContentSHA256 != "" || in.PublicationPolicy != "") {
			return ErrInvalid
		}
		var current string
		err = tx.QueryRow(ctx, `SELECT id::text FROM third_party_patcher_rollout_assignments WHERE withdrawn_at IS NULL AND target_kind=$1 AND coalesce(group_id,enrolment_id)=$2`, in.TargetKind, target).Scan(&current)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if current != in.ExpectedID || (current == "" && in.Effect == "withdraw") {
			return ErrConflict
		}
		if current != "" {
			tag, err := tx.Exec(ctx, `UPDATE third_party_patcher_rollout_assignments SET withdrawn_at=$2,withdrawn_by_user_id=$3,withdrawn_by_session_id=$4,withdrawn_by_agent_use_id=$5 WHERE id=$1 AND withdrawn_at IS NULL`, current, now, user, sessionID, session.AgentUseID())
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrConflict
			}
			if err := requestRolloutStop(ctx, tx, current, now); err != nil {
				return err
			}
			if in.Effect == "withdraw" {
				result = current
				return nil
			}
		}
		var group, enrolment *uuid.UUID
		if in.TargetKind == "group" {
			group = &target
			if _, err := s.appAutoPatchPreviewScope(ctx, tx, target, now); err != nil {
				return err
			}
		} else {
			enrolment = &target
			var active bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
 WHERE e.id=$1 AND d.platform='macos' AND e.enabled AND NOT e.checked_out AND e.enrolment_type='device' AND e.user_channel_id IS NULL
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id))`, target).Scan(&active); err != nil {
				return err
			}
			if !active {
				return ErrNotFound
			}
		}
		result = uuid.NewString()
		switch in.Effect {
		case "exclude":
			_, err = tx.Exec(ctx, `INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,group_id,enrolment_id,effect,publication_policy,created_at,created_by_user_id,created_by_session_id,created_by_agent_use_id)
 VALUES ($1,$2,$3,$4,'exclude',NULL,$5,$6,$7,$8)`, result, in.TargetKind, group, enrolment, now, user, sessionID, session.AgentUseID())
			return err
		case "include":
			if in.PublicationPolicy == "" {
				in.PublicationPolicy = "fixed"
			}
			if in.Review == nil || in.ContentSHA256 == "" || (in.PublicationPolicy != "fixed" && in.PublicationPolicy != "follow-published") {
				return ErrInvalid
			}
			p, err := s.currentReview(ctx, tx, *in.Review)
			if err != nil {
				return err
			}
			if p.ContentSHA256 != in.ContentSHA256 {
				return ErrPreviewChanged
			}
			// Consent names the exact approved package that holds the reviewed
			// files, so a later approval cannot change what this Mac is sent.
			// Without one the assignment records consent only.
			var labels []byte
			var definitions *uuid.UUID
			if p.definitions != nil {
				digest := sha256.Sum256([]byte(p.definitions.binding()))
				labels = digest[:]
				if definitions, err = approvedDefinitions(ctx, tx, *p.definitions); err != nil {
					return err
				}
			}
			_, err = tx.Exec(ctx, `INSERT INTO third_party_patcher_rollout_assignments(id,target_kind,group_id,enrolment_id,effect,publication_policy,created_at,created_by_user_id,created_by_session_id,created_by_agent_use_id,
 reviewed_release,reviewed_installer_sha256,reviewed_preferences_sha256,reviewed_content_sha256,ignore_external_drives,reviewed_titles,reviewed_labels_sha256,definition_revision_id,ignore_all_sha256,reviewed_title_preferences_sha256)
 VALUES ($1,$2,$3,$4,'include',$5,$6,$7,$8,$9,$10,decode($11,'hex'),decode($12,'hex'),decode($13,'hex'),$14,$15,$16,$17::uuid,CASE WHEN $17::uuid IS NOT NULL THEN decode($12,'hex') END,CASE WHEN $17::uuid IS NOT NULL THEN decode($18,'hex') END)`, result, in.TargetKind, group, enrolment, in.PublicationPolicy, now, user, sessionID, session.AgentUseID(), p.Release, p.InstallerSHA256, p.Preferences.SHA256, p.ContentSHA256, p.IgnoreExternalDrives, reviewBindings(p.Titles), labels, definitions, p.TitlePreferencesSHA256)
			if err != nil {
				return err
			}
			published := false
			if labels != nil {
				if published, err = s.publishLockedReview(ctx, tx, result, p); err != nil {
					return err
				}
			}
			// The settings are kept with the publication, found again by the digest
			// of its preferences. Consent without one could not be replayed, and a
			// publication without definitions is never sent.
			if (!published || definitions == nil) && p.Settings != (AppAutoPatchSettings{}) {
				message := "Select the reviewed title, and approve its definitions package and the App Auto-Patch installer, before you assign changed deferral, deadline or notification settings."
				if labels != nil && !published {
					why, err := installerMismatch(ctx, tx)
					if err != nil {
						return err
					}
					message += " " + why
				}
				return &IssuesError{Issues: []Issue{{Code: "packages-not-approved", Severity: SeverityInvalid, Field: "settings", Message: message}}}
			}
			return nil
		default:
			return ErrInvalid
		}
	})
	if err != nil {
		return "", known(err)
	}
	return result, nil
}
