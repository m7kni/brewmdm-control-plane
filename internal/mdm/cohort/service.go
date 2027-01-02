package cohort

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type Service struct {
	pool             *pgxpool.Pool
	limits           adminapi.CohortLimits
	profileValidator *profiles.Validator
	materializer     *Materializer
	readAhead        int // Targets per capture statement; tests vary it.
	// Tests inject deterministic source movements at process edges. Production
	// constructors never set these hooks; they cannot replace the evaluator.
	beforeFence       func(context.Context, pgx.Tx) error
	materialiseError  func(error)
	afterTargetLocked func(context.Context, pgx.Tx) error
}

func NewService(pool *pgxpool.Pool) (*Service, error) {
	limits, err := adminapi.CohortLimitsV1()
	if err != nil || pool == nil {
		return nil, ErrUnavailable
	}
	validator, err := profiles.NewValidator(nativeBound(limits.RequestBytes))
	if err != nil {
		return nil, err
	}
	return &Service{pool: pool, limits: limits, profileValidator: validator, readAhead: captureReadAhead}, nil
}
func (s *Service) operationContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, secondsBound(s.limits.OperationTimeoutSeconds))
}
func (s *Service) timeouts(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT set_config('lock_timeout',$1,true),set_config('statement_timeout',$2,true)`, strconv.FormatUint(s.limits.LockTimeoutMilliseconds, 10)+"ms", strconv.FormatUint(s.limits.OperationTimeoutSeconds, 10)+"s")
	return err
}
func (s *Service) Preview(ctx context.Context, session auth.Session, request Request) (Preview, error) {
	return s.preview(ctx, session, request, nil)
}

func (s *Service) preview(ctx context.Context, session auth.Session, request Request, rollout *rolloutApproval) (Preview, error) {
	if err := validateRequest(request, s.limits); err != nil {
		return Preview{}, err
	}
	actor, sid, err := writerIDs(session)
	var stagedID any
	if rollout != nil && rollout.scheduled {
		actor, sid, err, stagedID = rollout.actor, uuid.Nil, nil, rollout.id
	}
	if err != nil {
		return Preview{}, err
	}
	request.Workloads = append([]Proposal(nil), request.Workloads...)
	for i := range request.Workloads {
		p := &request.Workloads[i]
		p.Roles = append([]string{}, p.Roles...)
		p.IncludeGroups = append([]string{}, p.IncludeGroups...)
		p.ExcludeGroups = append([]string{}, p.ExcludeGroups...)
		sort.Strings(p.Roles)
		sort.Strings(p.IncludeGroups)
		sort.Strings(p.ExcludeGroups)
		exceptions := map[string]bool{}
		for id, value := range p.Exceptions {
			exceptions[id] = value
		}
		p.Exceptions = exceptions
	}

	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	sort.Slice(request.Workloads, func(i, j int) bool { return request.Workloads[i].ID < request.Workloads[j].ID })
	var result Preview
	err = retainedSnapshot(ctx, s.pool, func(tx pgx.Tx) error {
		if err = s.timeouts(ctx, tx); err != nil {
			return err
		}
		if rollout != nil {
			if _, err := s.lockRolloutPublisher(ctx, tx, session, actor, sid, rollout); err != nil {
				return err
			}
		} else if session.AgentGrant != nil {
			// A delegated preview is a write (it stores a receipt): the grant
			// is rechecked for operations.create, not read.
			if _, err := requireAgentWriter(ctx, tx, session); err != nil {
				return err
			}
		} else if err := s.readAuthority(ctx, tx, session); err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err = verifySourceRegistry(ctx, tx); err != nil {
			return err
		}
		var snapshot string
		if err = tx.QueryRow(ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
			return err
		}
		captured, err := s.capture(ctx, tx, request, now)
		if err != nil {
			return err
		}
		encoded := mustJSON(captured)
		if uint64(len(encoded)) > s.limits.ResponseBytes {
			return ErrInvalid
		}
		digest := sha256.Sum256(encoded)
		expires := now.Add(secondsBound(s.limits.PreviewTTLSeconds))
		if !captured.ValidUntil.IsZero() && captured.ValidUntil.Before(expires) {
			expires = captured.ValidUntil
		}
		for _, d := range captured.Devices {
			for _, source := range d.Facts {
				for _, boundary := range []time.Time{source.CollectedAt, source.AcceptedAt, source.CollectedAt.Add(secondsBound(s.limits.FactsMaxAgeSeconds))} {
					if boundary.After(now) && boundary.Before(expires) {
						expires = boundary
					}
				}
			}
		}
		// Time-dependent group predicates are re-evaluated against the original
		// transcript at publication; changed target/reason transcripts refuse.
		result = Preview{ID: uuid.NewString(), AsOf: now, ExpiresAt: expires, Total: len(captured.Decisions), Counts: countDecisions(captured.Decisions)}
		if rollout == nil && len(captured.Bodies) == 1 {
			source := captured.Bodies[0]
			if (source.Proposal.Kind == ProfileWorkload || source.Proposal.Kind == DeclarationWorkload) && s.rolloutReadAuthority(ctx, tx, session) == nil {
				result.SourceRevisionID = source.DeclarationRevisionID
				if source.Proposal.Kind == ProfileWorkload {
					result.SourceRevisionID = source.Proposal.SourceID
				}
			}
		}
		result.Publishable = result.Counts.Unknown == 0 && result.Counts.Conflicting == 0
		result.DeadlineExtensions = captured.DeadlineExtensions
		if len(result.DeadlineExtensions) > 0 {
			result.DeadlineMutationFingerprint = DeadlinePublicationFingerprint(result.ID, digest[:], "")
		}
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_cohort_previews(id,actor_user_id,session_id,agent_use_id,request,source_digest,decisions,created_at,expires_at,source_snapshot,staged_rollout_id)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::pg_snapshot,$11)`, result.ID, actor, sessionColumn(sid), agentUseColumn(session), mustJSON(request), digest[:], encoded, now, expires, snapshot, stagedID); err != nil {
			return err
		}
		return auth.RecordAgentResource(ctx, tx, result.ID)
	})
	return result, err
}
func (s *Service) readAuthority(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if err = auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.OperationsRead); err != nil {
		return ErrForbidden
	}
	return nil
}
func (s *Service) PreviewPage(ctx context.Context, session auth.Session, id, cursor string) (Page, error) {
	if !canonicalid.Valid(id) || uint64(len(cursor)) > s.limits.CursorUTF8Bytes {
		return Page{}, ErrInvalid
	}
	// A refused cursor is reported after the authority and existence checks.
	start, startErr := s.previewStart(id, cursor)
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	var result Page
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.readAuthority(ctx, tx, session); err != nil {
			return err
		}
		// Only the page leaves PostgreSQL. The stored document also holds every
		// other decision and the evidence a publication compares. OFFSET 0 keeps
		// it to one read of that document.
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT preview.created_at,jsonb_array_length(stored.list),jsonb_path_query_array(stored.list,'$[$from to $to]',jsonb_build_object('from',$2::int,'to',$3::int))
 FROM mdm_cohort_previews preview
 CROSS JOIN LATERAL (SELECT COALESCE(NULLIF(preview.decisions->'decisions','null'::jsonb),'[]'::jsonb) AS list OFFSET 0) stored
 WHERE preview.id=$1`, id, start, start+nativeBound(s.limits.PageItems)-1).Scan(&result.AsOf, &result.Total, &raw); err != nil {
			return err
		}
		if startErr != nil || cursor != "" && start >= result.Total {
			return ErrInvalid
		}
		result.Items = []Decision{}
		if uint64(len(raw)) > s.limits.ResponseBytes || json.Unmarshal(raw, &result.Items) != nil {
			return ErrUnavailable
		}
		end := start + len(result.Items)
		result.Complete = end == result.Total
		if !result.Complete {
			result.NextCursor = base64.RawURLEncoding.EncodeToString([]byte(id + "/" + strconv.Itoa(end)))
		}
		return nil
	})
	return result, err
}

// previewStart reads the position a preview cursor names. A stored preview is at
// most ResponseBytes long, so no decision has a position beyond that.
func (s *Service) previewStart(id, cursor string) (int, error) {
	if cursor == "" {
		return 0, nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return 0, ErrInvalid
	}
	parts := strings.Split(string(decoded), "/")
	if len(parts) != 2 || parts[0] != id {
		return 0, ErrInvalid
	}
	start, err := strconv.Atoi(parts[1])
	if err != nil || start < 0 || start >= nativeBound(s.limits.ResponseBytes) {
		return 0, ErrInvalid
	}
	return start, nil
}

func (s *Service) Publish(ctx context.Context, session auth.Session, previewID, override string) (Publication, error) {
	return s.publish(ctx, session, previewID, override, nil)
}
func (s *Service) PublishAcknowledged(ctx context.Context, session auth.Session, previewID, override string, acks []updateenforcement.Acknowledgement) (Publication, error) {
	return s.publish(ctx, session, previewID, override, acks)
}
func (s *Service) publish(ctx context.Context, session auth.Session, previewID, override string, acks []updateenforcement.Acknowledgement, staged ...rolloutPublication) (Publication, error) {
	var rollout rolloutPublication
	if len(staged) != 0 {
		rollout = staged[0]
	}
	if err := updateenforcement.ValidateAcknowledgementInput(acks); err != nil {
		return Publication{}, ErrInvalid
	}
	if !canonicalid.Valid(previewID) || uint64(len(override)) > s.limits.ReasonUTF8Bytes || override != "" && strings.TrimSpace(override) == "" {
		return Publication{}, ErrInvalid
	}
	actor, sid, err := writerIDs(session)
	scheduled := rollout.advance != nil && rollout.advance.scheduled
	if scheduled {
		actor, sid, err = rollout.advance.actor, uuid.Nil, nil
	}
	if err != nil {
		return Publication{}, err
	}
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	// One parse memo spans this publish's captures and its continuity compare.
	ctx = withEnforcementParser(ctx)
	var result Publication
	err = withSourceLockRetry(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err = s.timeouts(ctx, tx); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))`, retentionKey); err != nil {
			return err
		}
		var now time.Time
		var err error
		if rollout.start != nil || rollout.advance != nil {
			now, err = s.lockRolloutPublisher(ctx, tx, session, actor, sid, rollout.advance)
		} else {
			now, err = beginPublicationWriter(ctx, tx, session, actor, sid)
		}
		if err != nil {
			return err
		}
		if override != "" {
			if _, err = requireOwnerOrAgent(ctx, tx, session, actor, sid); err != nil {
				return err
			}
		}
		if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.cohort-preview/"+previewID); err != nil {
			return err
		}
		var original captured
		var request Request
		var raw, requestRaw, digest []byte
		var snapshot string
		var expires, created time.Time
		var mintedBy uuid.UUID
		var stagedID *string
		if err = tx.QueryRow(ctx, `SELECT request,decisions,source_digest,source_snapshot::text,created_at,expires_at,actor_user_id,staged_rollout_id::text FROM mdm_cohort_previews WHERE id=$1`, previewID).Scan(&requestRaw, &raw, &digest, &snapshot, &created, &expires, &mintedBy, &stagedID); err != nil {
			return err
		}
		if mintedBy != actor || scheduled != (stagedID != nil) ||
			(stagedID != nil && *stagedID != rollout.advance.id) {
			return ErrForbidden
		}
		// A preview spent by a configuration withdrawal is that withdrawal's
		// token. It is never replayed as an accepted publication.
		var withdrawn bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_configuration_withdrawal_receipts WHERE preview_id=$1)`, previewID).Scan(&withdrawn); err != nil {
			return err
		}
		if withdrawn {
			return ErrConflict
		}
		var existing string
		err = tx.QueryRow(ctx, `SELECT id::text FROM mdm_cohort_publications WHERE preview_id=$1`, previewID).Scan(&existing)
		if err == nil {
			if len(acks) > 0 {
				return ErrConflict
			}
			result = Publication{ID: existing, PreviewID: previewID, Status: "accepted"}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if !now.Before(expires) || json.Unmarshal(raw, &original) != nil || json.Unmarshal(requestRaw, &request) != nil {
			return ErrConflict
		}
		var extra []authz.Capability
		for _, workload := range request.Workloads {
			if workload.Kind == AppWorkload {
				extra = []authz.Capability{authz.SoftwareManage}
				if session.AgentGrant != nil {
					err = auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true, extra...)
				} else {
					err = auth.RequireFleetSessionCapabilities(ctx, tx, actor, sid, now, false, authz.OperationsCreate, authz.SoftwareManage)
				}
				if err != nil {
					return ErrForbidden
				}
				break
			}
		}
		if err = requireComparablePreview(ctx, tx, previewID); err != nil {
			return err
		}
		counts := countDecisions(original.Decisions)
		if (counts.Unknown > 0 || counts.Conflicting > 0) && override == "" {
			if len(acks) == 0 {
				return ErrBlocked
			}
			for _, d := range original.Decisions {
				if d.Class == Unknown || d.Class == Conflicting && !deadlineOnlyHold(d) {
					return ErrBlocked
				}
			}
		}
		var ids []uuid.UUID
		for _, d := range original.Devices {
			if canonicalid.Valid(d.EnrolmentID) {
				ids = append(ids, uuid.MustParse(d.EnrolmentID))
			}
		}
		var advancing rolloutState
		if rollout.advance != nil {
			advancing, err = s.approveExpansionTx(ctx, tx, *rollout.advance, request, now, original)
			if err != nil {
				return err
			}
			if err = lockRolloutEvidence(ctx, tx, advancing, ids); err != nil {
				return err
			}
		} else if len(ids) > 0 {
			if _, err = mdm.LockTargetMutationSet(ctx, tx, ids); err != nil {
				return err
			}
		}
		for _, p := range request.Workloads {
			if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.cohort-workload/"+p.ID); err != nil {
				return err
			}
			if rollout.advance == nil {
				var reserved bool
				if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_configuration_rollouts WHERE (pilot_workload_id=$1 OR final_workload_id=$1) AND status IN ('monitoring','approval-needed'))`, p.ID).Scan(&reserved); err != nil {
					return err
				}
				if reserved {
					return ErrConflict
				}
			}
		}
		// Refuse a publication whose accepted state cannot fit the continuity read
		// before the per-target recapture and writes spend the operation budget.
		// An acknowledged publish changes which decisions apply, so it keeps the
		// post-write check alone.
		if len(acks) == 0 {
			retained, readErr := updateenforcement.Read(ctx, tx, ids)
			if readErr != nil {
				return deadlinePublicationError(readErr)
			}
			if err = updateenforcement.CheckReadBudget(projectPublishedDeadlineState(retained, original.Bodies, original.Decisions)); err != nil {
				return deadlinePublicationError(err)
			}
		}
		workloads := make([]uuid.UUID, 0, len(request.Workloads))
		for _, p := range request.Workloads {
			workloads = append(workloads, uuid.MustParse(p.ID))
		}
		// These locks hold until commit, so the heads read here are still the
		// effective ones when the decisions are written.
		heads, err := lockTargets(ctx, tx, workloads, ids)
		if err != nil {
			return err
		}
		current, err := s.capture(ctx, tx, request, created)
		if err != nil {
			return err
		}
		currentDigest := sha256.Sum256(mustJSON(current))
		if !bytes.Equal(currentDigest[:], digest) {
			return ErrConflict
		}
		now, err = store.DatabaseNow(ctx, tx)
		if err != nil || !now.Before(expires) {
			return ErrConflict
		}
		// Re-evaluate time-sensitive predicates with today's database time too;
		// do not silently publish the preview's now-expired membership verdicts.
		timed, err := s.capture(ctx, tx, request, now)
		if err != nil {
			return err
		}
		if !bytes.Equal(mustJSON(timed.Decisions), mustJSON(original.Decisions)) {
			return ErrConflict
		}
		deadlineFingerprint := DeadlinePublicationFingerprint(previewID, digest, override)
		if len(acks) > 0 {
			if err = updateenforcement.ValidateAcknowledgements(original.DeadlineExtensions, acks, deadlineFingerprint); err != nil {
				return deadlinePublicationError(err)
			}
			if err = updateenforcement.RequireAcknowledgingWriter(ctx, tx, session); err != nil {
				return deadlinePublicationError(err)
			}
			approvedContext := context.WithValue(ctx, deadlineAllowedKey{}, original.DeadlineExtensions)
			approved, captureErr := s.capture(approvedContext, tx, request, now)
			if captureErr != nil {
				return captureErr
			}
			approvedCounts := countDecisions(approved.Decisions)
			if approvedCounts.Unknown > 0 || approvedCounts.Conflicting > 0 {
				return ErrBlocked
			}
			original = approved
		}
		deadlineBefore, err := updateenforcement.Read(ctx, tx, ids)
		if err != nil {
			return deadlinePublicationError(err)
		}
		result = Publication{ID: uuid.NewString(), PreviewID: previewID, AcceptedAt: now, Status: "accepted", Total: len(original.Decisions), AsOf: now, Complete: true, ObservationUnknown: len(original.Decisions)}
		var reason any
		if override != "" {
			reason = override
		}
		if scheduled {
			if _, err = tx.Exec(ctx, `INSERT INTO mdm_cohort_publications(id,preview_id,actor_user_id,staged_rollout_id,published_at)VALUES($1,$2,$3,$4,$5)`,
				result.ID, previewID, actor, rollout.advance.id, now); err != nil {
				return err
			}
		} else if err = insertPublication(ctx, tx, session, actor, sid, result.ID, previewID, reason, now); err != nil {
			return err
		}
		if rollout.start != nil {
			if err = s.createRolloutTx(ctx, tx, *rollout.start, actor, sid, now, request, original, result.ID); err != nil {
				return err
			}
		}
		if rollout.advance != nil {
			failed, ready, err := s.rolloutEvidenceReady(ctx, tx, advancing)
			if err != nil {
				return err
			}
			if failed || !ready {
				return ErrBlocked
			}
			if err = verifyNewRolloutWorkloads(ctx, tx, []uuid.UUID{uuid.MustParse(request.Workloads[0].ID)}); err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `UPDATE mdm_configuration_rollouts SET status='expanded',final_publication_id=$2 WHERE id=$1`, advancing.ID, result.ID); err != nil {
				return err
			}
		}
		witnesses := []HeadWitness{}
		// Every lock is held until commit, so the targets are written in sets
		// once each decision is known.
		grants, moves, replaced := []targetHead{}, []headMove{}, []string{}
		decided := make([]decisionRow, 0, len(original.Decisions))
		for _, body := range original.Bodies {
			revisionID := uuid.NewString()
			revisionRow := map[string]any{"id": revisionID, "publication_id": result.ID, "workload_id": body.Proposal.ID, "kind": string(body.Proposal.Kind), "revision": body.Proposal.Revision, "body": body}
			rw, e := sourceWitnesses(ctx, tx, "mdm_cohort_desired_revisions", []witnessChange{{New: revisionRow}})
			if e != nil {
				return e
			}
			witnesses = append(witnesses, rw...)
			if _, err = tx.Exec(ctx, `INSERT INTO mdm_cohort_desired_revisions(id,publication_id,workload_id,kind,revision,body)VALUES($1,$2,$3,$4,$5,$6)`, revisionID, result.ID, body.Proposal.ID, string(body.Proposal.Kind), body.Proposal.Revision, mustJSON(body)); err != nil {
				return err
			}
			witness, err := writeHead(ctx, tx, body.Proposal.ID, revisionID, result.ID)
			if err != nil {
				return err
			}
			witnesses = append(witnesses, witness)
			for _, d := range original.Decisions {
				if d.WorkloadID != body.Proposal.ID {
					continue
				}
				// An override permits the known safe part of the publication. It does
				// not invent target facts or resolve a layer conflict: retain the prior
				// desired state and expose the held target explicitly in its receipt.
				if d.Class == Unknown || d.Class == Conflicting {
					d.DesiredRevision = d.PreviousRevision
					d.Reasons = append(d.Reasons, Reason{"owner-override-retains-prior", result.ID, d.PreviousRevision, "The audited override retains this target's prior desired state while its targeting evidence is unresolved."})
				}

				effective := heads[headKey{d.WorkloadID, d.EnrolmentID}]
				d.PreviousEffectiveRevisionID = ""
				d.PreviousAuthorityID = ""
				if effective != nil {
					d.PreviousEffectiveRevisionID = effective.Revision
					d.PreviousAuthorityID = effective.Authority
				}
				// A target that keeps its earlier library revision keeps its
				// current grant: no new grant, outbox item or head.
				if (d.Class == Included || d.Class == Excluded) && !libraryRevisionRetained(d) && canonicalid.Valid(d.EnrolmentID) && canonicalid.Valid(d.AuthenticationGeneration) {
					next := targetHead{Workload: d.WorkloadID, Enrolment: d.EnrolmentID, Revision: revisionID, Authority: uuid.NewString(), Generation: d.AuthenticationGeneration, Present: d.Class == Included}
					if effective != nil {
						next.Receipt = effective.Receipt
						replaced = append(replaced, effective.Authority)
					}
					grants = append(grants, next)
					moves = append(moves, headMove{old: effective, next: next})
					effective = &next
					result.Pending++
				}
				row := decisionRow{Publication: result.ID, Workload: d.WorkloadID, Device: d.DeviceID, Kind: d.Kind, Class: d.Class, Delta: d.Delta}
				if canonicalid.Valid(d.EnrolmentID) {
					row.Enrolment = &d.EnrolmentID
				}
				if canonicalid.Valid(d.AuthenticationGeneration) {
					row.Generation = &d.AuthenticationGeneration
				}
				if d.PreviousRevision != "" {
					row.Previous = &d.PreviousRevision
				}
				if d.DesiredRevision != "" {
					row.Desired = &d.DesiredRevision
				}
				if effective != nil {
					row.EffectiveRevision, row.Authority, row.AuthorityGeneration = &effective.Revision, &effective.Authority, &effective.Generation
					d.EffectiveRevisionID = effective.Revision
					d.AuthorityID = effective.Authority
					d.AuthorityGeneration = effective.Generation
				}
				row.Explanation = d
				decided = append(decided, row)
			}
		}
		written, err := insertGrants(ctx, tx, grants, now)
		if err != nil {
			return err
		}
		witnesses = append(witnesses, written...)
		if written, err = supersedeGrants(ctx, tx, replaced); err != nil {
			return err
		}
		witnesses = append(witnesses, written...)
		if written, err = writeTargets(ctx, tx, moves); err != nil {
			return err
		}
		witnesses = append(witnesses, written...)
		if err = insertDecisions(ctx, tx, decided); err != nil {
			return err
		}
		deadlineAfter, err := updateenforcement.Read(ctx, tx, ids)
		if err != nil {
			return deadlinePublicationError(err)
		}
		deadlinePlan, err := enforcementParser(ctx).Compare(deadlineBefore, deadlineAfter)
		if err != nil {
			return deadlinePublicationError(err)
		}
		if err = updateenforcement.Commit(ctx, tx, deadlinePlan, session, acks, deadlineFingerprint); err != nil {
			return deadlinePublicationError(err)
		}
		if err = auth.RecordAgentResource(ctx, tx, result.ID); err != nil {
			return err
		}
		result.Unchanged = result.Total - result.Pending
		if s.beforeFence != nil {
			if err = s.beforeFence(ctx, tx); err != nil {
				return err
			}
		}
		if err = finalFence(ctx, tx, snapshot, witnesses); err != nil {
			return err
		}
		if scheduled {
			return closingProvenance(ctx, tx, expires)
		}
		if session.AgentGrant != nil {
			return closeAgentPublicationWriter(ctx, tx, session, expires, extra...)
		}
		principal, err := closeBrowserPublicationWriter(ctx, tx, actor, sid, expires)
		if err != nil {
			return ErrForbidden
		}
		if len(extra) > 0 {
			fleetAllowed, err := auth.HasFleetCapability(ctx, tx, principal, authz.OperationsCreate, authz.SoftwareManage)
			if err != nil || !fleetAllowed {
				return ErrForbidden
			}
		}
		if override != "" && !principal.HasPreset(authz.AdministrativePresets(), authz.OperationsCreate) {
			return ErrForbidden
		}
		if len(acks) > 0 && !principal.HasPreset(authz.AdministrativePresets(), authz.OperationsCreate) {
			return ErrForbidden
		}
		return nil
	})
	if err != nil {
		return Publication{}, err
	}
	if scheduled {
		return result, nil
	}
	if session.AgentGrant != nil {
		read := *session.AgentGrant
		read.Capability = authz.OperationsRead
		session.AgentGrant = &read
	}
	return s.Publication(ctx, session, result.ID)
}
func writeHead(ctx context.Context, tx pgx.Tx, workload, revision, publication string) (HeadWitness, error) {
	var old []byte
	operation := "UPDATE"
	err := tx.QueryRow(ctx, `SELECT mdm_cohort_row_hash(to_jsonb(head)) FROM mdm_cohort_desired_heads head WHERE workload_id=$1 FOR UPDATE`, workload).Scan(&old)
	if errors.Is(err, pgx.ErrNoRows) {
		operation = "INSERT"
	} else if err != nil {
		return HeadWitness{}, err
	}
	var key, next []byte
	if err = tx.QueryRow(ctx, `SELECT mdm_cohort_key_hash(jsonb_build_object('workload_id',$1::uuid),ARRAY['workload_id']),mdm_cohort_row_hash(jsonb_build_object('workload_id',$1::uuid,'revision_id',$2::uuid,'publication_id',$3::uuid))`, workload, revision, publication).Scan(&key, &next); err != nil {
		return HeadWitness{}, err
	}
	witness := HeadWitness{Source: "mdm_cohort_desired_heads", Operation: operation, NewKey: byteText(key), NewRow: byteText(next), OldRow: byteText(old)}
	if old != nil {
		witness.OldKey = byteText(key)
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_cohort_desired_heads(workload_id,revision_id,publication_id)VALUES($1,$2,$3)ON CONFLICT(workload_id)DO UPDATE SET revision_id=EXCLUDED.revision_id,publication_id=EXCLUDED.publication_id`, workload, revision, publication)
	return witness, err
}
func (s *Service) Publication(ctx context.Context, session auth.Session, id string) (Publication, error) {
	if !canonicalid.Valid(id) {
		return Publication{}, ErrInvalid
	}
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	var result Publication
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.readAuthority(ctx, tx, session); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT p.id::text,p.preview_id::text,p.published_at,count(decision.device_id),count(o.id)FILTER(WHERE o.state='materialised' AND current_head.authority_outbox_id=o.id),count(o.id)FILTER(WHERE o.state='blocked' AND current_head.authority_outbox_id=o.id),count(decision.device_id)FILTER(WHERE o.state='superseded' OR current_head.authority_outbox_id<>o.id),count(o.id)FILTER(WHERE o.state='pending' AND current_head.authority_outbox_id=o.id),count(decision.device_id)FILTER(WHERE o.id IS NULL),count(o.id)FILTER(WHERE o.state='materialised' AND current_head.authority_outbox_id=o.id AND EXISTS(SELECT 1 FROM mdm_enrolment_device_facts projection WHERE projection.enrolment_id=o.enrolment_id AND projection.authentication_generation=o.authentication_generation AND projection.last_applied_report_id=o.observation_projection_id) AND o.observation_state IN ('present','absent') AND o.observation_at>=clock_timestamp()-($2::bigint*interval '1 second') AND o.observation_at<=clock_timestamp() AND EXISTS(SELECT 1 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) JOIN mdm_declaration_status_reports report ON report.id=o.observation_report_id AND report.enrolment_id=e.id AND report.authentication_generation=d.authentication_generation WHERE e.id=o.enrolment_id AND e.enabled AND NOT e.checked_out AND d.authentication_generation=o.authentication_generation)),count(o.id)FILTER(WHERE o.state='materialised' AND current_head.authority_outbox_id=o.id AND EXISTS(SELECT 1 FROM mdm_enrolment_device_facts projection WHERE projection.enrolment_id=o.enrolment_id AND projection.authentication_generation=o.authentication_generation AND projection.last_applied_report_id=o.observation_projection_id) AND ((o.desired_present AND o.observation_state='present') OR (NOT o.desired_present AND o.observation_state='absent')) AND o.observation_at>=clock_timestamp()-($2::bigint*interval '1 second') AND o.observation_at<=clock_timestamp() AND EXISTS(SELECT 1 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) JOIN mdm_declaration_status_reports report ON report.id=o.observation_report_id AND report.enrolment_id=e.id AND report.authentication_generation=d.authentication_generation WHERE e.id=o.enrolment_id AND e.enabled AND NOT e.checked_out AND d.authentication_generation=o.authentication_generation)),clock_timestamp(),count(o.id)FILTER(WHERE o.delivery_state='queued' AND o.state='materialised' AND current_head.authority_outbox_id=o.id AND current_enrolment.enabled AND NOT current_enrolment.checked_out AND current_device.authentication_generation=o.authentication_generation),count(o.id)FILTER(WHERE o.delivery_state='delivered' AND o.state='materialised' AND current_head.authority_outbox_id=o.id AND current_enrolment.enabled AND NOT current_enrolment.checked_out AND current_device.authentication_generation=o.authentication_generation),count(o.id)FILTER(WHERE o.delivery_state IN ('unknown','pending')),count(o.id)FILTER(WHERE o.delivery_state='failed' AND o.state='materialised' AND current_head.authority_outbox_id=o.id AND current_enrolment.enabled AND NOT current_enrolment.checked_out AND current_device.authentication_generation=o.authentication_generation),min(o.observation_checked_at) FROM mdm_cohort_publications p LEFT JOIN mdm_cohort_desired_revisions r ON r.publication_id=p.id LEFT JOIN mdm_cohort_publication_decisions decision ON decision.publication_id=p.id AND decision.workload_id=r.workload_id LEFT JOIN mdm_cohort_outbox o ON o.id=decision.authority_outbox_id LEFT JOIN mdm_cohort_target_heads current_head ON current_head.workload_id=decision.workload_id AND current_head.enrolment_id=decision.enrolment_id LEFT JOIN mdm_enrolments current_enrolment ON current_enrolment.id=o.enrolment_id LEFT JOIN mdm_devices current_device ON current_device.device_channel_id=current_enrolment.device_channel_id WHERE p.id=$1 GROUP BY p.id`, id, signedBound(s.limits.FactsMaxAgeSeconds)).Scan(&result.ID, &result.PreviewID, &result.AcceptedAt, &result.Total, &result.Materialised, &result.Blocked, &result.Superseded, &result.Pending, &result.Unchanged, &result.Observed, &result.Converged, &result.AsOf, &result.Queued, &result.Delivered, &result.DeliveryUnknown, &result.DeliveryFailed, &result.ReconciledAt)
		result.Status = "accepted"
		result.ObservationUnknown = result.Total - result.Observed
		result.DeliveryUnknown = result.Total - result.Queued - result.Delivered - result.DeliveryFailed
		result.Complete = true
		return err
	})
	return result, err
}
