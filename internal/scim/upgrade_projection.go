package scim

import (
	"slices"

	"github.com/google/uuid"
)

// Split reason codes explain why a directory mapping cannot preserve every
// member's current effective scope without first splitting the directory group.
const (
	SplitReasonUnrestrictedMember = "unrestricted-member-conflict"
	SplitReasonDivergentScopes    = "divergent-member-scopes"
)

// RoleRank returns the directory mapping precedence order: Admin (1),
// Operator (2), Auditor (3). Lower values win when a person matches several
// mapped directory groups.
func RoleRank(role ProvisionedRole) int {
	switch role {
	case RoleAdmin:
		return 1
	case RoleOperator:
		return 2
	case RoleAuditor:
		return 3
	default:
		return 99
	}
}

// MappingKey identifies one directory group mapping within a connection.
type MappingKey struct {
	ConnectionID    uuid.UUID
	ExternalGroupID string
}

// CompareMappingKey orders MappingKeys deterministically.
func CompareMappingKey(a, b MappingKey) int {
	if cmp := slices.Compare(a.ConnectionID[:], b.ConnectionID[:]); cmp != 0 {
		return cmp
	}
	switch {
	case a.ExternalGroupID < b.ExternalGroupID:
		return -1
	case a.ExternalGroupID > b.ExternalGroupID:
		return 1
	default:
		return 0
	}
}

// DirectoryGroupMatch is one mapped directory group matched by a person or
// configured on a connection.
type DirectoryGroupMatch struct {
	Key  MappingKey
	Role ProvisionedRole
}

// MappingScope is a planned scope for a directory group mapping.
// Limited=false means fleet-wide; Limited=true with an empty slice means zero devices.
type MappingScope struct {
	Limited  bool
	GroupIDs []uuid.UUID
}

// Normalise returns a canonical copy with sorted distinct group IDs (nil for fleet-wide).
func (scope MappingScope) Normalise() MappingScope {
	if !scope.Limited {
		return MappingScope{Limited: false}
	}
	ids := slices.Clone(scope.GroupIDs)
	slices.SortFunc(ids, compareUUID)
	ids = slices.Compact(ids)
	if ids == nil {
		ids = []uuid.UUID{}
	}
	return MappingScope{Limited: true, GroupIDs: ids}
}

// Equal reports whether two scopes admit the same devices.
func (scope MappingScope) Equal(other MappingScope) bool {
	a, b := scope.Normalise(), other.Normalise()
	if a.Limited != b.Limited {
		return false
	}
	if !a.Limited {
		return true
	}
	return slices.Equal(a.GroupIDs, b.GroupIDs)
}

// ProjectWinningMappings applies Admin > Operator > Auditor precedence and
// returns the winning role and all equal-precedence mappings.
func ProjectWinningMappings(matches []DirectoryGroupMatch) (ProvisionedRole, []DirectoryGroupMatch) {
	if len(matches) == 0 {
		return "", nil
	}
	bestRank := 99
	var bestRole ProvisionedRole
	for _, match := range matches {
		if rank := RoleRank(match.Role); rank < bestRank {
			bestRank = rank
			bestRole = match.Role
		}
	}
	if bestRank == 99 {
		return "", nil
	}
	winners := make([]DirectoryGroupMatch, 0, len(matches))
	for _, match := range matches {
		if RoleRank(match.Role) == bestRank {
			winners = append(winners, match)
		}
	}
	slices.SortFunc(winners, func(a, b DirectoryGroupMatch) int {
		return CompareMappingKey(a.Key, b.Key)
	})
	return bestRole, winners
}

// DirectoryMemberScopeInput holds one person's current role, source, scope and
// matching directory mappings for pure release-A upgrade evaluation.
type DirectoryMemberScopeInput struct {
	UserID      uuid.UUID
	CurrentRole *string
	RoleSource  *string
	Limited     bool
	GroupIDs    []uuid.UUID
	Matches     []DirectoryGroupMatch
}

// MemberScopeResult describes one person's evaluated directory projection.
type MemberScopeResult struct {
	UserID         uuid.UUID
	WinningRole    ProvisionedRole
	WinningKeys    []MappingKey
	ProtectedOwner bool
	MissingWinner  bool
	CurrentScope   MappingScope
	ProjectedScope MappingScope
	Equal          bool
}

// MappingAssessment describes whether a directory mapping needs a scope
// decision in release A, its suggested scope, and any conflicts that require
// splitting the directory group first.
type MappingAssessment struct {
	Key                  MappingKey
	Role                 ProvisionedRole
	NeedsDecision        bool
	SuggestedScope       MappingScope
	MustSplit            bool
	SplitReasons         []string
	ConflictingMemberIDs []uuid.UUID
	ProtectedOwnerIDs    []uuid.UUID
}

// DirectoryScopeEvaluation is the complete pure assessment of all directory
// mappings and their members against release B's conversion equality check.
type DirectoryScopeEvaluation struct {
	Members                 map[uuid.UUID]MemberScopeResult
	Mappings                map[MappingKey]MappingAssessment
	UnequalMemberIDs        []uuid.UUID
	MissingWinnerIDs        []uuid.UUID
	ProtectedOwnerMemberIDs []uuid.UUID
	MissingDecisionKeys     []MappingKey
	LimitedAdminMappingKeys []MappingKey
}

// EvaluateDirectoryScopes projects Admin > Operator > Auditor precedence,
// equal-role scope unions, split requirements and exact per-member scope
// equality for a set of configured mappings and members.
//
// If proposed is nil, each mapping's maximal satisfiable scope is evaluated
// (fleet-wide when unaffected). If proposed is non-nil, the caller's submitted
// mapping scopes are evaluated (with unsubmitted unaffected mappings defaulting
// to fleet-wide, and missing required mappings reported in MissingDecisionKeys).
func EvaluateDirectoryScopes(
	mappings []DirectoryGroupMatch,
	members []DirectoryMemberScopeInput,
	proposed map[MappingKey]MappingScope,
) DirectoryScopeEvaluation {
	eval := DirectoryScopeEvaluation{
		Members:  make(map[uuid.UUID]MemberScopeResult, len(members)),
		Mappings: make(map[MappingKey]MappingAssessment, len(mappings)),
	}
	mappingRoles := make(map[MappingKey]ProvisionedRole, len(mappings))
	for _, mapping := range mappings {
		mappingRoles[mapping.Key] = mapping.Role
		eval.Mappings[mapping.Key] = MappingAssessment{
			Key:            mapping.Key,
			Role:           mapping.Role,
			SuggestedScope: MappingScope{Limited: false},
		}
	}

	// Track per-mapping winning SCIM members and protected Owners.
	limitedWinnersByMapping := make(map[MappingKey][]DirectoryMemberScopeInput)
	unrestrictedWinnersByMapping := make(map[MappingKey][]DirectoryMemberScopeInput)
	protectedOwnersByMapping := make(map[MappingKey][]uuid.UUID)

	for _, member := range members {
		protected := protectedSCIMRole(member.CurrentRole)
		if protected {
			eval.ProtectedOwnerMemberIDs = append(eval.ProtectedOwnerMemberIDs, member.UserID)
			for _, match := range member.Matches {
				protectedOwnersByMapping[match.Key] = append(protectedOwnersByMapping[match.Key], member.UserID)
			}
		}
		winRole, winners := ProjectWinningMappings(member.Matches)
		winKeys := make([]MappingKey, 0, len(winners))
		for _, winner := range winners {
			winKeys = append(winKeys, winner.Key)
		}
		isSCIM := member.RoleSource != nil && *member.RoleSource == "scim"
		currentScope := MappingScope{Limited: member.Limited, GroupIDs: member.GroupIDs}.Normalise()
		missingWinner := false
		if isSCIM && member.CurrentRole != nil {
			if winRole == "" || string(winRole) != *member.CurrentRole {
				missingWinner = true
				eval.MissingWinnerIDs = append(eval.MissingWinnerIDs, member.UserID)
			} else {
				for _, key := range winKeys {
					if member.Limited {
						limitedWinnersByMapping[key] = append(limitedWinnersByMapping[key], member)
					} else {
						unrestrictedWinnersByMapping[key] = append(unrestrictedWinnersByMapping[key], member)
					}
				}
			}
		}
		eval.Members[member.UserID] = MemberScopeResult{
			UserID:         member.UserID,
			WinningRole:    winRole,
			WinningKeys:    winKeys,
			ProtectedOwner: protected,
			MissingWinner:  missingWinner,
			CurrentScope:   currentScope,
			ProjectedScope: currentScope,
			Equal:          true,
		}
	}

	// Compute maximal satisfiable scope per mapping:
	// Any mapping with at least one limited winning SCIM member MUST be limited
	// to a subset of every such member's current group set (their intersection).
	// Unaffected mappings default to fleet-wide.
	maximal := make(map[MappingKey]MappingScope, len(mappings))
	for _, mapping := range mappings {
		assessment := eval.Mappings[mapping.Key]
		assessment.ProtectedOwnerIDs = sortedUniqueUUIDs(protectedOwnersByMapping[mapping.Key])
		limitedMembers := limitedWinnersByMapping[mapping.Key]
		if len(limitedMembers) > 0 {
			assessment.NeedsDecision = true
			if RoleRank(mapping.Role) == 1 {
				// An Admin mapping can never be limited in release B.
				maximal[mapping.Key] = MappingScope{Limited: false}
				assessment.SuggestedScope = MappingScope{Limited: false}
			} else {
				intersection := intersectMemberGroups(limitedMembers)
				scope := MappingScope{Limited: true, GroupIDs: intersection}.Normalise()
				maximal[mapping.Key] = scope
				assessment.SuggestedScope = scope
			}
		} else {
			maximal[mapping.Key] = MappingScope{Limited: false}
			assessment.SuggestedScope = MappingScope{Limited: false}
		}
		eval.Mappings[mapping.Key] = assessment
	}

	// Detect structural split requirements using the maximal satisfiable scopes.
	// A valid mapping plan exists if and only if the maximal assignment reproduces
	// every SCIM member's exact scope.
	splitReasons := make(map[MappingKey]map[string]bool)
	conflictMembers := make(map[MappingKey][]uuid.UUID)
	addConflict := func(key MappingKey, reason string, ids ...uuid.UUID) {
		if splitReasons[key] == nil {
			splitReasons[key] = map[string]bool{}
		}
		splitReasons[key][reason] = true
		conflictMembers[key] = append(conflictMembers[key], ids...)
	}

	for _, member := range members {
		res := eval.Members[member.UserID]
		isSCIM := member.RoleSource != nil && *member.RoleSource == "scim"
		if !isSCIM || member.CurrentRole == nil || res.MissingWinner {
			continue
		}
		if !member.Limited {
			// Unrestricted member must keep at least one fleet-wide winning mapping.
			hasFleet := false
			for _, key := range res.WinningKeys {
				if !maximal[key].Limited {
					hasFleet = true
					break
				}
			}
			if !hasFleet {
				for _, key := range res.WinningKeys {
					ids := []uuid.UUID{member.UserID}
					for _, lm := range limitedWinnersByMapping[key] {
						ids = append(ids, lm.UserID)
					}
					addConflict(key, SplitReasonUnrestrictedMember, ids...)
				}
			}
			continue
		}
		// Limited member: skip admin mappings (handled by the limited-admin blocker).
		if RoleRank(res.WinningRole) == 1 {
			continue
		}
		projected := combineWinningScopes(res.WinningKeys, maximal)
		if !projected.Equal(res.CurrentScope) {
			for _, key := range res.WinningKeys {
				ids := []uuid.UUID{member.UserID}
				for _, lm := range limitedWinnersByMapping[key] {
					ids = append(ids, lm.UserID)
				}
				addConflict(key, SplitReasonDivergentScopes, ids...)
			}
		}
	}

	for key, assessment := range eval.Mappings {
		if reasons := splitReasons[key]; len(reasons) > 0 {
			assessment.MustSplit = true
			for reason := range reasons {
				assessment.SplitReasons = append(assessment.SplitReasons, reason)
			}
			slices.Sort(assessment.SplitReasons)
			assessment.ConflictingMemberIDs = sortedUniqueUUIDs(conflictMembers[key])
		}
		eval.Mappings[key] = assessment
	}

	// Build effective scope map to evaluate equality against.
	effective := make(map[MappingKey]MappingScope, len(mappings))
	for _, mapping := range mappings {
		if proposed == nil {
			effective[mapping.Key] = maximal[mapping.Key]
			continue
		}
		if chosen, ok := proposed[mapping.Key]; ok {
			norm := chosen.Normalise()
			if norm.Limited && RoleRank(mapping.Role) == 1 {
				eval.LimitedAdminMappingKeys = append(eval.LimitedAdminMappingKeys, mapping.Key)
			}
			effective[mapping.Key] = norm
		} else {
			if eval.Mappings[mapping.Key].NeedsDecision {
				eval.MissingDecisionKeys = append(eval.MissingDecisionKeys, mapping.Key)
			}
			effective[mapping.Key] = MappingScope{Limited: false}
		}
	}

	// Evaluate every SCIM member's projected scope under effective.
	for _, member := range members {
		res := eval.Members[member.UserID]
		isSCIM := member.RoleSource != nil && *member.RoleSource == "scim"
		if !isSCIM || member.CurrentRole == nil || res.MissingWinner {
			continue
		}
		projected := combineWinningScopes(res.WinningKeys, effective)
		res.ProjectedScope = projected
		res.Equal = projected.Equal(res.CurrentScope)
		if !res.Equal {
			eval.UnequalMemberIDs = append(eval.UnequalMemberIDs, member.UserID)
		}
		eval.Members[member.UserID] = res
	}

	eval.UnequalMemberIDs = sortedUniqueUUIDs(eval.UnequalMemberIDs)
	eval.MissingWinnerIDs = sortedUniqueUUIDs(eval.MissingWinnerIDs)
	eval.ProtectedOwnerMemberIDs = sortedUniqueUUIDs(eval.ProtectedOwnerMemberIDs)
	slices.SortFunc(eval.MissingDecisionKeys, CompareMappingKey)
	slices.SortFunc(eval.LimitedAdminMappingKeys, CompareMappingKey)
	return eval
}

func combineWinningScopes(keys []MappingKey, scopes map[MappingKey]MappingScope) MappingScope {
	if len(keys) == 0 {
		return MappingScope{Limited: false}
	}
	var union []uuid.UUID
	for _, key := range keys {
		scope := scopes[key]
		if !scope.Limited {
			return MappingScope{Limited: false}
		}
		union = append(union, scope.GroupIDs...)
	}
	return MappingScope{Limited: true, GroupIDs: union}.Normalise()
}

func intersectMemberGroups(members []DirectoryMemberScopeInput) []uuid.UUID {
	if len(members) == 0 {
		return []uuid.UUID{}
	}
	current := MappingScope{Limited: true, GroupIDs: members[0].GroupIDs}.Normalise().GroupIDs
	for _, member := range members[1:] {
		other := make(map[uuid.UUID]struct{}, len(member.GroupIDs))
		for _, id := range member.GroupIDs {
			other[id] = struct{}{}
		}
		next := make([]uuid.UUID, 0, len(current))
		for _, id := range current {
			if _, ok := other[id]; ok {
				next = append(next, id)
			}
		}
		current = next
	}
	return current
}

func sortedUniqueUUIDs(values []uuid.UUID) []uuid.UUID {
	if len(values) == 0 {
		return nil
	}
	out := slices.Clone(values)
	slices.SortFunc(out, compareUUID)
	return slices.Compact(out)
}

func compareUUID(a, b uuid.UUID) int {
	return slices.Compare(a[:], b[:])
}
