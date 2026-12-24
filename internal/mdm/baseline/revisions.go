package baseline

import (
	_ "embed"
	"fmt"
	"strings"
)

// publishedRevisionsLock is the append-only record of every published
// revision's content digest, one "<revision> <digest>" line each, oldest
// first. It is kept apart from the manifest builders so a manifest edit
// cannot re-pin its own digest in the same place; a changed row is a new
// revision appended here, and an existing line is never edited or removed.
//
//go:embed published_revisions.lock
var publishedRevisionsLock string

// PublishedRevision is one pinned revision.
type PublishedRevision struct {
	Revision string `json:"revision"`
	Digest   string `json:"digest"`
}

// parsePublishedRevisions reads the lock strictly: well-formed lines, unique
// revisions in strictly increasing order.
func parsePublishedRevisions(lock string) ([]PublishedRevision, error) {
	var revisions []PublishedRevision
	for number, line := range strings.Split(strings.TrimSuffix(lock, "\n"), "\n") {
		revision, digest, ok := strings.Cut(line, " ")
		if !ok || !revisionPattern.MatchString(revision) || !digestPattern.MatchString(digest) {
			return nil, fmt.Errorf("published revisions line %d is malformed", number+1)
		}
		if len(revisions) > 0 && compareRevision(revisions[len(revisions)-1].Revision, revision) >= 0 {
			return nil, fmt.Errorf("published revisions line %d is out of order", number+1)
		}
		revisions = append(revisions, PublishedRevision{Revision: revision, Digest: digest})
	}
	return revisions, nil
}

func publishedDigest(revision string) (string, bool) {
	revisions, err := parsePublishedRevisions(publishedRevisionsLock)
	if err != nil {
		return "", false
	}
	for _, published := range revisions {
		if published.Revision == revision {
			return published.Digest, true
		}
	}
	return "", false
}

func compareRevision(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := range pa {
		if len(pa[i]) != len(pb[i]) {
			return len(pa[i]) - len(pb[i])
		}
		if c := strings.Compare(pa[i], pb[i]); c != 0 {
			return c
		}
	}
	return 0
}
