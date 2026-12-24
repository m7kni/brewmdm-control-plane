package fleetconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

type gitObject struct {
	SHA string `json:"sha"`
}

const gitJSON = "application/vnd.github+json"

func (api gitHubAPI) branch(ctx context.Context, ref string) (commit, tree string, err error) {
	raw, err := api.get(ctx, "/branches/"+url.PathEscape(ref), gitJSON)
	var b struct {
		Name   string
		Commit struct {
			SHA    string
			Commit struct{ Tree gitObject }
		}
	}
	if err != nil || json.Unmarshal(raw, &b) != nil || b.Name != ref || !validSourceRevision(b.Commit.SHA) || !validSourceRevision(b.Commit.Commit.Tree.SHA) {
		return "", "", proposalHostError(err, "GitHub could not read the saved branch. Check the repository, branch and read token.")
	}
	return b.Commit.SHA, b.Commit.Commit.Tree.SHA, nil
}

func proposalHostError(err error, reason string) error {
	var source gitSourceError
	if errors.As(err, &source) && source.cause == GitRefreshRateLimited {
		reason = "GitHub has reached its request limit. Try again later."
	}
	return GitReferenceRefusal{cause: reason}
}

func (api gitHubAPI) create(ctx context.Context, path string, input, output any, reason string) error {
	raw, err := json.Marshal(input)
	if err != nil {
		return invalid()
	}
	result, err := api.call(ctx, http.MethodPost, path, gitJSON, bytes.NewReader(raw), http.StatusCreated)
	if err != nil || json.Unmarshal(result, output) != nil {
		return proposalHostError(err, reason)
	}
	return nil
}

// Build immutable objects first. The only ref operation creates a new branch.
// The commit has exactly one parent, the snapshot the editor reviewed.
func (api gitHubAPI) publish(ctx context.Context, draft proposalSnapshot, branch, author, path string, content []byte) (int64, error) {
	const writeRefused = "GitHub refused the commit. Check the proposal token has write access to repository contents."
	var tree, commit gitObject
	change := map[string]string{"path": path, "mode": "100644", "type": "blob", "content": string(content)}
	if err := api.create(ctx, "/git/trees", map[string]any{"base_tree": draft.tree, "tree": []any{change}}, &tree, writeRefused); err != nil {
		return 0, err
	}
	if !validSourceRevision(tree.SHA) {
		return 0, failure("unavailable")
	}
	identity := map[string]string{"name": author, "email": "brewmdm@noreply.invalid"}
	label := "dynamic group"
	switch draft.binding.file.kind {
	case gitPackageAssignment:
		label = "package assignment"
	case gitAppStoreAssignment:
		label = "App Store assignment"
	}
	title := "Edit " + label + " " + draft.binding.key
	if err := api.create(ctx, "/git/commits", map[string]any{"tree": tree.SHA, "parents": []string{draft.Commit}, "message": title, "author": identity, "committer": identity}, &commit, writeRefused); err != nil {
		return 0, err
	}
	if !validSourceRevision(commit.SHA) {
		return 0, failure("unavailable")
	}
	// Avoid publishing an obsolete draft if the branch moved during the write.
	head, _, err := draft.read.branch(ctx, draft.Ref)
	if err != nil {
		return 0, err
	}
	if head != draft.Commit || branch == draft.Ref {
		return 0, ErrProposalChanged
	}
	ref := "refs/heads/" + branch
	var created struct {
		Ref    string
		Object gitObject
	}
	if err := api.create(ctx, "/git/refs", map[string]string{"ref": ref, "sha": commit.SHA}, &created, "GitHub refused the new branch. Check branch rules and the proposal token."); err != nil {
		return 0, err
	}
	if created.Ref != ref || created.Object.SHA != commit.SHA {
		return 0, failure("unavailable")
	}
	var pull struct{ Number int64 }
	if err := api.create(ctx, "/pulls", map[string]string{"head": branch, "base": draft.Ref, "title": title}, &pull, "GitHub did not confirm the pull request. Check the proposal token and branch "+branch+" on GitHub before trying again."); err != nil {
		return 0, err
	}
	if pull.Number < 1 {
		return 0, failure("unavailable")
	}
	return pull.Number, nil
}

// replaceGitResource keeps every other array element byte-for-byte, including
// the original order and whitespace. An override appends the complete resource.
func replaceGitResource(raw []byte, key string, canonical []byte) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if !transportDelimiter(decoder, '[') {
		return nil, invalid()
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, canonical, "  ", "  ") != nil {
		return nil, invalid()
	}
	count := 0
	for decoder.More() {
		var element json.RawMessage
		if decoder.Decode(&element) != nil {
			return nil, invalid()
		}
		var identity struct{ Key string }
		if json.Unmarshal(element, &identity) != nil {
			return nil, invalid()
		}
		if identity.Key == key {
			end := int(decoder.InputOffset())
			return bytes.Join([][]byte{raw[:end-len(element)], pretty.Bytes(), raw[end:]}, nil), nil
		}
		count++
	}
	prefix := strings.TrimRight(string(raw[:decoder.InputOffset()]), " \n\t\r")
	if count > 0 {
		prefix += ","
	}
	return []byte(prefix + "\n  " + pretty.String() + "\n]\n"), nil
}
