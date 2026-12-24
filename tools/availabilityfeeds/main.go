// Command availabilityfeeds turns the two signed Homebrew API feeds into the statement files
// that availabilityindexgen reads.
//
//	availabilityfeeds -out DIR
//
// It downloads formula.jws.json and cask.jws.json, checks each signature against the key pinned
// in internal/homebrewapi, and writes DIR/formula.json, DIR/cask.json and DIR/source-as-of.
// Nothing else of a feed is kept. The signature proves who wrote a feed, not when: the feeds
// carry no date of their own, so source-as-of is the older Last-Modified of the two responses.
package main

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/availabilityindex"
	"github.com/m7kni/brewmdm-control-plane/internal/homebrewapi"
)

const (
	feedOrigin = "https://formulae.brew.sh/api/"
	// Each feed is about 35 MB today.
	maximumFeedBytes = 256 << 20
	// Upstream publishes several times a day, so an older copy is not the current feed.
	maximumFeedAge = 7 * 24 * time.Hour
)

func main() {
	out := flag.String("out", "", "directory for the statement files; it must exist")
	flag.Parse()
	key, err := homebrewapi.PinnedKey()
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		err = run(ctx, http.DefaultClient, feedOrigin, key, time.Now(), *out)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "availabilityfeeds:", err)
		os.Exit(1) //nolint:gocritic // The deferred cancel has nothing left to release.
	}
}

func run(ctx context.Context, client *http.Client, origin string, key *rsa.PublicKey, now time.Time, out string) error {
	if out == "" {
		return errors.New("-out is required")
	}
	var asOf time.Time
	feeds := []struct {
		name    string
		convert func([]byte) ([]availabilityindex.StatementEntry, error)
		encoded []byte
	}{
		{name: "formula", convert: formulaStatements},
		{name: "cask", convert: caskStatements},
	}
	for i, feed := range feeds {
		raw, modified, err := download(ctx, client, origin+feed.name+".jws.json")
		if err != nil {
			return fmt.Errorf("%s feed: %w. Check access to %s and retry the refresh", feed.name, err, feedOrigin)
		}
		if age := now.Sub(modified); age < 0 || age > maximumFeedAge {
			return fmt.Errorf("%s feed: last modified %s, which is not a current feed", feed.name, modified.Format(time.RFC3339))
		}
		payload, err := homebrewapi.VerifyDocument(raw, key)
		if err != nil {
			return fmt.Errorf("%s feed: %w", feed.name, err)
		}
		entries, err := feed.convert(payload)
		if err != nil {
			return fmt.Errorf("%s feed: %w", feed.name, err)
		}
		if len(entries) == 0 {
			return fmt.Errorf("%s feed: no packages", feed.name)
		}
		encoded, err := json.Marshal(availabilityindex.Statements{Entries: entries})
		if err != nil {
			return err
		}
		feeds[i].encoded = encoded
		if asOf.IsZero() || modified.Before(asOf) {
			asOf = modified
		}
		fmt.Printf("%s=%d\n", feed.name, len(entries))
	}
	// A failed second download must leave the previous pair of inputs intact.
	for _, feed := range feeds {
		if err := os.WriteFile(filepath.Join(out, feed.name+".json"), feed.encoded, 0o600); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(out, "source-as-of"), []byte(asOf.UTC().Format("2006-01-02T15:04:05Z")+"\n"), 0o600)
}

func download(ctx context.Context, client *http.Client, address string) ([]byte, time.Time, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, time.Time{}, err
	}
	response, err := client.Do(request) // #nosec G704 -- the origin is a constant outside tests.
	if err != nil {
		return nil, time.Time{}, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, time.Time{}, fmt.Errorf("status %d", response.StatusCode)
	}
	modified, err := http.ParseTime(response.Header.Get("Last-Modified"))
	if err != nil {
		return nil, time.Time{}, errors.New("no Last-Modified date")
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maximumFeedBytes+1))
	if err != nil {
		return nil, time.Time{}, err
	}
	if len(raw) > maximumFeedBytes {
		return nil, time.Time{}, errors.New("larger than expected")
	}
	return raw, modified, nil
}

var cells = []string{"macos/arm64", "macos/x86_64", "linux/arm64", "linux/x86_64"}

// formulaStatements states a cell as a bottle when the package manager would pour one on the
// newest system of that cell: a bottle of the cell itself, on macOS also one built for an older
// release, or one marked for all systems.
func formulaStatements(payload []byte) ([]availabilityindex.StatementEntry, error) {
	var formulae []struct {
		Name     string `json:"name"`
		Tap      string `json:"tap"`
		Versions *struct {
			Bottle *bool `json:"bottle"`
		} `json:"versions"`
		Bottle *struct {
			Stable *struct {
				Files map[string]struct{} `json:"files"`
			} `json:"stable"`
		} `json:"bottle"`
	}
	if err := json.Unmarshal(payload, &formulae); err != nil {
		return nil, err
	}
	entries := make([]availabilityindex.StatementEntry, 0, len(formulae))
	for _, formula := range formulae {
		if formula.Name == "" || formula.Tap != "homebrew/core" || formula.Versions == nil || formula.Versions.Bottle == nil || formula.Bottle == nil {
			return nil, fmt.Errorf("formula %q does not have the expected fields", formula.Name)
		}
		var tags map[string]struct{}
		if formula.Bottle.Stable != nil {
			tags = formula.Bottle.Stable.Files
		}
		// The feed says twice whether there is a bottle. If the two part, its shape has changed.
		if *formula.Versions.Bottle != (len(tags) > 0) {
			return nil, fmt.Errorf("formula %q lists %d bottles and says bottle=%t", formula.Name, len(tags), *formula.Versions.Bottle)
		}
		entry := availabilityindex.StatementEntry{Kind: availabilityindex.KindFormula, Identity: formula.Name, Cells: map[string]availabilityindex.Status{}}
		for _, cell := range cells {
			entry.Cells[cell] = availabilityindex.StatusNoBottle
		}
		for tag := range tags {
			covered, err := bottleCells(tag)
			if err != nil {
				return nil, fmt.Errorf("formula %q: %w", formula.Name, err)
			}
			for _, cell := range covered {
				entry.Cells[cell] = availabilityindex.StatusBottle
			}
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// bottleCells reads a bottle tag: "all", "<arch>_linux", "arm64_<macOS release>", or a bare macOS
// release for Intel. A new macOS release needs no change here.
func bottleCells(tag string) ([]string, error) {
	switch {
	case tag == "all":
		return cells, nil
	case tag == "arm64_linux":
		return []string{"linux/arm64"}, nil
	case tag == "x86_64_linux":
		return []string{"linux/x86_64"}, nil
	case tag == "" || strings.Contains(tag, "linux"):
		return nil, fmt.Errorf("unknown bottle tag %q", tag)
	case strings.HasPrefix(tag, "arm64_"):
		return []string{"macos/arm64"}, nil
	}
	return []string{"macos/x86_64"}, nil
}

// caskStatements: a cask is never a bottle. On Linux the package manager refuses one unless the
// feed lists that system among the cask's supported platforms.
func caskStatements(payload []byte) ([]availabilityindex.StatementEntry, error) {
	var casks []struct {
		Token     string   `json:"token"`
		Tap       string   `json:"tap"`
		Platforms []string `json:"supported_platforms"`
	}
	if err := json.Unmarshal(payload, &casks); err != nil {
		return nil, err
	}
	entries := make([]availabilityindex.StatementEntry, 0, len(casks))
	for _, cask := range casks {
		if cask.Token == "" || cask.Tap != "homebrew/cask" || len(cask.Platforms) == 0 {
			return nil, fmt.Errorf("cask %q does not have the expected fields", cask.Token)
		}
		entry := availabilityindex.StatementEntry{Kind: availabilityindex.KindCask, Identity: cask.Token, Cells: map[string]availabilityindex.Status{
			"macos/arm64": availabilityindex.StatusNoBottle, "macos/x86_64": availabilityindex.StatusNoBottle,
		}}
		for cell, platform := range map[string]string{"linux/arm64": "arm64_linux", "linux/x86_64": "x86_64_linux"} {
			entry.Cells[cell] = availabilityindex.StatusHardRefused
			if slices.Contains(cask.Platforms, platform) {
				entry.Cells[cell] = availabilityindex.StatusNoBottle
			}
		}
		entries = append(entries, entry)
	}
	return entries, nil
}
