// Command benchmarkproject projects a local checkout of the pinned security
// benchmark source into the closed candidate record (allowed identifiers,
// paths and blob IDs only) that a BrewMDM review is then written against. It
// needs no network and runs nothing from the checkout.
//
//	go run ./tools/benchmarkproject -source <checkout> -baseline <id> -out internal/mdm/benchmark/published/<baseline>.candidate.json
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/benchmark"
)

func main() {
	source := flag.String("source", "", "checkout of the pinned benchmark source")
	baseline := flag.String("baseline", "800-53r5_moderate_macos_27.0", "pinned baseline ID")
	out := flag.String("out", "", "candidate file to write")
	flag.Parse()
	if err := run(*source, *baseline, *out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(source, baseline, out string) error {
	if source == "" || out == "" {
		return errors.New("-source and -out are required")
	}
	pin, ok := benchmark.PinnedSourceForBaseline(baseline)
	if !ok {
		return errors.New("unknown pinned benchmark baseline")
	}
	limits, err := adminapi.BenchmarkSourceLimitsV1()
	if err != nil {
		return err
	}
	candidate, err := benchmark.Project(os.DirFS(source), pin, limits)
	if err != nil {
		return err
	}
	// Membership is a set. Do not publish the source sections' ordering.
	slices.Sort(candidate.Baseline.Rules)
	slices.SortFunc(candidate.Rules, func(a, b benchmark.CandidateRule) int { return strings.Compare(a.ID, b.ID) })
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", " ")
	if err := encoder.Encode(candidate); err != nil {
		return err
	}
	return os.WriteFile(out, buffer.Bytes(), 0o644) // #nosec G306 G703 -- a public generated file in the working tree.
}
