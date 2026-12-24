// Command brewmdm-fleet exports, validates, plans and explicitly applies a fleet tree.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetclient"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

const usage = `Usage: brewmdm-fleet <command> [flags]

  export    Write the server configuration to a new tree
  validate  Check a local tree
  plan      Preview a local tree or the saved Git connection
  diff      Read the changes in a saved plan
  apply     Apply the exact plan you reviewed

Run brewmdm-fleet <command> --help for flags. Use --json for machine output.
Use the HTTP API for device inventory, script runs and reports.
`

func run(ctx context.Context, args []string, out io.Writer) (runErr error) {
	if len(args) == 0 {
		return errors.New(strings.TrimSpace(usage)) // main adds the final newline
	}
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h" || args[0] == "help") {
		_, err := io.WriteString(out, usage)
		return err
	}
	if len(args) == 2 && args[0] == "help" {
		args = []string{args[1], "--help"}
	}
	command := args[0]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	server := flags.String("server", "", "HTTPS API origin")
	tokenFile := flags.String("token-file", "", "file containing scoped bearer token")
	tree := flags.String("tree", "", "local tree; export requires a new directory")
	revision := flags.String("source-revision", "", "immutable source revision for export")
	scopeFile := flags.String("scope-file", "", "optional export scope JSON file; default complete")
	git := flags.Bool("git", false, "plan from the repository saved in the server's Settings instead of a local tree")
	adopt := flags.String("adopt", "", "with --git, comma-separated Git keys whose existing groups or profile assignments the plan adopts")
	planFile := flags.String("plan-file", "", "new plan artifact for plan; reviewed artifact for diff/apply")
	digest := flags.String("plan-digest", "", "explicit immutable plan digest for apply")
	keyFile := flags.String("idempotency-key-file", "", "file containing replay key")
	machine := flags.Bool("json", false, "machine-readable output")
	allowed := map[string]string{
		"validate": " tree json ",
		"export":   " server token-file tree source-revision scope-file json ",
		"plan":     " server token-file tree git adopt plan-file json ",
		"diff":     " plan-file json ",
		"apply":    " server token-file plan-file plan-digest idempotency-key-file json ",
	}
	applies := func(f *flag.Flag) bool { return strings.Contains(allowed[command], " "+f.Name+" ") }
	// An invalid command or an earlier bad flag can stop Parse before --json.
	wantJSON := slices.Contains(args[1:], "--json")
	defer func() {
		if !wantJSON || runErr == nil {
			return
		}
		// Never copy file paths, command arguments or upstream errors to JSON.
		var failure fleetclient.APIError
		var payload any = map[string]string{"error": "fleet-client-error"}
		if errors.As(runErr, &failure) {
			payload = failure
		}
		if err := json.NewEncoder(out).Encode(payload); err != nil {
			runErr = errors.New("cannot write machine error output")
		}
	}()
	if allowed[command] == "" {
		return errors.New("unknown fleet command. Run brewmdm-fleet --help for commands")
	}
	err := flags.Parse(args[1:])
	if errors.Is(err, flag.ErrHelp) {
		var help strings.Builder
		fmt.Fprintf(&help, "Usage: brewmdm-fleet %s [flags]\n", command)
		flags.VisitAll(func(f *flag.Flag) {
			if applies(f) {
				fmt.Fprintf(&help, "  --%-22s %s\n", f.Name, f.Usage)
			}
		})
		_, err = io.WriteString(out, help.String())
		return err
	}
	if err != nil || flags.NArg() != 0 {
		return errors.New("invalid fleet command flags. Run brewmdm-fleet " + command + " --help")
	}
	wantJSON = *machine
	invalidFlags := false
	flags.Visit(func(f *flag.Flag) {
		if !applies(f) {
			invalidFlags = true
		}
	})
	if invalidFlags {
		return errors.New("flag does not apply to this fleet command")
	}
	if *git && *tree != "" {
		return errors.New("choose --tree or --git, not both")
	}
	if *adopt != "" && !*git {
		return errors.New("--adopt requires --git")
	}
	if (command == "validate" || command == "export" || command == "plan" && !*git) && *tree == "" {
		return errors.New("command requires --tree")
	}
	if command == "plan" && *planFile == "" {
		return errors.New("plan requires --plan-file for the exact reviewed bundle")
	}
	encode := func(value any) error { return json.NewEncoder(out).Encode(value) }
	if command == "validate" {
		_, bundle, err := fleetclient.ReadTree(*tree)
		if err != nil {
			return err
		}
		return encode(map[string]string{"sourceRevision": bundle.Fleet.SourceRevision, "bundleDigest": bundle.BundleDigest})
	}
	if command == "diff" || command == "apply" {
		if *planFile == "" {
			return errors.New(command + " requires --plan-file")
		}
		if command == "apply" {
			if *digest == "" {
				return errors.New("apply requires --plan-digest from the reviewed plan")
			}
			if *keyFile == "" {
				return errors.New("apply requires --idempotency-key-file")
			}
		}
		var reviewed fleetclient.ReviewedPlan
		if err := readJSON(*planFile, &reviewed); err != nil {
			return err
		}
		if err := reviewed.Validate(); err != nil {
			return err
		}
		if command == "diff" {
			if *machine {
				return encode(reviewed.Plan)
			}
			return fleetclient.HumanPlan(out, reviewed.Plan)
		}
		client, err := newClient(*server, *tokenFile)
		if err != nil {
			return err
		}
		key, err := readSecret(*keyFile)
		if err != nil {
			return err
		}
		receipt, err := client.Apply(ctx, reviewed, *digest, key)
		if err != nil {
			return err
		}
		return encode(receipt)
	}
	var planOutput *os.File
	writingPlan := false
	if command == "plan" {
		var err error
		planOutput, err = os.OpenFile(*planFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600) // #nosec G703 -- explicit operator-selected artifact destination; exclusive creation never overwrites.
		if err != nil {
			return errors.New("plan artifact must be a new file")
		}
		defer func() {
			if !writingPlan {
				_ = planOutput.Close()
				_ = os.Remove(*planFile) // #nosec G703 -- removes only the artifact this run just created exclusively at the operator-selected path.
			}
		}()
	}
	client, err := newClient(*server, *tokenFile)
	if err != nil {
		return err
	}
	if command == "export" {
		if *revision == "" {
			return errors.New("export requires --source-revision")
		}
		scope := fleetconfig.Scope{Mode: "complete"}
		if *scopeFile != "" {
			if err := readJSON(*scopeFile, &scope); err != nil {
				return err
			}
		}
		response, err := client.Export(ctx, fleetconfig.ExportRequest{SourceRevision: *revision, Scope: scope, ReportOmissions: true})
		if err != nil {
			return err
		}
		report, err := response.OmittedMembers()
		if err != nil {
			return err
		}
		if err = fleetclient.WriteExport(*tree, response); err != nil {
			return err
		}
		result := map[string]any{"sourceRevision": *revision, "bundleDigest": response.BundleDigest}
		if len(report) > 0 {
			result["omittedMembers"] = report
		}
		return encode(result)
	}
	var reviewed fleetclient.ReviewedPlan
	if *git {
		var keys []string
		if *adopt != "" {
			keys = strings.Split(*adopt, ",")
		}
		reviewed, err = client.PlanGit(ctx, keys...)
	} else {
		var request fleetconfig.PlanRequest
		if request, _, err = fleetclient.ReadTree(*tree); err == nil {
			reviewed, err = client.Plan(ctx, request)
		}
	}
	if err != nil {
		return err
	}
	raw, err := json.Marshal(reviewed)
	if err != nil {
		return err
	}
	maximum, err := artifactByteLimit()
	if err != nil {
		return err
	}
	if int64(len(raw)) > maximum {
		return errors.New("plan artifact exceeds contract")
	}
	writingPlan = true
	_, writeErr := planOutput.Write(raw)
	closeErr := planOutput.Close()
	if writeErr != nil || closeErr != nil {
		return errors.New("cannot write plan artifact; partial file retained, use a new --plan-file")
	}
	if *machine {
		return encode(reviewed.Plan)
	}
	if err := fleetclient.HumanPlan(out, reviewed.Plan); err != nil {
		return err
	}
	if err := fleetclient.HumanADEDefinitions(out, reviewed.ADEDefinitions); err != nil {
		return err
	}
	if err := fleetclient.HumanAssignmentEffects(out, reviewed.AssignmentEffects); err != nil {
		return err
	}
	return fleetclient.HumanEnvironmentDifferences(out, reviewed.EnvironmentDifferences)
}
func readJSON(name string, value any) error {
	maximum, err := artifactByteLimit()
	if err != nil {
		return err
	}
	f, err := os.Open(name) // #nosec G304 G703 -- explicit operator-selected local input, never a server path.
	if err != nil {
		return errors.New("cannot read input file")
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		return errors.New("input file exceeds contract")
	}

	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) != nil || decoder.Decode(new(any)) != io.EOF {
		return errors.New("invalid input JSON")
	}
	return nil
}
func readSecret(name string) (string, error) {
	f, err := os.Open(name) // #nosec G304 G703 -- explicit operator-selected local input, never a server path.
	if err != nil {
		return "", errors.New("cannot read credential input file")
	}
	defer func() { _ = f.Close() }()
	bounds, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		return "", err
	}
	// The general text authority bounds credential input; credential bytes never
	// enter output, command arguments or a saved plan.
	raw, err := io.ReadAll(io.LimitReader(f, int64(bounds.GeneralStringUTF8Bytes)+1)) // #nosec G115 -- limits loader validates every bound below MaxInt64.
	if err != nil || uint64(len(raw)) > bounds.GeneralStringUTF8Bytes {
		return "", errors.New("invalid credential input file")
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r"), nil
}
func newClient(server, tokenFile string) (*fleetclient.Client, error) {
	if server == "" || tokenFile == "" {
		return nil, errors.New("provide --server with an HTTPS origin and --token-file with the scoped token")
	}
	token, err := readSecret(tokenFile)
	if err != nil {
		return nil, err
	}
	return fleetclient.New(server, token, nil)
}

func artifactByteLimit() (int64, error) {
	bounds, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		return 0, err
	}
	return int64(bounds.SavedPlanBytes()), nil // #nosec G115 -- the limits loader validates it below MaxInt64.
}
