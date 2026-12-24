// Command brewmdm-mirror materialises one admitted bottle in customer custody,
// or transfers and inspects offline mirror bundles.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mirrormaterializer"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if len(os.Args) > 1 && os.Args[1] == "export" {
		if err := runExport(ctx, os.Args[2:]); errors.Is(err, flag.ErrHelp) {
			return
		} else if err != nil {
			fmt.Fprintln(os.Stderr, "mirror export refused; check the request, trust file, upstream origins and bundle directory")
			os.Exit(1)
		}
		_, _ = fmt.Fprintln(os.Stdout, "bundle written")
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "import" {
		if err := runImport(ctx, os.Args[2:]); errors.Is(err, flag.ErrHelp) {
			return
		} else if err != nil {
			var refusal *mirrormaterializer.ImportRefusal
			switch {
			case errors.As(err, &refusal):
				_, _ = fmt.Fprintln(os.Stderr, refusal)
			case errors.Is(err, mirrormaterializer.ErrReadback):
				_, _ = fmt.Fprintln(os.Stderr, mirrormaterializer.ErrReadback)
			default:
				_, _ = fmt.Fprintln(os.Stderr, "mirror import refused; check the options, time and byte budgets, and mirror directory setup")
			}
			os.Exit(1)
		}
		_, _ = fmt.Fprintln(os.Stdout, "generation published; no endpoint assignment changed")
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "report" {
		if err := runReport(ctx, os.Args[2:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
			_, _ = fmt.Fprintln(os.Stderr, "mirror report refused; check the mirror layout, options, authority and budgets")
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "prune" {
		if err := runPrune(ctx, os.Args[2:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
			if errors.Is(err, mirrormaterializer.ErrStaleMirrorReport) {
				_, _ = fmt.Fprintln(os.Stderr, err)
			} else {
				_, _ = fmt.Fprintln(os.Stderr, "mirror prune refused; check the saved report, mirror options, authority and budgets")
			}
			os.Exit(1)
		}
		return
	}
	if err := run(ctx, os.Args[1:]); errors.Is(err, flag.ErrHelp) {
		return
	} else if errors.Is(err, mirrormaterializer.ErrNoJob) {
		_, _ = fmt.Fprintln(os.Stdout, "no materialisation job is waiting")
		return
	} else if err != nil {
		fmt.Fprintln(os.Stderr, "mirror materialisation refused; check configuration, credential, lease, and customer origins")
		os.Exit(1)
	}
	_, _ = fmt.Fprintln(os.Stdout, "materialisation verified")
}

// runExport writes one offline mirror bundle (docs/offline-mirror-bundle.md). It needs no control
// plane and no credential: the request names the upstream origins and every object digest.
func runExport(ctx context.Context, args []string) error {
	var options mirrormaterializer.ExportOptions
	flags := flag.NewFlagSet("brewmdm-mirror export", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&options.RequestFile, "request", "", "absolute path to the export request the control plane wrote")
	flags.StringVar(&options.BundleDirectory, "bundle-directory", "", "absolute path of the new bundle directory; it must not exist")
	flags.StringVar(&options.CAFile, "ca-file", "", "optional absolute PEM trust file")
	flags.Int64Var(&options.MaxArtefactBytes, "max-artefact-bytes", 0, "required local per-object byte budget")
	flags.DurationVar(&options.Timeout, "timeout", 0, "required total execution deadline")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			flags.SetOutput(os.Stdout)
			flags.PrintDefaults()
			_, _ = fmt.Fprintln(flags.Output(), "\nExit status: 0 when the bundle was written, 1 on any refusal; a refusal leaves no bundle.")
		}
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	return mirrormaterializer.Export(ctx, options)
}

func runImport(ctx context.Context, args []string) error {
	var options mirrormaterializer.ImportOptions
	var verifyServed bool
	flags := flag.NewFlagSet("brewmdm-mirror import", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&options.BundleDirectory, "bundle-directory", "", "absolute path to the transferred bundle directory")
	flags.StringVar(&options.RequestDigest, "request-digest", "", "expected request digest from the trusted destination, independent of the bundle")
	flags.StringVar(&options.MirrorDirectory, "mirror-directory", "", "absolute path to the dedicated customer publication directory")
	flags.StringVar(&options.MirrorBaseURL, "mirror-base-url", "", "customer HTTPS directory URL, ending in slash; selects the artifact path layout")
	flags.BoolVar(&verifyServed, "verify-served", false, "read every published object back over customer HTTPS; omitted for a network-free import")
	flags.StringVar(&options.CAFile, "ca-file", "", "optional absolute PEM trust file for -verify-served")
	flags.Int64Var(&options.MaxArtefactBytes, "max-artefact-bytes", 0, "required local per-object byte budget")
	flags.DurationVar(&options.Timeout, "timeout", 0, "required total execution deadline")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			flags.SetOutput(os.Stdout)
			flags.PrintDefaults()
			_, _ = fmt.Fprintln(flags.Output(), "\nUse a real local directory owned by the importing user, with no symlink components.\nCreate generations/ and .brewmdm-import/ (0700) with a regular .brewmdm-import/lock (0600) before importing.\nThe HTTPS service must deny hidden paths and directory listings.\nImport does not record receipts or release assignments. A failed HTTPS readback leaves a complete tree for retry.")
		}
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	options.Offline = !verifyServed
	return mirrormaterializer.Import(ctx, options)
}

func runReport(ctx context.Context, args []string, output io.Writer) error {
	var options mirrormaterializer.ReportOptions
	flags := flag.NewFlagSet("brewmdm-mirror report", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	online := addOnlineReportFlags(flags)
	flags.StringVar(&options.BundleDirectory, "bundle-directory", "", "absolute path to the retained bundle for the imported generation to report")
	flags.StringVar(&options.RequestDigest, "request-digest", "", "expected request digest for that generation from the trusted destination")
	flags.Func("current-request", "absolute path to a trusted current export request matching a locally imported generation; repeat for each closure", func(name string) error {
		options.CurrentRequestFiles = append(options.CurrentRequestFiles, name)
		return nil
	})
	asJSON := flags.Bool("json", false, "write the report as JSON")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			flags.SetOutput(output)
			flags.PrintDefaults()
			_, _ = fmt.Fprintln(output, "\nWith --control-plane, report each object of a flat online directory as pinned (with its reasons), unpinned or untracked; save the JSON output for prune. Without it, compare an imported generation with the supplied requests. Every offline disposition is retain.")
		}
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	if online.ControlPlane != "" || online.CredentialFile != "" || online.CAFile != "" {
		if options.BundleDirectory != "" || options.RequestDigest != "" || len(options.CurrentRequestFiles) != 0 {
			return errors.New("online and offline report options cannot be combined")
		}
		report, err := mirrormaterializer.ReportOnlineMirror(ctx, *online)
		if err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(output).Encode(report)
		}
		if _, err := fmt.Fprintln(output, "Online mirror pins observed at", report.ObservedAt.Format(time.RFC3339)); err != nil {
			return err
		}
		for _, row := range report.Objects {
			if err := writeRetentionRow(output, row.Status, row.Name, row.Reasons); err != nil {
				return err
			}
		}
		return nil
	}
	options.MirrorDirectory, options.MirrorBaseURL = online.MirrorDirectory, online.MirrorBaseURL
	options.MaxArtefactBytes, options.Timeout = online.MaxArtefactBytes, online.Timeout
	rows, err := mirrormaterializer.RetentionReport(ctx, options)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(output).Encode(rows)
	}
	for _, row := range rows {
		if _, err := fmt.Fprintln(output, row.Status, row.Role, row.SHA256, row.Disposition); err != nil {
			return err
		}
	}
	return nil
}

func addOnlineReportFlags(flags *flag.FlagSet) *mirrormaterializer.OnlineReportOptions {
	options := new(mirrormaterializer.OnlineReportOptions)
	flags.StringVar(&options.ControlPlane, "control-plane", "", "BrewMDM HTTPS origin for an online pin snapshot")
	flags.StringVar(&options.CredentialFile, "credential-file", "", "absolute path to the private materialiser token file")
	flags.StringVar(&options.CAFile, "ca-file", "", "optional absolute PEM trust file for the control plane")
	flags.StringVar(&options.MirrorDirectory, "mirror-directory", "", "absolute path to the dedicated customer directory")
	flags.StringVar(&options.MirrorBaseURL, "mirror-base-url", "", "exact HTTPS URL prefix mapped to that directory, ending in slash")
	flags.Int64Var(&options.MaxArtefactBytes, "max-artefact-bytes", 0, "required local per-object byte budget")
	flags.DurationVar(&options.Timeout, "timeout", 0, "required total execution deadline")
	return options
}

func runPrune(ctx context.Context, args []string, output io.Writer) error {
	flags := flag.NewFlagSet("brewmdm-mirror prune", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	options := addOnlineReportFlags(flags)
	report := flags.String("report", "", "absolute path to the JSON output of the online report")
	confirm := flags.Bool("confirm", false, "remove the objects both reports mark unpinned; without it, only show them")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			flags.SetOutput(output)
			flags.PrintDefaults()
			_, _ = fmt.Fprintln(output, "\nReads the pins again, skips and names any object pinned since the report, and lists would-remove objects. Removes them only with --confirm.")
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	rows, err := mirrormaterializer.PruneMirror(ctx, *options, *report, *confirm)
	if rows == nil && err != nil {
		return err
	}
	header := "Dry run - nothing removed. Run again with --confirm to remove the would-remove objects."
	if *confirm {
		header = "Removing objects that the report and a fresh pin list both mark unpinned."
	}
	if _, writeErr := fmt.Fprintln(output, header); writeErr != nil {
		return writeErr
	}
	for _, row := range rows {
		if writeErr := writeRetentionRow(output, row.Disposition, row.Name, row.Reasons); writeErr != nil {
			return writeErr
		}
	}
	return err
}

func writeRetentionRow(output io.Writer, disposition, name string, reasons []string) error {
	row := disposition + " " + name
	if len(reasons) > 0 {
		row += " " + strings.Join(reasons, ",")
	}
	_, err := fmt.Fprintln(output, row)
	return err
}

func run(ctx context.Context, args []string) error {
	var options mirrormaterializer.Options
	flags := flag.NewFlagSet("brewmdm-mirror", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&options.ControlPlane, "control-plane", "", "BrewMDM HTTPS origin")
	flags.StringVar(&options.CredentialFile, "credential-file", "", "absolute path to private materialiser token file")
	flags.StringVar(&options.UpstreamOrigin, "upstream-origin", "", "allowed upstream HTTPS origin")
	flags.StringVar(&options.MirrorBaseURL, "mirror-base-url", "", "customer HTTPS directory URL, ending in slash")
	flags.StringVar(&options.MirrorDirectory, "mirror-directory", "", "absolute path to customer publication directory")
	flags.StringVar(&options.CAFile, "ca-file", "", "optional absolute PEM trust file")
	flags.Int64Var(&options.MaxArtefactBytes, "max-artefact-bytes", 0, "required local per-artifact byte budget")
	flags.DurationVar(&options.Timeout, "timeout", 0, "required total execution deadline")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			flags.SetOutput(os.Stdout)
			flags.PrintDefaults()
			_, _ = fmt.Fprintln(flags.Output(), "\nSubcommands: export, import, report and prune. Use -help after each command.\nExit status: 0 when one job was verified or no job is waiting, 1 on any refusal.")
		}
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	return mirrormaterializer.Run(ctx, options)
}
