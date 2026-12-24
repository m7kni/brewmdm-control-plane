// Package nestedkeyreportcmd implements the read-only report of stored
// declarations that save validation now refuses for an unsupported nested key.
package nestedkeyreportcmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// Run writes one line per finding and nothing else. It never writes a payload
// value: only identifiers, the declaration identifier and the key path. Having
// findings is not an error; only a failure to produce the report is.
//
//	refused declaration=<id> enrolment=<id> identifier="<identifier>" key="<path>"
//	unreadable declaration=<id> enrolment=<id> identifier="<identifier>" reason="<fixed reason>"
func Run(ctx context.Context, pool *pgxpool.Pool, stdout io.Writer) error {
	if pool == nil || stdout == nil {
		return errors.New("nested-key report requires a database and an output")
	}
	report, err := declarative.NewPostgresEngine(pool, false).ReportNestedKeyRefusals(ctx)
	if err != nil {
		return err
	}
	for _, finding := range report.Refusals {
		if _, err := fmt.Fprintf(stdout, "refused declaration=%s enrolment=%s identifier=%s key=%s\n",
			finding.DeclarationID, finding.EnrolmentID, strconv.Quote(finding.Identifier), strconv.Quote(finding.KeyPath)); err != nil {
			return err
		}
	}
	for _, finding := range report.Unreadable {
		if _, err := fmt.Fprintf(stdout, "unreadable declaration=%s enrolment=%s identifier=%s reason=%s\n",
			finding.DeclarationID, finding.EnrolmentID, strconv.Quote(finding.Identifier), strconv.Quote(finding.Reason)); err != nil {
			return err
		}
	}
	return nil
}
