// Package displaynamereportcmd implements the read-only report of stored
// declaration display names that save and rename validation now refuse.
package displaynamereportcmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// Run writes one line per finding and nothing else. It never writes a display
// name: only the declaration id, its identifier and a fixed reason. Having
// findings is not an error; only a failure to produce the report is.
//
//	refused declaration=<id> identifier="<identifier>" reason="<fixed reason>"
func Run(ctx context.Context, pool *pgxpool.Pool, stdout io.Writer) error {
	if pool == nil || stdout == nil {
		return errors.New("display name report requires a database and an output")
	}
	report, err := declarative.NewPostgresEngine(pool, false).ReportDisplayNameRefusals(ctx)
	if err != nil {
		return err
	}
	for _, finding := range report.Refusals {
		if _, err := fmt.Fprintf(stdout, "refused declaration=%s identifier=%s reason=%s\n",
			finding.DeclarationID, strconv.Quote(finding.Identifier), strconv.Quote(finding.Reason)); err != nil {
			return err
		}
	}
	return nil
}
