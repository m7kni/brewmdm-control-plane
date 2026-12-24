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

// RunPayloads writes one line per stored declaration whose payload Apple's
// schema now refuses, and nothing else. It never writes a payload value. Having
// findings is not an error; only a failure to produce the report is. Saving a
// corrected revision, or unassigning the declaration, repairs a finding.
//
//	invalid declaration=<id> enrolment=<id> identifier="<identifier>" key="<path>" reason="<fixed reason>"
func RunPayloads(ctx context.Context, pool *pgxpool.Pool, stdout io.Writer) error {
	if pool == nil || stdout == nil {
		return errors.New("payload report requires a database and an output")
	}
	findings, err := declarative.NewPostgresEngine(pool, false).ReportPayloadRefusals(ctx)
	if err != nil {
		return err
	}
	for _, finding := range findings {
		if _, err := fmt.Fprintf(stdout, "invalid declaration=%s enrolment=%s identifier=%s key=%s reason=%s\n",
			finding.DeclarationID, finding.EnrolmentID, strconv.Quote(finding.Identifier), strconv.Quote(finding.KeyPath), strconv.Quote(finding.Reason)); err != nil {
			return err
		}
	}
	return nil
}
