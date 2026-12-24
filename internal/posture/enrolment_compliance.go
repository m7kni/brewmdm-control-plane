package posture

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// EnrolmentCompliance evaluates one enrolment in the caller's transaction, with
// the same rules, evidence, policy and exceptions as the console. names holds
// the rules that carry a name of their own. It reports false for an enrolment
// that posture does not judge. The caller has already decided who may read it.
func (service *Service) EnrolmentCompliance(ctx context.Context, tx pgx.Tx, now time.Time, enrolment uuid.UUID) (verdict Verdict, names map[string]string, judged bool, err error) {
	rows, err := tx.Query(ctx, deviceColumns+` AND enrolment.id=$2`, policyPlatforms(), enrolment)
	if err != nil {
		return Verdict{}, nil, false, err
	}
	devices, err := scanDevices(rows)
	if err != nil || len(devices) != 1 {
		return Verdict{}, nil, false, err
	}
	switches, err := readSwitches(ctx, tx)
	if err != nil {
		return Verdict{}, nil, false, err
	}
	limits, err := readLimits(ctx, tx)
	if err != nil {
		return Verdict{}, nil, false, err
	}
	catalog, err := readInventoryCheckCatalog(ctx, tx)
	if err != nil {
		return Verdict{}, nil, false, err
	}
	evaluated, err := service.evaluate(ctx, tx, now, devices, switches, limits)
	if err != nil || len(evaluated) != 1 {
		return Verdict{}, nil, false, err
	}
	policy, _ := PolicyFor(devices[0].platform)
	names = map[string]string{}
	for _, rule := range catalog.addRules(switches.apply(policy)).Rules {
		if rule.Name != "" {
			names[rule.ID] = rule.Name
		}
	}
	return evaluated[0].Verdict, names, true, nil
}
