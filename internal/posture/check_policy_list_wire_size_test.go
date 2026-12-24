package posture

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// The worst case the limits files allow for the check policy list: the
// creation limit of live policies plus the listed retired ones, each with the
// maximum number of checks and assigned groups and every policy name character
// one that JSON escapes to six bytes. Group names are not listed (see
// CheckPolicyGroup), which is what keeps the list bounded whatever the names. The list route refuses a body over the Owner API response bound
// with a 503, so the serialised list must stay under it.
func TestCheckPolicyListWorstCaseStaysWithinTheResponseBound(t *testing.T) {
	posture, err := adminapi.PostureLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	admin, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	var rules []string
	for _, policy := range Policies() {
		for _, rule := range policy.Rules {
			if uint64(len(rules)) < posture.CheckPolicyChecks {
				rules = append(rules, rule.ID)
			}
		}
	}
	var bundleIDs []string
	for i := uint64(0); i < posture.CheckPolicyRestrictedBundleIDs; i++ {
		bundleIDs = append(bundleIDs, fmt.Sprintf("com.example.%0*d", int(posture.CheckPolicyBundleIDMaxChars)-len("com.example."), i)) // #nosec G115 -- posture limits are bounded below MaxInt32.
	}
	policyName := strings.Repeat("<", int(posture.CheckPolicyNameMaxChars)) // #nosec G115 -- the limits file bounds it below MaxInt32.
	count := uint64(1)
	list := CheckPolicyList{Platforms: platformChecks()}
	for i := uint64(0); i < posture.CheckPolicies+posture.CheckPolicyRetiredListed; i++ {
		policy := CheckPolicy{ID: uuid.NewString(), Name: policyName, Platform: "ios", Revision: 1000000, RuleIDs: rules, RestrictedBundleIDs: bundleIDs, Groups: []CheckPolicyGroup{}, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
		for g := uint64(0); g < posture.CheckPolicyGroups; g++ {
			policy.Groups = append(policy.Groups, CheckPolicyGroup{ID: uuid.NewString(), MemberCount: &count})
		}
		list.Policies = append(list.Policies, policy)
	}
	body, err := json.Marshal(struct {
		SchemaVersion int `json:"schemaVersion"`
		CheckPolicyList
	}{1, list})
	if err != nil {
		t.Fatal(err)
	}
	if uint64(len(body)) > admin.ResponseBytes {
		t.Fatalf("the worst-case check policy list is %d bytes, over the %d byte response bound", len(body), admin.ResponseBytes)
	}
	t.Logf("worst-case check policy list: %d of %d bytes (%s)", len(body), admin.ResponseBytes, fmt.Sprint(len(list.Policies), " policies"))
}
