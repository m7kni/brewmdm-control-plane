package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkinlimits"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
)

func TestMDMRuntimeGraphRefusesBeforeMaterialIO(t *testing.T) {
	if routes, err := newMDMRuntime(config.Config{}, nil, nil, nil, nil, nil, nil, nil); err != nil || routes != nil {
		t.Fatal("disabled runtime touched dependencies")
	}
	process := config.Config{MDM: &config.MDMConfig{SCEPCASecretReference: filepath.Join(t.TempDir(), "absent-ca")}}
	pool := new(pgxpool.Pool)
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x42}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	factory, err := brewcrypto.NewTxCipherFactory(uuid.NewString(), keys)
	if err != nil {
		t.Fatal(err)
	}
	prep, err := newMDMPreparations(process, pool, factory)
	if err != nil {
		t.Fatal(err)
	}
	second, err := machineinfo.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	if second.PolicyID() != prep.verifier.PolicyID() {
		t.Fatal("control did not use equal policies")
	}
	for _, verifier := range []*machineinfo.Verifier{nil, second} {
		routes, err := newMDMRuntime(process, pool, new(brewcrypto.InstanceDEKManager), prep.core, prep.credentials, prep.escrow, verifier, nil)
		if routes != nil || err == nil || err.Error() != "MDM storage unavailable" {
			t.Fatalf("wrong graph reached material I/O: %v", err)
		}
	}
}

func TestMDMOperationContextPreservesOriginalDeadlineAndCancellation(t *testing.T) {
	for _, earlier := range []bool{false, true} {
		t.Run(map[bool]string{false: "new-bound", true: "earlier-caller"}[earlier], func(t *testing.T) {
			parent, cancel := context.WithCancel(t.Context())
			defer cancel()
			var original time.Time
			if earlier {
				var done context.CancelFunc
				parent, done = context.WithTimeout(parent, time.Second)
				defer done()
				original, _ = parent.Deadline()
			}
			started := time.Now()
			var operation context.Context
			h := mdmOperationHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				operation = r.Context()
				deadline, ok := operation.Deadline()
				if !ok || deadline.After(started.Add(checkinlimits.MaximumOperationDuration()+time.Second)) {
					t.Fatal("operation missing original bound")
				}
				if earlier && !deadline.Equal(original) {
					t.Fatal("earlier caller deadline reset")
				}
				// The same original context survives phase boundaries and parent cancel.
				phase := func(ctx context.Context) {
					if ctx != operation {
						t.Fatal("operation context replaced")
					}
				}
				phase(operation)
				cancel()
				phase(operation)
				if operation.Err() != context.Canceled {
					t.Fatal("parent cancellation lost")
				}
			}))
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/mdm/v1/checkin", nil).WithContext(parent))
			if operation == nil || operation.Err() == nil {
				t.Fatal("operation lifetime escaped handler")
			}
		})
	}
}
