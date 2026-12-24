package mdmcommandsuite

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
)

// This file holds the only calls the FileVault reveal route tests make whose
// shape changed with the purpose-bound reveal (#341): mounting the routes,
// installing the test seams and the custody spy. Everything else in the suite
// goes through HTTP and PostgreSQL only.

type fvRevealHooks struct {
	afterAdmission func()
	beforeCommit   func()
	afterCommit    func()
	commit         func(context.Context, pgx.Tx) error
}

// fvRevealSpy counts every recovery key open and records which escrow rows
// were opened, so a test can prove no key is opened before verification.
type fvRevealSpy struct {
	manager *brewcrypto.InstanceDEKManager
	opens   *atomic.Int64
	mu      *sync.Mutex
	records *[]string
}

func (s fvRevealSpy) note(record string) {
	s.opens.Add(1)
	s.mu.Lock()
	*s.records = append(*s.records, record)
	s.mu.Unlock()
}

func (s fvRevealSpy) OpenMDMFileVaultPRKInTx(ctx context.Context, tx pgx.Tx, record, device string, generation int64, sealed brewcrypto.SealedFileVaultSecret) ([]byte, error) {
	s.note(record)
	return s.manager.OpenMDMFileVaultPRKInTx(ctx, tx, record, device, generation, sealed)
}

func fvRevealMount(t *testing.T, f *fvRevealFixture) {
	t.Helper()
	call := func(hook *func()) func() {
		return func() {
			if *hook != nil {
				(*hook)()
			}
		}
	}
	spy := fvRevealSpy{manager: f.manager, opens: &f.opens, mu: &f.openedMu, records: &f.opened}
	service := filevault.NewRevealService(f.h.ApplicationPool(), spy).WithTestHooks(filevault.RevealTestHooks{
		AfterAdmission: call(&f.hooks.afterAdmission),
		BeforeCommit:   call(&f.hooks.beforeCommit),
		AfterCommit:    call(&f.hooks.afterCommit),
		Commit: func(ctx context.Context, tx pgx.Tx) error {
			if f.hooks.commit != nil {
				return f.hooks.commit(ctx, tx)
			}
			return tx.Commit(ctx)
		},
	})
	router := chi.NewRouter()
	if err := httpapi.MountMDMFileVaultRevealRoutes(router, httpapi.MDMFileVaultRevealRoutesConfig{Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	f.router = router
}

// fvInsertAttestedEscrow seeds the current escrow row attested in generation.
func fvInsertAttestedEscrow(t *testing.T, f *fvRevealFixture, escrow uuid.UUID, device string, enrolment, command uuid.UUID, marker byte, sealed brewcrypto.SealedFileVaultSecret, generation uuid.UUID) {
	t.Helper()
	f.exec(t, `INSERT INTO mdm_filevault_prk_escrow(id,device_channel_id,enrolment_id,prk_generation,source,source_command_id,recipient_key_id,cms_digest,dek_generation,aad_version,nonce,ciphertext,tag,state,source_authentication_generation) VALUES($1,$2,$3,1,'security_info',$4,$5,$6,1,1,$7,$8,$9,'current',$10)`, escrow, device, enrolment, command, f.escrowKey, bytes.Repeat([]byte{marker}, 32), sealed.Nonce, sealed.Ciphertext, sealed.Tag, generation)
}
