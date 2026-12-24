package destructive

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// SetOSFactWaitForTest shortens the refresh wait.
func (s *Service) SetOSFactWaitForTest(wait time.Duration) { s.osFactWait = wait }

// AwaitOSFactForTest runs the bounded refresh wait on its own.
func (s *Service) AwaitOSFactForTest(ctx context.Context, enrolment uuid.UUID) {
	s.awaitOSFact(ctx, enrolment)
}
