// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// A failed TCP dial is evidence of an outage. TLS, protocol and authorization
// errors leave the model route closed, as does any saved credential refusal.
func (s *Server) canJournalDuringRecovery() bool {
	st := s.recovery.Load()
	return st != nil && st.dialFailed && !s.revoked.Load() &&
		!s.Now().Before(s.Leaf().NotAfter)
}

// checkRequestCertificate runs before forwarding, so recovery never replays a
// model request. The renewal mutex and published retry deadline bound attempts
// shared with background recovery.
func (s *Server) checkRequestCertificate(ctx context.Context) error {
	leaf := s.Leaf()
	now := s.Now()
	if now.Before(leaf.NotBefore) {
		return fmt.Errorf("innsegl client: certificate is not yet valid (valid from %s); check the local clock (now %s)",
			leaf.NotBefore.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	if !s.revoked.Load() && now.Before(leaf.NotAfter) {
		return nil
	}
	reason := "the core refused this certificate"
	if !now.Before(leaf.NotAfter) {
		reason = "certificate expired at " + leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	inProgress := !s.renewMu.TryLock()
	if !inProgress {
		func() {
			defer s.renewMu.Unlock()
			st := s.recovery.Load()
			if st != nil && now.Before(st.NextRetry) {
				return
			}
			attemptCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			if _, err := s.maybeRenewLocked(attemptCtx); err != nil {
				// maybeRenewLocked publishes the cause and next retry below.
				return
			}
		}()
	}
	leaf = s.Leaf()
	if !s.revoked.Load() && !s.Now().Before(leaf.NotBefore) && s.Now().Before(leaf.NotAfter) {
		return nil
	}
	message := "innsegl client: " + reason
	if inProgress {
		message += "; certificate recovery is in progress"
	}
	if st := s.recovery.Load(); st != nil {
		if st.Error != "" {
			message += "; recovery failed: " + st.Error
		}
		if !st.NextRetry.IsZero() {
			// How long from now comes first: the time alone is in UTC,
			// and read against a local clock it looked hours away.
			wait := "now"
			if d := st.NextRetry.Sub(s.Now()).Round(time.Second); d > 0 {
				wait = "in " + d.String()
			}
			message += "; next automatic retry " + wait + " (at " + st.NextRetry.UTC().Format(time.RFC3339) + ")"
		}
		if st.Action != "" {
			message += "; " + st.Action
		}
	}
	return errors.New(message)
}
