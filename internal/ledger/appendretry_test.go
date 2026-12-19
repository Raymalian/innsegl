// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// LED-013: a keyed append is retried after a transport failure whose outcome
// the driver cannot vouch for, because the retry lands on the row the key
// names. That holds from this package's own contract, whatever the driver
// reports. An unkeyed append has no such row to land on and is never retried
// (LED-012), and a refusal the server itself reported is never replayed.
func TestLED013KeyedAppendRetriesATransportFailureTheDriverCannotVouchFor(t *testing.T) {
	t.Parallel()

	live := context.Background()
	dead, cancel := context.WithCancel(context.Background())
	cancel()
	keyed, unkeyed := pending{idempotencyKey: "idem-1"}, pending{}
	lost := classify("append", retryableTestError{safe: false})
	neverSent := classify("append", retryableTestError{safe: true})

	for _, tc := range []struct {
		name string
		ctx  context.Context
		p    pending
		err  error
		want bool
	}{
		{"keyed, acknowledgment lost", live, keyed, lost, true},
		{"keyed, statement never sent", live, keyed, neverSent, true},
		{"keyed, the caller gave up", dead, keyed, lost, false},
		{"keyed, the server reported a refusal", live, keyed, classify("append", &pgconn.PgError{Code: "40001"}), false},
		{"keyed, the server reported shutdown", live, keyed, classify("append", &pgconn.PgError{Code: "57P01"}), false},
		{"keyed, the key names another event", live, keyed,
			&StoreError{Class: ClassDuplicateRequest, Op: "append", Err: ErrIdempotencyKeyConflict}, false},
		{"keyed, the ledger refused the record", live, keyed,
			&StoreError{Class: ClassInvariantViolation, Op: "append", Err: errors.New("refused")}, false},
		{"keyed, a failure nothing classified", live, keyed, errors.New("some failure"), false},
		{"keyed, an unavailable ledger marked not retryable", live, keyed,
			&StoreError{Class: ClassLedgerUnavailable, Op: "append", Retryable: false, Err: errors.New("frozen")}, false},
		{"unkeyed, acknowledgment lost", live, unkeyed, lost, false},
		{"unkeyed, statement never sent", live, unkeyed, neverSent, false},
	} {
		if got := appendSafeToRetry(tc.ctx, tc.p, tc.err); got != tc.want {
			t.Errorf("%s: retry=%v, want %v", tc.name, got, tc.want)
		}
	}
}
