// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"context"
)

// FoldRunIndex folds every event after the stored run index's mark into the
// index and moves the mark to the newest event (ADR-0103, migration 0026).
// It returns the mark. busy is true, and the mark 0, when another fold was
// under way and this one did nothing.
//
// Nothing depends on this having run: innsegl.run_facts() derives whatever
// is after the mark at read time. A fold only moves work from every read to
// one place.
func (s *Store) FoldRunIndex(ctx context.Context) (through int64, busy bool, err error) {
	var mark *int64
	if err := s.pool.QueryRow(ctx, `SELECT innsegl.fold_run_index()`).Scan(&mark); err != nil {
		return 0, false, classify("fold_run_index", err)
	}
	if mark == nil {
		return 0, true, nil
	}
	return *mark, false, nil
}
