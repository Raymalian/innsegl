// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"time"
)

// runIndexFoldEvery is how often the core folds new events into the stored
// run index (ADR-0103). Between two folds a read derives the events since
// the last one, so this bounds how many events a read parses and nothing
// else: an answer is exact whatever the period.
const runIndexFoldEvery = 5 * time.Second

// keepRunIndexFolded folds once, then every period, until ctx ends.
//
// A fold that fails never stops the core: reads stay exact without it and
// only get slower. It is said once when folding starts to fail and once when
// it works again, not on every period.
func keepRunIndexFolded(ctx context.Context, fold func(context.Context) (int64, bool, error), every time.Duration, log *serveLog) {
	failing := false
	once := func() {
		_, _, err := fold(ctx)
		switch {
		case ctx.Err() != nil:
		case err != nil && !failing:
			failing = true
			log.warn("the stored run index is not being folded: the runs list stays correct and gets slower as the ledger grows",
				"err", err)
		case err == nil && failing:
			failing = false
			log.info("the stored run index is being folded again")
		}
	}

	once()
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			once()
		}
	}
}
