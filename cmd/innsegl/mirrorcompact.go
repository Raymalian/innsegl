// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"innsegl.dev/innsegl/internal/mirror"
)

// The core compacts its mirrors (RM-385, #738, ADR-0096).
//
// A mirror keeps every push as the pack it arrived as. MEASURED on a running
// core: the mirror volume grew from 26 GB to 38.6 GB in two days, filled the
// disk, and the ledger refused every append. The core now combines each
// mirror's packs itself: a pass at start and one every interval, one mirror
// at a time, never during a push to that mirror, and never below the free
// space it is told to keep (internal/mirror/compact.go). No object is lost
// and no ref is touched.

const (
	// envMirrorCompactInterval is how often a pass runs: a Go duration, at
	// least 1m. Unset is 1h; 0 turns compaction off.
	envMirrorCompactInterval = "INNSEGL_MIRROR_COMPACT_INTERVAL"
	// envMirrorCompactMinPacks is the pack count from which a mirror is
	// compacted. Unset is mirror.DefaultCompactMinPacks.
	envMirrorCompactMinPacks = "INNSEGL_MIRROR_COMPACT_MIN_PACKS"
	// envMirrorCompactReserveMB is the free space, in MiB, the mirror's
	// filesystem keeps: no compaction starts below it and one that gets
	// there is stopped. Unset is mirror.DefaultCompactReserve.
	envMirrorCompactReserveMB = "INNSEGL_MIRROR_COMPACT_RESERVE_MB"

	defaultMirrorCompactInterval = time.Hour
)

type mirrorCompactor struct {
	interval time.Duration
	opts     mirror.CompactOptions
	log      *serveLog
	pass     func(context.Context, mirror.CompactOptions) ([]mirror.CompactResult, error)
}

// newMirrorCompactor answers the loop for store, or nil when the core keeps
// no mirror or the interval is 0.
func newMirrorCompactor(store *mirror.Store, getenv func(string) string, log *serveLog) (*mirrorCompactor, error) {
	if store == nil {
		return nil, nil
	}
	c := &mirrorCompactor{
		interval: defaultMirrorCompactInterval,
		opts:     mirror.CompactOptions{MinPacks: mirror.DefaultCompactMinPacks, ReserveBytes: mirror.DefaultCompactReserve},
		log:      log,
		pass:     store.CompactAll,
	}
	if v := getenv(envMirrorCompactInterval); v != "" {
		if v == "0" {
			return nil, nil
		}
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Minute {
			return nil, fmt.Errorf("$%s is %q; want a duration of at least 1m, or 0 for off", envMirrorCompactInterval, v)
		}
		c.interval = d
	}
	if v := getenv(envMirrorCompactMinPacks); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 2 {
			return nil, fmt.Errorf("$%s is %q; want a number of packs, at least 2", envMirrorCompactMinPacks, v)
		}
		c.opts.MinPacks = n
	}
	if v := getenv(envMirrorCompactReserveMB); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 || n > 1<<40 {
			return nil, fmt.Errorf("$%s is %q; want a number of MiB", envMirrorCompactReserveMB, v)
		}
		c.opts.ReserveBytes = n << 20
	}
	return c, nil
}

// run makes a pass at once and then one every interval, until ctx is done.
// A pass that fails is logged; the next one runs all the same.
func (c *mirrorCompactor) run(ctx context.Context) {
	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		c.once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (c *mirrorCompactor) once(ctx context.Context) {
	done, err := c.pass(ctx, c.opts)
	for _, r := range done {
		c.log.info("a repository mirror was compacted", "repo", r.Repo,
			"packs_before", r.PacksBefore, "packs_after", r.PacksAfter,
			"bytes_before", r.BytesBefore, "bytes_after", r.BytesAfter)
	}
	if err != nil && ctx.Err() == nil {
		c.log.warn("a mirror compaction pass did not finish cleanly", "err", err)
	}
}
