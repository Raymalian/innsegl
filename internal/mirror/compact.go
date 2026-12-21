// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Compaction (RM-385, #738, ADR-0096).
//
// A mirror runs no background git work (mirrorConfig), so every push stays
// the pack it arrived as, and objects two pushes share are stored in both.
// MEASURED on a running core: the mirror volume grew from 26 GB to 38.6 GB
// in two days and filled the disk; the ledger then refused every append.
//
// Compact combines a mirror's packs. WHAT IT MAY NOT DO is lose an object:
// the mirror is the evidence store (ADR-0065), and what it holds is kept
// whether or not a ref still reaches it. `git repack --geometric` chooses
// the objects to write from the packs it combines, and from every loose
// object, without asking what is reachable; -d then removes only the packs
// and loose files whose every object is in the new pack. No ref is read or
// written.
//
// It never overlaps a push to the same mirror: a receive holds the mirror
// shared, a compaction holds it alone.

// CompactResult is what one compaction did to one mirror.
type CompactResult struct {
	Repo                    string
	PacksBefore, PacksAfter int
	BytesBefore, BytesAfter int64
}

// CompactOptions bounds a pass over every mirror.
type CompactOptions struct {
	// MinPacks is the number of packs from which a mirror is compacted;
	// below it the mirror is left alone. Zero means DefaultCompactMinPacks.
	MinPacks int
	// ReserveBytes is the free space the mirror's filesystem must keep. A
	// compaction is not started below it and is stopped when it gets there.
	// Zero means DefaultCompactReserve.
	ReserveBytes int64
}

const (
	// DefaultCompactMinPacks leaves a quiet mirror alone.
	DefaultCompactMinPacks = 20
	// DefaultCompactReserve is kept free for the ledger and the object
	// store, which share the host's disk with the mirror.
	DefaultCompactReserve = int64(2) << 30
	// compactWatch is how often free space is read while git runs.
	compactWatch = 2 * time.Second
)

// ErrLowDisk reports a compaction not started, or stopped, to keep the
// reserve free.
var ErrLowDisk = errors.New("too little disk is free to compact the mirror")

// lock answers the lock of one mirror, creating it on first use.
func (s *Store) lock(repo string) *sync.RWMutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locks == nil {
		s.locks = map[string]*sync.RWMutex{}
	}
	l, ok := s.locks[repo]
	if !ok {
		l = &sync.RWMutex{}
		s.locks[repo] = l
	}
	return l
}

// shared holds the mirror of repo for a push; any number may. The answer
// lets go.
func (s *Store) shared(repo string) func() {
	l := s.lock(repo)
	l.RLock()
	return l.RUnlock
}

// exclusive holds the mirror of repo alone, for a compaction.
func (s *Store) exclusive(repo string) func() {
	l := s.lock(repo)
	l.Lock()
	return l.Unlock
}

// packStat counts a mirror's packs and their bytes.
func packStat(dir string) (n int, bytes int64) {
	found, err := filepath.Glob(filepath.Join(dir, "objects", "pack", "*.pack"))
	if err != nil {
		return 0, 0
	}
	for _, p := range found {
		if info, serr := os.Stat(p); serr == nil {
			n++
			bytes += info.Size()
		}
	}
	return n, bytes
}

// Compact combines the packs of the mirror of repo with the default
// reserve. No object is lost and no ref is touched.
func (s *Store) Compact(ctx context.Context, repo string) (CompactResult, error) {
	return s.compact(ctx, repo, DefaultCompactReserve)
}

func (s *Store) compact(ctx context.Context, repo string, reserve int64) (CompactResult, error) {
	res := CompactResult{Repo: repo}
	dir, err := s.Dir(repo)
	if err != nil {
		return res, err
	}
	release := s.exclusive(repo)
	defer release()

	res.PacksBefore, res.BytesBefore = packStat(dir)
	free, err := freeBytes(dir)
	if err != nil {
		return res, err
	}
	if free < reserve {
		return res, fmt.Errorf("%w: %s has %d bytes free, the reserve is %d", ErrLowDisk, repo, free, reserve)
	}

	// Stopped when free space reaches the reserve: git writes the new pack
	// beside the old ones, and a disk it filled would stop the ledger.
	runCtx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		tick := time.NewTicker(compactWatch)
		defer tick.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-tick.C:
				if now, ferr := freeBytes(dir); ferr == nil && now < reserve {
					stop(fmt.Errorf("%w: %s fell to %d bytes free while compacting, the reserve is %d", ErrLowDisk, repo, now, reserve))
					return
				}
			}
		}
	}()

	// One thread and a bounded window: the core serves signing on the same
	// host. No bitmap: nothing fetches from a mirror.
	args := gitArgs(dir,
		"-c", "pack.threads=1", "-c", "pack.windowMemory=128m", "-c", "repack.writeBitmaps=false",
		"repack", "--geometric=2", "-d", "-q")
	cmd := exec.CommandContext(runCtx, "git", args...)
	cmd.Env = s.gitEnv()
	// Asked to stop, so git removes its own temporary pack; killed only if
	// it does not.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 30 * time.Second
	out, runErr := cmd.CombinedOutput()
	stop(nil)
	<-watched

	// Whatever a stopped git left: with the mirror held alone, a temporary
	// file in its pack directory is this run's.
	for _, pattern := range []string{"tmp_pack_*", "tmp_idx_*", ".tmp-*"} {
		left, gerr := filepath.Glob(filepath.Join(dir, "objects", "pack", pattern))
		if gerr != nil {
			continue
		}
		for _, f := range left {
			_ = os.Remove(f)
		}
	}
	res.PacksAfter, res.BytesAfter = packStat(dir)
	if runErr != nil {
		if cause := context.Cause(runCtx); cause != nil && errors.Is(cause, ErrLowDisk) {
			return res, cause
		}
		return res, fmt.Errorf("mirror: compacting %s: %w: %s", repo, runErr, strings.TrimSpace(string(out)))
	}
	return res, nil
}

// CompactAll compacts every mirror that holds at least opts.MinPacks packs,
// one at a time, and answers what it did. One mirror's failure does not
// stop the pass; the errors are joined.
func (s *Store) CompactAll(ctx context.Context, opts CompactOptions) ([]CompactResult, error) {
	if opts.MinPacks <= 0 {
		opts.MinPacks = DefaultCompactMinPacks
	}
	if opts.ReserveBytes <= 0 {
		opts.ReserveBytes = DefaultCompactReserve
	}
	repos, err := s.Repos()
	if err != nil {
		return nil, err
	}
	var (
		done []CompactResult
		errs []error
	)
	for _, repo := range repos {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		dir, derr := s.Dir(repo)
		if derr != nil {
			continue
		}
		if n, _ := packStat(dir); n < opts.MinPacks {
			continue
		}
		res, cerr := s.compact(ctx, repo, opts.ReserveBytes)
		if cerr != nil {
			errs = append(errs, cerr)
			continue
		}
		done = append(done, res)
	}
	return done, errors.Join(errs...)
}
