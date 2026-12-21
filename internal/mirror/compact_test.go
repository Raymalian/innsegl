// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"innsegl.dev/innsegl/internal/commitpath"
)

// RM-385 (#738, ADR-0096): a mirror is compacted, and loses nothing by it.
//
// MEASURED on a running core: 2026-12-19 the mirror volume held 26 GB, and
// 2026-12-21 38.6 GB, when it filled the disk and the ledger refused every
// append. Each push is kept as its own pack, objects two pushes share are
// stored in both, and nothing ever combined them.

// packs answers the pack files of the mirror of tRepo.
func packs(t *testing.T, store *Store) []string {
	t.Helper()
	dir, err := store.Dir(tRepo)
	if err != nil {
		t.Fatal(err)
	}
	found, err := filepath.Glob(filepath.Join(dir, "objects", "pack", "*.pack"))
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// manyPacks fills the mirror of tRepo the way a working day does: n pushes
// of one growing history, each kept as its own pack holding the whole
// history again. It answers every ref and what it points at, and one object
// no ref reaches.
func manyPacks(t *testing.T, store *Store, n int) (refs map[string]string, unreachable string) {
	t.Helper()
	mdir, err := store.Ensure(t.Context(), tRepo)
	if err != nil {
		t.Fatal(err)
	}
	client, _, _ := clientRepo(t)
	refs = map[string]string{}
	parent := tGit(t, client, "rev-parse", "HEAD")
	for i := range n {
		if werr := os.WriteFile(filepath.Join(client, "a.txt"), []byte(strings.Repeat(fmt.Sprintf("line %d\n", i), 200)), 0o600); werr != nil {
			t.Fatal(werr)
		}
		tGit(t, client, "add", "a.txt")
		commit := tGit(t, client, "commit-tree", "-p", parent, "-m", fmt.Sprintf("snapshot %d", i), tGit(t, client, "write-tree"))
		parent = commit
		// Every object the commit reaches, in a pack of its own: what a
		// push whose client sent the whole history again leaves behind.
		packFrom(t, client, mdir, commit+"\n", "--revs")
		ref := commitpath.StagingRef(tInstallation, fmt.Sprintf("toolu_01compacttest%09d", i))
		tGit(t, mdir, "update-ref", ref, commit)
		refs[ref] = commit
	}
	// An object no ref reaches: a mirror is an evidence store, and what it
	// holds is kept whether or not anything names it.
	if werr := os.WriteFile(filepath.Join(client, "orphan.txt"), []byte("kept though nothing names it\n"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	unreachable = tGit(t, client, "hash-object", "-w", "orphan.txt")
	packFrom(t, client, mdir, unreachable+"\n")
	return refs, unreachable
}

// packFrom writes one pack into the mirror holding the objects stdin names
// in the client repository.
func packFrom(t *testing.T, client, mdir, stdin string, flags ...string) {
	t.Helper()
	in := filepath.Join(t.TempDir(), "objects")
	if err := os.WriteFile(in, []byte(stdin), 0o600); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"pack-objects", "-q"}, flags...)
	args = append(args, filepath.Join(mdir, "objects", "pack", "pack"))
	cmd := tCommand(t, client, args...)
	f, err := os.Open(in)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	cmd.Stdin = f
	if out, rerr := cmd.CombinedOutput(); rerr != nil {
		t.Fatalf("git pack-objects: %v: %s", rerr, out)
	}
}

// tCommand is tGitErr's command, for a caller that sets its own stdin.
func tCommand(t *testing.T, dir string, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+filepath.Join(dir, "no-global-gitconfig"),
		"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@innsegl.invalid",
		"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@innsegl.invalid",
		"GIT_TERMINAL_PROMPT=0",
	)
	return cmd
}

func allRefs(t *testing.T, store *Store) string {
	t.Helper()
	dir, err := store.Dir(tRepo)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(tGit(t, dir, "for-each-ref", "--format=%(refname) %(objectname)"), "\n")
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func TestRM385CompactingAMirrorLeavesFewerPacksAndLosesNothing(t *testing.T) {
	store := newStore(t)
	refs, unreachable := manyPacks(t, store, 12)
	dir, err := store.Dir(tRepo)
	if err != nil {
		t.Fatal(err)
	}
	before := packs(t, store)
	if len(before) < 12 {
		t.Fatalf("the fixture left %d packs, want at least 12", len(before))
	}
	refsBefore := allRefs(t, store)

	got, err := store.Compact(t.Context(), tRepo)
	if err != nil {
		t.Fatalf("Compact: %v", err)
	}

	after := packs(t, store)
	if len(after) >= len(before) || len(after) > 2 {
		t.Errorf("%d packs before, %d after; want them combined", len(before), len(after))
	}
	if got.PacksBefore != len(before) || got.PacksAfter != len(after) {
		t.Errorf("Compact reported %d -> %d packs, the mirror has %d -> %d", got.PacksBefore, got.PacksAfter, len(before), len(after))
	}
	if got.BytesAfter >= got.BytesBefore {
		t.Errorf("Compact reported %d -> %d bytes; the packs repeated one history and should shrink", got.BytesBefore, got.BytesAfter)
	}
	if now := allRefs(t, store); now != refsBefore {
		t.Errorf("the refs changed:\nbefore:\n%s\nafter:\n%s", refsBefore, now)
	}
	for ref, commit := range refs {
		if out, lerr := tGitErr(t, dir, "rev-list", "--objects", ref); lerr != nil {
			t.Errorf("%s (%s) is no longer readable in full: %v: %s", ref, commit, lerr, out)
		}
	}
	if out, cerr := tGitErr(t, dir, "cat-file", "-e", unreachable); cerr != nil {
		t.Errorf("the object no ref reaches is gone: %v: %s", cerr, out)
	}
	if out, ferr := tGitErr(t, dir, "fsck", "--full", "--no-dangling"); ferr != nil {
		t.Errorf("git fsck after compacting: %v: %s", ferr, out)
	}
	left, err := filepath.Glob(filepath.Join(dir, "objects", "pack", "*tmp*"))
	if err != nil || len(left) != 0 {
		t.Errorf("temporary files left in the mirror: %v (%v)", left, err)
	}
}

func TestRM385CompactAllLeavesASmallMirrorAlone(t *testing.T) {
	store := newStore(t)
	manyPacks(t, store, 3)
	before := packs(t, store)

	done, err := store.CompactAll(t.Context(), CompactOptions{MinPacks: 10})
	if err != nil {
		t.Fatalf("CompactAll: %v", err)
	}
	if len(done) != 0 {
		t.Errorf("CompactAll compacted %v; a mirror under the threshold is left alone", done)
	}
	if after := packs(t, store); len(after) != len(before) {
		t.Errorf("%d packs before, %d after; want them untouched", len(before), len(after))
	}

	done, err = store.CompactAll(t.Context(), CompactOptions{MinPacks: 2})
	if err != nil {
		t.Fatalf("CompactAll: %v", err)
	}
	if len(done) != 1 || done[0].Repo != tRepo {
		t.Errorf("CompactAll compacted %v; want %s", done, tRepo)
	}
}

// A push that arrives while its mirror is being compacted waits and then
// lands whole; a compaction that starts during a push waits for it.
func TestRM385APushAndACompactionOfOneMirrorNeverOverlap(t *testing.T) {
	store := newStore(t)
	srv := served(t, store, tInstallation, scope{tInstallation, tRepo, nil}, 0)
	client, commit, _ := clientRepo(t)
	ref := commitpath.StagingRef(tInstallation, tToolUseID)
	if _, err := store.Ensure(t.Context(), tRepo); err != nil {
		t.Fatal(err)
	}

	release := store.exclusive(tRepo) // what Compact holds while it runs
	pushed := make(chan error, 1)
	go func() {
		out, err := tGitErr(t, client, "push", "--no-verify", remoteURL(srv, tRepo), "+"+commit+":"+ref)
		if err != nil {
			err = fmt.Errorf("%w: %s", err, out)
		}
		pushed <- err
	}()
	select {
	case err := <-pushed:
		t.Fatalf("the push finished while the mirror was held for compaction (%v)", err)
	case <-time.After(500 * time.Millisecond):
	}
	if _, held := refIn(t, store, ref); held {
		t.Fatal("the ref moved while the mirror was held for compaction")
	}
	release()
	select {
	case err := <-pushed:
		if err != nil {
			t.Fatalf("the push that waited was lost: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the push never finished after the compaction let go")
	}
	if got, ok := refIn(t, store, ref); !ok || got != commit {
		t.Fatalf("after the wait the mirror's %s = %q (present %v), want %s", ref, got, ok, commit)
	}

	// The other direction: a compaction waits for a push in flight.
	receiving := store.shared(tRepo) // what a receive holds while git runs
	compacted := make(chan error, 1)
	go func() {
		_, err := store.Compact(t.Context(), tRepo)
		compacted <- err
	}()
	select {
	case err := <-compacted:
		t.Fatalf("the compaction finished while a push was in flight (%v)", err)
	case <-time.After(500 * time.Millisecond):
	}
	receiving()
	select {
	case err := <-compacted:
		if err != nil {
			t.Fatalf("Compact after the push: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the compaction never ran after the push let go")
	}
}

// A compaction that would take the disk below the reserve is stopped, and
// the mirror is as it was: the packs, the refs, and no temporary file.
func TestRM385ACompactionStopsBeforeTheDiskIsFull(t *testing.T) {
	store := newStore(t)
	manyPacks(t, store, 6)
	dir, err := store.Dir(tRepo)
	if err != nil {
		t.Fatal(err)
	}
	before := packs(t, store)
	refsBefore := allRefs(t, store)

	// A reserve no disk has free: the check refuses before git starts.
	_, err = store.CompactAll(t.Context(), CompactOptions{MinPacks: 2, ReserveBytes: 1 << 62})
	if err == nil || !strings.Contains(err.Error(), "free") {
		t.Fatalf("CompactAll with an impossible reserve = %v; want it to say how little is free", err)
	}
	if after := packs(t, store); len(after) != len(before) {
		t.Errorf("%d packs before, %d after a refused compaction", len(before), len(after))
	}
	if now := allRefs(t, store); now != refsBefore {
		t.Errorf("the refs changed after a refused compaction")
	}
	if left, gerr := filepath.Glob(filepath.Join(dir, "objects", "pack", "*tmp*")); gerr != nil || len(left) != 0 {
		t.Errorf("temporary files left in the mirror: %v (%v)", left, gerr)
	}
}
