// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"innsegl.dev/innsegl/internal/mirror"
)

// RM-385 (#738, ADR-0096): the core compacts its mirrors by itself.

func compactEnv(kv map[string]string) func(string) string {
	return func(k string) string { return kv[k] }
}

func TestRM385TheCompactorIsOnByDefaultAndReadsItsSettings(t *testing.T) {
	store, err := mirror.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c, err := newMirrorCompactor(store, compactEnv(nil), newServeLog(&bytes.Buffer{}))
	if err != nil || c == nil {
		t.Fatalf("with nothing set: %v, %v; want a compactor", c, err)
	}
	if c.interval != time.Hour || c.opts.MinPacks != mirror.DefaultCompactMinPacks || c.opts.ReserveBytes != mirror.DefaultCompactReserve {
		t.Errorf("defaults = every %s, from %d packs, reserve %d", c.interval, c.opts.MinPacks, c.opts.ReserveBytes)
	}

	c, err = newMirrorCompactor(store, compactEnv(map[string]string{
		envMirrorCompactInterval: "15m", envMirrorCompactMinPacks: "5", envMirrorCompactReserveMB: "512",
	}), newServeLog(&bytes.Buffer{}))
	if err != nil || c == nil {
		t.Fatalf("with all three set: %v, %v", c, err)
	}
	if c.interval != 15*time.Minute || c.opts.MinPacks != 5 || c.opts.ReserveBytes != 512<<20 {
		t.Errorf("settings = every %s, from %d packs, reserve %d", c.interval, c.opts.MinPacks, c.opts.ReserveBytes)
	}

	if c, err = newMirrorCompactor(store, compactEnv(map[string]string{envMirrorCompactInterval: "0"}), nil); err != nil || c != nil {
		t.Errorf("interval 0 = %v, %v; want no compactor and no error", c, err)
	}
	if c, err = newMirrorCompactor(nil, compactEnv(nil), nil); err != nil || c != nil {
		t.Errorf("no mirror = %v, %v; want no compactor and no error", c, err)
	}
	for name, kv := range map[string]map[string]string{
		"an interval that is not a duration": {envMirrorCompactInterval: "hourly"},
		"an interval under a minute":         {envMirrorCompactInterval: "5s"},
		"a pack count that is not a number":  {envMirrorCompactMinPacks: "few"},
		"a pack count under two":             {envMirrorCompactMinPacks: "1"},
		"a reserve that is not a number":     {envMirrorCompactReserveMB: "2GB"},
	} {
		if _, err := newMirrorCompactor(store, compactEnv(kv), nil); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestRM385APassLogsWhatItDidAndAFailureDoesNotStopTheLoop(t *testing.T) {
	var out bytes.Buffer
	var passes atomic.Int32
	c := &mirrorCompactor{
		interval: time.Hour, log: newServeLog(&out),
		pass: func(context.Context, mirror.CompactOptions) ([]mirror.CompactResult, error) {
			passes.Add(1)
			return []mirror.CompactResult{{
				Repo: "github.com/acme/widgets", PacksBefore: 40, PacksAfter: 1, BytesBefore: 9000, BytesAfter: 1000,
			}}, errors.New("github.com/acme/other: too little disk is free")
		},
	}
	c.once(t.Context())
	logged := out.String()
	for _, want := range []string{"github.com/acme/widgets", "packs_before=40", "packs_after=1", "bytes_before=9000", "bytes_after=1000", "too little disk is free"} {
		if !strings.Contains(logged, want) {
			t.Errorf("the log does not say %q:\n%s", want, logged)
		}
	}

	// The loop makes a pass at once, and stops with its context.
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); c.run(ctx) }()
	deadline := time.After(5 * time.Second)
	for passes.Load() < 2 {
		select {
		case <-deadline:
			t.Fatal("the loop made no pass at start")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not stop with its context")
	}
}
