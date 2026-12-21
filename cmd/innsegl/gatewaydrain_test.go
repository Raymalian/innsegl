// SPDX-License-Identifier: Apache-2.0

package main

import (
	"slices"
	"testing"
)

// A closing gateway waits for the recordings it started BEFORE it closes
// what they write to (#775): the ledger connection is one of its closers.
func TestAClosingGatewayWaitsForItsRecordingsBeforeItClosesAnything(t *testing.T) {
	var order []string
	g := &runningGateway{
		drainRecordings: func() { order = append(order, "recordings finished") },
		closers: []func(){
			func() { order = append(order, "ledger closed") },
			func() { order = append(order, "store closed") },
		},
	}
	g.Close()
	want := []string{"recordings finished", "ledger closed", "store closed"}
	if !slices.Equal(order, want) {
		t.Fatalf("Close ran %v, want %v", order, want)
	}
	// Close is called twice on some paths; the wait runs once.
	g.Close()
	if !slices.Equal(order, want) {
		t.Fatalf("a second Close ran %v, want nothing more than %v", order, want)
	}
}
