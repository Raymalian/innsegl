// SPDX-License-Identifier: Apache-2.0

package gateway

// Results that reach the gateway before their call: GW-026, ADR-0106.
//
// A call the gateway relays live is always seen before its result, because
// the harness learns of the call from the gateway. A call that arrives
// through the client journal (ADR-0068) has no such order: the exchange
// whose reply made the call is delivered after the fact, and the request
// carrying the call's result may have passed through live before it. A
// result with no call known had nothing to pair with and was dropped. When
// the conversation then sent nothing further (a subagent that had finished,
// a history that was compacted) the result was never offered again, and the
// call was recorded input-only a day later (ADR-0104) although its result
// had been seen.
//
// So a result whose call this gateway has never observed is kept, bounded,
// and a call that arrives from the journal takes it.
//
// # Never observed, not already recorded
//
// Every request resends the whole conversation, so the result of a call
// recorded long ago also finds nothing pending. The two are told apart by the
// stored observations (CallStateStore), which keep every call ever observed,
// recorded or not: a result is kept only when the store holds nothing for its
// call. A recorder with no store cannot tell them apart and keeps nothing.
//
// # Bounds
//
// A result is a harness's assertion, as a call is, so what is kept is capped
// by count and by size, oldest out first, and a kept result is used only for
// a bounded time. It is held in memory: after a restart the next request of
// the conversation offers its results again, and one that sends no further
// request has lost the pairing, as before this change.

import "time"

const (
	// DefaultMaxEarlyResults bounds how many early results are kept.
	DefaultMaxEarlyResults = 1024
	// DefaultMaxEarlyResultBytes bounds their content, taken together. One
	// result may be as large as maxToolResultContentBytes; a result larger
	// than this bound is not kept.
	DefaultMaxEarlyResultBytes = 32 << 20
	// DefaultEarlyResultFor is how long a kept result may still be paired:
	// the time after which its call would have been recorded without it
	// (ADR-0104), so keeping it longer pairs nothing.
	DefaultEarlyResultFor = 24 * time.Hour
)

type earlyResult struct {
	result observedToolResult
	at     time.Time
}

// earlyResults is the bounded set of results kept for a call not yet
// observed. It has no lock of its own: ToolCallRecorder.mu guards it.
type earlyResults struct {
	held     map[pendingKey]earlyResult
	order    []pendingKey // oldest first; kept in sync with held's keys.
	bytes    int
	max      int
	maxBytes int
	keep     time.Duration
}

func newEarlyResults(maxResults, maxBytes int, keep time.Duration) *earlyResults {
	if maxResults <= 0 {
		maxResults = DefaultMaxEarlyResults
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxEarlyResultBytes
	}
	if keep <= 0 {
		keep = DefaultEarlyResultFor
	}
	return &earlyResults{held: make(map[pendingKey]earlyResult), max: maxResults, maxBytes: maxBytes, keep: keep}
}

// remember keeps res for key unless it is already kept or cannot fit.
func (e *earlyResults) remember(key pendingKey, res observedToolResult, now time.Time) {
	e.expire(now)
	if _, kept := e.held[key]; kept {
		return
	}
	size := len(res.Content)
	if size > e.maxBytes {
		return
	}
	for len(e.order) > 0 && (len(e.order) >= e.max || e.bytes+size > e.maxBytes) {
		e.drop(e.order[0])
	}
	e.held[key] = earlyResult{result: res, at: now}
	e.order = append(e.order, key)
	e.bytes += size
}

// take removes and answers the result kept for key, if one still is.
func (e *earlyResults) take(key pendingKey, now time.Time) (observedToolResult, bool) {
	e.expire(now)
	kept, ok := e.held[key]
	if !ok {
		return observedToolResult{}, false
	}
	e.drop(key)
	return kept.result, true
}

func (e *earlyResults) count(now time.Time) int {
	e.expire(now)
	return len(e.held)
}

// expire drops every result kept for longer than the bound. Results are
// kept in arrival order, so the expired ones are at the front.
func (e *earlyResults) expire(now time.Time) {
	for len(e.order) > 0 {
		oldest := e.order[0]
		if now.Sub(e.held[oldest].at) < e.keep {
			return
		}
		e.drop(oldest)
	}
}

func (e *earlyResults) drop(key pendingKey) {
	kept, ok := e.held[key]
	if !ok {
		return
	}
	e.bytes -= len(kept.result.Content)
	delete(e.held, key)
	e.order = removePendingKey(e.order, key)
}

// EarlyResultCount is how many results are kept for a call not yet observed.
func (r *ToolCallRecorder) EarlyResultCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.early.count(time.Now())
}

// resultBeforeCallNote is the recorded body's note for a call paired with a
// result that reached the gateway first.
const resultBeforeCallNote = "the result of this tool_use reached the gateway before the call did: " +
	"the call arrived later, from the client journal"
