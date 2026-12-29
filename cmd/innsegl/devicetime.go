// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"regexp"
	"time"
)

// deviceTimes passes what a command prints on to w, with every time in it
// shown in zone. Some of that text comes from the core, which writes UTC and
// does not know the reader's zone, so the last step before the reader is the
// one place that can. Only what a person reads goes through it.
//
// Each Write must be whole lines, which is what fmt.Fprintf makes: a time
// split across two is passed on as it is.
type deviceTimes struct {
	w    io.Writer
	zone *time.Location
}

func (d deviceTimes) Write(p []byte) (int, error) {
	if _, err := io.WriteString(d.w, timesIn(d.zone, string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// timeInText is an RFC 3339 time standing in a sentence: at the start of it,
// or after a space or an opening bracket. One inside a path is part of a name.
var timeInText = regexp.MustCompile(`(^|[\s(])(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))\b`)

// timesIn is text with each time in it shown in zone, with the offset: the
// same second, and still RFC 3339. What does not parse is left as it is.
func timesIn(zone *time.Location, text string) string {
	return timeInText.ReplaceAllStringFunc(text, func(found string) string {
		m := timeInText.FindStringSubmatch(found)
		at, err := time.Parse(time.RFC3339, m[2])
		if err != nil {
			return found
		}
		return m[1] + at.In(zone).Format(time.RFC3339)
	})
}
