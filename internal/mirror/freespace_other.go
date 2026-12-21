// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package mirror

import (
	"fmt"
	"math"
	"syscall"
)

// freeBytes is the space an unprivileged process may still write under dir.
// The core runs on Linux; this is for a development machine and its tests.
func freeBytes(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, fmt.Errorf("mirror: reading free space of %s: %w", dir, err)
	}
	size := uint64(st.Bsize)
	if size == 0 || st.Bavail > math.MaxInt64/size {
		return math.MaxInt64, nil
	}
	return int64(st.Bavail * size), nil //nolint:gosec // G115: bounded by the check above
}
