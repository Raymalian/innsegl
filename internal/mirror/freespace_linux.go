// SPDX-License-Identifier: Apache-2.0

package mirror

import (
	"fmt"
	"math"
	"syscall"
)

// freeBytes is the space an unprivileged process may still write under dir.
func freeBytes(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, fmt.Errorf("mirror: reading free space of %s: %w", dir, err)
	}
	if st.Bsize <= 0 || st.Bavail > math.MaxInt64/uint64(st.Bsize) {
		return math.MaxInt64, nil
	}
	return int64(st.Bavail) * st.Bsize, nil //nolint:gosec // G115: bounded by the check above
}
