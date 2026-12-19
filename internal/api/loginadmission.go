// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	loginSourceLimit  = 5
	loginProcessLimit = 120
	loginRateWindow   = time.Minute
)

type loginLimiter struct {
	mu       sync.Mutex
	until    time.Time
	admitted int
	sources  map[netip.Addr]int
}

// allow meters the directly connected peer. Forwarding headers are not a
// trusted source of identity. Group IPv6 peers by /64 so a client rotating
// interface addresses stays within the same allowance.
func (l *loginLimiter) allow(remoteAddr string, now time.Time) time.Duration {
	peer := loginPeer(remoteAddr)
	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(l.until) {
		l.until = now.Add(loginRateWindow)
		l.admitted = 0
		l.sources = make(map[netip.Addr]int)
	}
	if l.admitted >= loginProcessLimit || l.sources[peer] >= loginSourceLimit {
		return l.until.Sub(now)
	}
	// Only admitted requests allocate entries, so the process limit also
	// bounds the source map.
	l.admitted++
	l.sources[peer]++
	return 0
}

func loginPeer(remoteAddr string) netip.Addr {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	peer = peer.Unmap()
	if peer.Is6() {
		return netip.PrefixFrom(peer, 64).Masked().Addr()
	}
	return peer
}
