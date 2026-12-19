package config

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// PeerRevocationsVar names, per peer site (a `|peer` line of
// VOUCHRYX_WORKLOAD_ISSUERS, invariant 34), where that site's signed revocation
// list is read from (invariant 36): `iss|/path/to/file`, or `iss|unread` for a
// peer whose list this site has decided not to read.
const PeerRevocationsVar = "VOUCHRYX_PEER_REVOCATIONS"

// PeerRevocationsReloadVar is how often each peer's file is read again.
const PeerRevocationsReloadVar = "VOUCHRYX_PEER_REVOCATIONS_RELOAD_SECONDS"

// UnreadMarker is the second field of a peer whose list is not read.
const UnreadMarker = "unread"

// DefaultPeerListReload is how often a peer's file is read again. Three seconds,
// the window the doors poll this site's own list with, so a revocation at the
// peer reaches a refusal here in about the peer's one-second signing cache, the
// carrier's interval and this one.
const DefaultPeerListReload = 3 * time.Second

// maxPeerListReloadSeconds keeps a reread well inside the list's maximum age
// (peerlist.MaxAge, a minute): a list read less often than that would read
// stale between two good reads and refuse every peer agent in the gap.
const maxPeerListReloadSeconds = 30

// PeerRevocation is one line of VOUCHRYX_PEER_REVOCATIONS.
type PeerRevocation struct {
	Iss string
	// Path is the file the carrier writes; empty when Unread.
	Path string
	// Unread is the operator's explicit decision not to read this peer's list:
	// a revocation at that site does not reach this one, said at every start.
	Unread bool
}

// parsePeerRevocations reads VOUCHRYX_PEER_REVOCATIONS against the workload
// issuers. Every peer has exactly one line, and no line names anything but a
// peer, or the start is refused (invariant 8): a peer with no line would be a
// site whose revocations this one silently ignores, and a line for an issuer
// that is not a peer would be a list nothing ever asks.
func parsePeerRevocations(spec string, workloads []Issuer) ([]PeerRevocation, error) {
	peers := map[string]bool{}
	for _, w := range workloads {
		if w.Peer {
			peers[w.Iss] = true
		}
	}
	var out []PeerRevocation
	lines := map[string]bool{}
	files := map[string]string{}
	for _, line := range splitLines(spec) {
		iss, where, ok := strings.Cut(line, "|")
		iss, where = strings.TrimSpace(iss), strings.TrimSpace(where)
		if !ok || iss == "" || where == "" || strings.Contains(where, "|") {
			return nil, fmt.Errorf("%s entry %q is not `iss|path` or `iss|%s`", PeerRevocationsVar, line, UnreadMarker)
		}
		if !peers[iss] {
			return nil, fmt.Errorf("%s names %s, which is not a `|peer` line of VOUCHRYX_WORKLOAD_ISSUERS; "+
				"only a peer site's agents are asked a peer's list", PeerRevocationsVar, iss)
		}
		if lines[iss] {
			return nil, fmt.Errorf("%s names %s twice; a peer has one list", PeerRevocationsVar, iss)
		}
		lines[iss] = true
		p := PeerRevocation{Iss: iss}
		switch {
		case where == UnreadMarker:
			p.Unread = true
		case !filepath.IsAbs(where):
			return nil, fmt.Errorf("%s entry for %s names %q; the file is an absolute path, so the "+
				"carrier and this service cannot disagree about which file it is", PeerRevocationsVar, iss, where)
		default:
			p.Path = filepath.Clean(where)
			if other, taken := files[p.Path]; taken {
				return nil, fmt.Errorf("%s names %s for both %s and %s; a file holds one peer's list, and each "+
					"would refuse the other's", PeerRevocationsVar, p.Path, other, iss)
			}
			files[p.Path] = iss
		}
		out = append(out, p)
	}
	for iss := range peers {
		if !lines[iss] {
			return nil, fmt.Errorf("VOUCHRYX_WORKLOAD_ISSUERS marks %s a peer and %s has no line for it; "+
				"name the file its signed revocation list is written to, or `%s|%s` to decide in the open "+
				"that a revocation at that site does not reach this one", iss, PeerRevocationsVar, iss, UnreadMarker)
		}
	}
	return out, nil
}

// peerListReloadFromEnv reads VOUCHRYX_PEER_REVOCATIONS_RELOAD_SECONDS: unset is
// DefaultPeerListReload; anything but a whole number of seconds from 1 to 30
// refuses the start, compared before it is multiplied into a duration
// (invariant 16). Zero is refused rather than read as "never": a list never
// read again goes stale in a minute and refuses every peer agent after it.
func peerListReloadFromEnv(raw string, set bool) (time.Duration, error) {
	if !set || raw == "" {
		return DefaultPeerListReload, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 1 || n > maxPeerListReloadSeconds {
		return 0, fmt.Errorf("%s is %q; it must be a whole number of seconds from 1 to %d, inside the "+
			"minute a peer's list may age before it refuses", PeerRevocationsReloadVar, raw, maxPeerListReloadSeconds)
	}
	return time.Duration(n) * time.Second, nil
}

// PeerUnread reports whether the operator marked this peer's list `unread`.
func (c Config) PeerUnread(iss string) bool {
	for _, p := range c.PeerRevocations {
		if p.Iss == iss {
			return p.Unread
		}
	}
	return false
}
