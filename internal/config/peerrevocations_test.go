package config

import (
	"strings"
	"testing"
	"time"
)

// VOUCHRYX_PEER_REVOCATIONS (invariant 36): every peer names the file its
// signed revocation list is written to, or `unread`, and nothing else.

func peerLine(t *testing.T) string {
	t.Helper()
	return peerIss + "|" + ourIssue + "|" + jwksFile(t, "forge-1") + "|peer"
}

func TestAPeerRevocationsLineIsReadAsPathOrUnread(t *testing.T) {
	for want, line := range map[string]string{
		"/run/peers/forge.jws": peerIss + "|/run/peers/forge.jws",
		"":                     peerIss + "|" + UnreadMarker,
	} {
		env := peerEnv(t, peerLine(t))
		env[PeerRevocationsVar] = line
		withEnv(t, env, func() {
			c, err := FromEnv()
			if err != nil {
				t.Fatalf("%q was refused: %v", line, err)
			}
			if len(c.PeerRevocations) != 1 || c.PeerRevocations[0].Iss != peerIss || c.PeerRevocations[0].Path != want ||
				c.PeerRevocations[0].Unread != (want == "") || c.PeerUnread(peerIss) != (want == "") {
				t.Fatalf("%q read as %+v", line, c.PeerRevocations)
			}
			if c.PeerListReload != DefaultPeerListReload {
				t.Fatalf("the reread interval is %v", c.PeerListReload)
			}
		})
	}
}

func TestAPeerIssuerWithNoRevocationsLineRefusesToStart(t *testing.T) {
	env := peerEnv(t, peerLine(t))
	delete(env, PeerRevocationsVar)
	withEnv(t, env, func() {
		_, err := FromEnv()
		if err == nil || !strings.Contains(err.Error(), PeerRevocationsVar) || !strings.Contains(err.Error(), peerIss) {
			t.Fatalf("a peer with no revocations line started: %v", err)
		}
	})
}

func TestAMalformedPeerRevocationsLineRefusesToStart(t *testing.T) {
	for name, spec := range map[string]string{
		"no separator":          peerIss,
		"no file":               peerIss + "|",
		"no issuer":             "|/run/peers/forge.jws",
		"a relative path":       peerIss + "|peers/forge.jws",
		"a third field":         peerIss + "|/run/peers/forge.jws|extra",
		"the marker misspelled": peerIss + "|Unread",
		"the peer twice":        peerIss + "|/a.jws\n" + peerIss + "|unread",
		"a line for no peer":    peerIss + "|unread\nhttps://vouchryx.other.example|unread",
		"a line for a cluster":  peerIss + "|unread\n" + "https://k8s.acme.example|/a.jws",
	} {
		env := peerEnv(t, peerLine(t))
		env[PeerRevocationsVar] = spec
		withEnv(t, env, func() {
			if _, err := FromEnv(); err == nil || !strings.Contains(err.Error(), PeerRevocationsVar) {
				t.Fatalf("%s: started with %q: %v", name, spec, err)
			}
		})
	}
}

func TestAPeerRevocationsLineWithNoPeerRefusesToStart(t *testing.T) {
	env := baseXAAEnv(t)
	env["VOUCHRYX_WORKLOAD_ISSUERS"] = ""
	env[PeerRevocationsVar] = peerIss + "|/run/peers/forge.jws"
	withEnv(t, env, func() {
		if _, err := FromEnv(); err == nil || !strings.Contains(err.Error(), "not a `|peer` line") {
			t.Fatalf("a revocations line with no peer started: %v", err)
		}
	})
}

func TestThePeerListReloadIsReadAndAMalformedOneRefusesToStart(t *testing.T) {
	for raw, want := range map[string]time.Duration{"1": time.Second, "30": 30 * time.Second, "": DefaultPeerListReload} {
		env := peerEnv(t, peerLine(t))
		env[PeerRevocationsReloadVar] = raw
		withEnv(t, env, func() {
			c, err := FromEnv()
			if err != nil || c.PeerListReload != want {
				t.Fatalf("%q read as %v, %v", raw, c.PeerListReload, err)
			}
		})
	}
	for _, raw := range []string{"0", "31", "-1", "3s", "1.5", "9223372037", "99999999999999999999"} {
		env := peerEnv(t, peerLine(t))
		env[PeerRevocationsReloadVar] = raw
		withEnv(t, env, func() {
			if _, err := FromEnv(); err == nil || !strings.Contains(err.Error(), PeerRevocationsReloadVar) {
				t.Fatalf("%q started: %v", raw, err)
			}
		})
	}
	env := baseXAAEnv(t)
	env["VOUCHRYX_WORKLOAD_ISSUERS"], env[PeerRevocationsVar] = "", ""
	env[PeerRevocationsReloadVar] = "3"
	withEnv(t, env, func() {
		if _, err := FromEnv(); err == nil || !strings.Contains(err.Error(), PeerRevocationsReloadVar) {
			t.Fatalf("the interval with no peer started: %v", err)
		}
	})
}
