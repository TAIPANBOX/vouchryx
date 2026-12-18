package config

import (
	"strings"
	"testing"
)

// VOUCHRYX_WORKLOAD_ISSUERS takes an optional fourth field, `peer`, that marks
// an issuer as another site's vouchryx (CLAUDE.md invariant 34). A three-field
// line parses exactly as it always did. A peer line is narrower than an
// ordinary one at the start too: it names another service, it mints for this
// one, and it is the only line for its issuer, because a second line for the
// same issuer would be found first and ask none of the peer rules.

const (
	peerIss  = "https://vouchryx.forge.example"
	ourIssue = "https://vouchryx.acme.example" // baseXAAEnv's VOUCHRYX_ISSUER
)

func peerEnv(t *testing.T, line string) map[string]string {
	t.Helper()
	env := baseXAAEnv(t)
	env["VOUCHRYX_WORKLOAD_ISSUERS"] = line
	// Every peer names its signed revocation list (invariant 36); these
	// tests are about the peer line, so the list is the explicit `unread`.
	if strings.HasSuffix(line, "|peer") {
		env[PeerRevocationsVar] = strings.SplitN(line, "|", 2)[0] + "|" + UnreadMarker
	} else {
		env[PeerRevocationsVar] = "" // withEnv's values outlive one call inside a test
	}
	return env
}

func TestAPeerMarkedWorkloadIssuerIsReadAsPeer(t *testing.T) {
	withEnv(t, peerEnv(t, peerIss+"|"+ourIssue+"|"+jwksFile(t, "forge-1")+"|peer"), func() {
		c, err := FromEnv()
		if err != nil {
			t.Fatalf("a peer line was refused: %v", err)
		}
		w, ok := c.FindWorkloadIssuer(peerIss)
		if !ok || !w.Peer {
			t.Fatalf("the line ends in |peer and the issuer is not a peer: %+v %v", w, ok)
		}
		if w.Iss != peerIss || w.Audience != ourIssue || len(w.Keys.Keys) != 1 {
			t.Fatalf("the marker changed what the line means: %+v", w)
		}
		if _, trusted := c.FindIssuer(peerIss); trusted {
			t.Fatal("a peer workload issuer became a trusted issuer for the exchange grant")
		}
	})
	withEnv(t, peerEnv(t, peerIss+"|"+ourIssue+"|"+jwksFile(t, "forge-1")), func() {
		c, err := FromEnv()
		if err != nil {
			t.Fatalf("a three-field workload line stopped parsing: %v", err)
		}
		if w, _ := c.FindWorkloadIssuer(peerIss); w.Peer {
			t.Fatal("a line with no marker is read as a peer")
		}
	})
}

func TestThePeerMarkerIsRefusedOnATrustedIssuer(t *testing.T) {
	env := baseXAAEnv(t)
	env["VOUCHRYX_TRUSTED_ISSUERS"] = "https://idp.acme.example|" + ourIssue + "|" + jwksFile(t, "idp-1") + "|peer"
	withEnv(t, env, func() {
		err := mustFail(t)
		if !strings.Contains(err.Error(), "VOUCHRYX_TRUSTED_ISSUERS") {
			t.Fatalf("the refusal does not name the variable: %v", err)
		}
	})
}

func TestAWorkloadIssuerFourthFieldOtherThanPeerRefusesToStart(t *testing.T) {
	for _, field := range []string{"Peer", "peers", "peer|extra", "unbound"} {
		withEnv(t, peerEnv(t, peerIss+"|"+ourIssue+"|"+jwksFile(t, "forge-1")+"|"+field), func() {
			_, err := FromEnv()
			if err == nil {
				t.Fatalf("a fourth field %q was accepted on a workload issuer", field)
			}
			if !strings.Contains(err.Error(), "VOUCHRYX_WORKLOAD_ISSUERS") || !strings.Contains(err.Error(), "peer") {
				t.Fatalf("the refusal of %q does not name the variable and the one word it takes: %v", field, err)
			}
		})
	}
}

func TestAPeerIssuerThatIsThisServiceOrMintsForAnotherAudienceRefusesToStart(t *testing.T) {
	for name, line := range map[string]string{
		// This service's own agent tokens, minted for its own issuer by default,
		// would each become a credential for any agent the line binds.
		"the peer is this service": ourIssue + "|" + ourIssue + "|" + jwksFile(t, "self-1") + "|peer",
		// A token the peer minted for its own gateway would be spendable here.
		"the peer mints for its gateway": peerIss + "|https://gateway.forge.example|" + jwksFile(t, "forge-1") + "|peer",
		"the audience is a prefix":       peerIss + "|https://vouchryx.acme|" + jwksFile(t, "forge-1") + "|peer",
	} {
		withEnv(t, peerEnv(t, line), func() {
			_, err := FromEnv()
			if err == nil {
				t.Fatalf("%s: started", name)
			}
			if !strings.Contains(err.Error(), "VOUCHRYX_WORKLOAD_ISSUERS") || !strings.Contains(err.Error(), "peer") {
				t.Fatalf("%s: the refusal names neither the variable nor the marker: %v", name, err)
			}
		})
	}
	// The same audience rule does not reach an ordinary line: a cluster's
	// projected token is minted for whatever audience the operator chose.
	withEnv(t, peerEnv(t, peerIss+"|https://gateway.forge.example|"+jwksFile(t, "forge-1")), func() {
		if _, err := FromEnv(); err != nil {
			t.Fatalf("control: an ordinary line with another audience was refused: %v", err)
		}
	})
}

func TestAPeerIssuerSharingItsIssWithAnotherLineRefusesToStart(t *testing.T) {
	for name, lines := range map[string][]string{
		"an ordinary line first": {peerIss + "|" + ourIssue + "|" + jwksFile(t, "forge-1"), peerIss + "|" + ourIssue + "|" + jwksFile(t, "forge-2") + "|peer"},
		"the peer line first":    {peerIss + "|" + ourIssue + "|" + jwksFile(t, "forge-1") + "|peer", peerIss + "|" + ourIssue + "|" + jwksFile(t, "forge-2")},
	} {
		withEnv(t, peerEnv(t, strings.Join(lines, "\n")), func() {
			_, err := FromEnv()
			if err == nil {
				t.Fatalf("%s: started with two lines for one peer", name)
			}
			if !strings.Contains(err.Error(), peerIss) {
				t.Fatalf("%s: the refusal does not name the issuer: %v", name, err)
			}
		})
	}
}

func TestAPeerIssuerThatIsAlsoATrustedIssuerRefusesToStart(t *testing.T) {
	// As a trusted issuer the same peer token would be an exchange's actor
	// token, asked none of the peer rules and bound to no agent here.
	env := peerEnv(t, peerIss+"|"+ourIssue+"|"+jwksFile(t, "forge-1")+"|peer")
	env["VOUCHRYX_TRUSTED_ISSUERS"] += "\n" + peerIss + "|" + ourIssue + "|" + jwksFile(t, "forge-2")
	withEnv(t, env, func() {
		err := mustFail(t)
		if !strings.Contains(err.Error(), peerIss) || !strings.Contains(err.Error(), "VOUCHRYX_TRUSTED_ISSUERS") {
			t.Fatalf("the refusal names neither the issuer nor the other variable: %v", err)
		}
	})
	// An ordinary workload issuer beside the same trusted issuer is untouched.
	env = peerEnv(t, peerIss+"|"+ourIssue+"|"+jwksFile(t, "forge-1"))
	env["VOUCHRYX_TRUSTED_ISSUERS"] += "\n" + peerIss + "|" + ourIssue + "|" + jwksFile(t, "forge-2")
	withEnv(t, env, func() {
		if _, err := FromEnv(); err != nil {
			t.Fatalf("control: an ordinary workload line beside a trusted issuer was refused: %v", err)
		}
	})
}
