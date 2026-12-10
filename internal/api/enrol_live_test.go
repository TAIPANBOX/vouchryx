package api

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/TAIPANBOX/vouchryx/internal/agents"
)

// Invariant 33 at the grant: an agent enrolled while the service runs gets its
// token, and every agent already enrolled keeps getting one without a single
// refusal while the list is replaced. Measured in the home lab on 2026-12-05:
// enrolling an agent took a restart, and the restart left every agent of the
// stack without a token for 2 min 10 s.

const (
	scanner    = "agent://acme.example/agents/scanner"
	scannerKey = "scanner-enrolment-key-0123456789abcdef"
)

func TestAnAgentEnrolledWhileRunningGetsATokenAndTheOthersNeverWait(t *testing.T) {
	a := newAgentStand(t)
	scannerAsks := func(jti string) ccReq {
		return ccReq{id: scanner, secret: scannerKey, proof: a.proof(t, jti),
			form: url.Values{"resource": {gatewayAud}}}
	}
	if w, _ := a.issue(t, scannerAsks("scanner-before")); w.Code != http.StatusUnauthorized {
		t.Fatalf("control: the scanner got %d before it was enrolled", w.Code)
	}

	next, err := agents.ParseRegistry(strings.Join([]string{
		triage + "|agents|default|" + digest(triageKey),
		worker + "|agents|default|workload:" + clusterIss + "#" + clusterSA,
		scanner + "|agents|default|" + digest(scannerKey),
	}, "\n"))
	if err != nil {
		t.Fatal(err)
	}

	// The proofs are minted here, on the test's goroutine, so the workers below
	// only send requests.
	const workers, each = 4, 50
	proofs := make([][]ccReq, workers)
	for i := range proofs {
		for j := 0; j < each; j++ {
			proofs[i] = append(proofs[i], a.triageAsks(t, fmt.Sprintf("triage-%d-%d", i, j)))
		}
	}
	var wg sync.WaitGroup
	refused := make(chan int, workers*each)
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(reqs []ccReq) {
			defer wg.Done()
			<-start
			for _, r := range reqs {
				if w, _ := a.issue(t, r); w.Code != http.StatusOK {
					refused <- w.Code
				}
			}
		}(proofs[i])
	}
	close(start)
	a.srv.Cfg.Agents.Replace(next) // what config.Config.RereadAgents does on a changed file
	wg.Wait()
	close(refused)
	for code := range refused {
		t.Errorf("an agent enrolled before and after was refused %d while the list was replaced", code)
	}

	w, body := a.issue(t, scannerAsks("scanner-after"))
	if w.Code != http.StatusOK {
		t.Fatalf("the agent enrolled while running got %d: %s", w.Code, w.Body)
	}
	if _, c := jwsParts(t, mustToken(t, body)); c["sub"] != scanner {
		t.Fatalf("the token names %v, want the scanner", c["sub"])
	}
}
