package agents

import (
	"sync"
	"testing"
)

// Invariant 33: the registry a running service holds is replaced whole when its
// file is read again, and every holder of the registry sees the replacement.
// internal/config hands a *Registry to whoever copies the Config, so a reload
// that built a new registry and stored it in one copy would leave the server's
// copy on the old list for the life of the process.

const (
	triageID   = "agent://acme.example/agents/triage"
	triageKey  = "triage-enrolment-key-0123456789"
	scannerID  = "agent://acme.example/agents/scanner"
	scannerKey = "scanner-enrolment-key-0123456789"
)

func mustParse(t *testing.T, spec string) *Registry {
	t.Helper()
	r, err := ParseRegistry(spec)
	if err != nil {
		t.Fatalf("the test table did not parse: %v", err)
	}
	return r
}

func TestReplacingTheTableIsSeenByEveryHolderOfTheRegistry(t *testing.T) {
	held := mustParse(t, triageID+"|agents|default|"+digestOf(triageKey))
	copied := held // what api.Server holds after config.Config is copied by value
	if _, ok := copied.AuthenticateSecret(scannerID, scannerKey); ok {
		t.Fatal("control: an agent nobody enrolled authenticated")
	}

	held.Replace(mustParse(t, triageID+"|agents|default|"+digestOf(triageKey)+"\n"+
		scannerID+"|agents|default|"+digestOf(scannerKey)))

	if _, ok := copied.AuthenticateSecret(scannerID, scannerKey); !ok {
		t.Fatal("an agent added by a replacement is not seen by a holder of the registry")
	}
	if _, ok := copied.AuthenticateSecret(triageID, triageKey); !ok {
		t.Fatal("an agent in both tables stopped authenticating across the replacement")
	}
	if copied.Len() != 2 {
		t.Fatalf("Len = %d after the replacement, want 2", copied.Len())
	}

	// Removing is the other half: a replacement is the whole list, not a merge.
	held.Replace(mustParse(t, scannerID+"|agents|default|"+digestOf(scannerKey)))
	if _, ok := copied.AuthenticateSecret(triageID, triageKey); ok {
		t.Fatal("an agent removed by a replacement still authenticates")
	}
}

func TestReplacingTheTableCarriesTheWorkloadBindings(t *testing.T) {
	held := mustParse(t, triageID+"|agents|default|"+digestOf(triageKey))
	if _, ok := held.ForWorkload(k8sIss, saSub); ok {
		t.Fatal("control: a workload nobody bound found an agent")
	}
	held.Replace(mustParse(t, goodTable()))
	if a, ok := held.ForWorkload(k8sIss, saSub); !ok || a.ID != "agent://acme.example/agents/k8s-worker" {
		t.Fatalf("a workload bound by the replacement is not found: %+v %v", a, ok)
	}
	if got := held.WorkloadIssuers(); len(got) != 1 || got[0] != k8sIss {
		t.Fatalf("WorkloadIssuers = %v after the replacement", got)
	}
}

// A nil registry stays closed, and replacing with nil is not a way to open or
// empty one: both are refused without a panic.
func TestReplaceOnANilRegistryOrWithNilChangesNothing(t *testing.T) {
	var none *Registry
	none.Replace(mustParse(t, goodTable()))
	if none.Len() != 0 {
		t.Fatal("a nil registry gained agents")
	}
	held := mustParse(t, goodTable())
	held.Replace(nil)
	if held.Len() != 2 {
		t.Fatalf("Replace(nil) emptied the registry: Len = %d", held.Len())
	}
}

// Requests are served while the file is read again. Run with -race.
func TestReplacingWhileAuthenticatingRacesNothing(t *testing.T) {
	held := mustParse(t, triageID+"|agents|default|"+digestOf(triageKey))
	next := mustParse(t, goodTable())
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if _, ok := held.AuthenticateSecret(triageID, triageKey); !ok {
					t.Error("an agent in both tables failed to authenticate mid-replacement")
					return
				}
				_ = held.Len()
				_, _ = held.ForWorkload(k8sIss, saSub)
				_ = held.WorkloadIssuers()
			}
		}()
	}
	for j := 0; j < 100; j++ {
		if j%2 == 0 {
			held.Replace(next)
		} else {
			held.Replace(mustParse(t, triageID+"|agents|default|"+digestOf(triageKey)))
		}
	}
	wg.Wait()
}
