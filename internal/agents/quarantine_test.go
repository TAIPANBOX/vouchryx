package agents

import (
	"reflect"
	"testing"
)

// Invariant 35: a table with no agent line is a list of no agents, the state
// that stops every agent at once, and never a parse error. Measured on
// stack-k8s on 2026-12-10: a file with its last agent removed was refused as
// "names no agent", the registry kept every agent it held, and quarantining
// the last agent by the file did nothing at all.

// workerID is goodTable's workload-bound agent.
const workerID = "agent://acme.example/agents/k8s-worker"

func TestATableWithNoAgentLineIsARegistryThatAuthenticatesNobody(t *testing.T) {
	for name, spec := range map[string]string{
		"empty":        "",
		"blank lines":  "\n\n  \n\t\n",
		"a lone space": " ",
	} {
		t.Run(name, func(t *testing.T) {
			r, err := ParseRegistry(spec)
			if err != nil {
				t.Fatalf("a table with no agent line was refused: %v", err)
			}
			if r == nil {
				t.Fatal("a table with no agent line parsed to a nil registry, which no reload can swap in")
			}
			if r.Len() != 0 {
				t.Fatalf("Len = %d, want 0", r.Len())
			}
			if _, ok := r.AuthenticateSecret(triageID, triageKey); ok {
				t.Fatal("a registry of no agents authenticated an agent")
			}
			if _, ok := r.ForWorkload(k8sIss, saSub); ok {
				t.Fatal("a registry of no agents found a workload binding")
			}
		})
	}
}

// The line that tells the two apart: a malformed line is still refused, and
// one malformed line among good ones refuses the whole table, so a broken file
// never reads as a shorter list.
func TestAMalformedLineIsStillRefusedWhereNoLineIsNot(t *testing.T) {
	for name, spec := range map[string]string{
		"a short digest":            triageID + "|agents|default|sha256:short",
		"a half line":               "agent://acme.example/agents/tri",
		"a good line and a bad one": triageID + "|agents|default|" + digestOf(triageKey) + "\nagent://acme.example/agents/x|agents",
	} {
		t.Run(name, func(t *testing.T) {
			if r, err := ParseRegistry(spec); err == nil {
				t.Fatalf("a malformed table parsed, to %d agent(s)", r.Len())
			}
		})
	}
}

func TestReplacingWithARegistryOfNoAgentsEnrolsNobody(t *testing.T) {
	held := mustParse(t, goodTable())
	copied := held
	held.Replace(mustParse(t, ""))
	if copied.Len() != 0 {
		t.Fatalf("Len = %d after replacing with no agents, want 0", copied.Len())
	}
	if _, ok := copied.AuthenticateSecret(triageID, triageKey); ok {
		t.Fatal("an agent authenticated after the list was replaced by one of no agents")
	}
	if _, ok := copied.ForWorkload(k8sIss, saSub); ok {
		t.Fatal("a workload binding survived the list being replaced by one of no agents")
	}
}

// IDs is what a reload compares to name the agents it removed, whose live
// tokens are then revoked.
func TestIDsListsEveryEnrolledAgentSorted(t *testing.T) {
	r := mustParse(t, goodTable())
	want := []string{workerID, triageID}
	got := r.IDs()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("IDs = %v, want %v", got, want)
	}
	if ids := mustParse(t, "").IDs(); len(ids) != 0 {
		t.Fatalf("a registry of no agents lists %v", ids)
	}
	var none *Registry
	if ids := none.IDs(); ids != nil {
		t.Fatalf("a nil registry lists %v", ids)
	}
}

func TestRemovedNamesWhatTheNextTableNoLongerHolds(t *testing.T) {
	held := mustParse(t, goodTable())
	cases := []struct {
		name string
		next string
		want []string
	}{
		{"the same list", goodTable(), nil},
		{"one removed", triageID + "|agents|default|" + digestOf(triageKey), []string{workerID}},
		{"all removed", "", []string{workerID, triageID}},
		{"one added", goodTable() + "\nagent://acme.example/agents/new|agents|default|" + digestOf("new-key-0123456789"), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := held.Removed(mustParse(t, c.next))
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("Removed = %v, want %v", got, c.want)
			}
		})
	}
	var none *Registry
	if got := none.Removed(held); got != nil {
		t.Fatalf("a nil registry removed %v", got)
	}
	if got := held.Removed(nil); got != nil {
		t.Fatalf("a nil next removed %v; a nil next is not a list and replaces nothing", got)
	}
}
