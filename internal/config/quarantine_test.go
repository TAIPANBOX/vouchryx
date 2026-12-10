package config

import (
	"reflect"
	"strings"
	"testing"
)

// Invariant 35: an agents file with no agent line is the state "no agent may
// get a token", taken like any other list, and a reload names the agents it
// removed so the server can revoke what they still hold. Measured on stack-k8s
// on 2026-12-10: removing the last agent's line was refused as "names no
// agent", the service kept every agent it held, and the quarantine did nothing.

const (
	triageID  = "agent://acme.example/agents/triage"
	scannerID = "agent://acme.example/agents/scanner"
)

func TestAnAgentsFileWithNoAgentStartsAndEnrolsNobody(t *testing.T) {
	for name, body := range map[string]string{"empty": "", "blank lines": "\n\n  \n"} {
		t.Run(name, func(t *testing.T) {
			env, path := agentsFileEnv(t, body)
			withEnv(t, env, func() {
				c, err := FromEnv()
				if err != nil {
					t.Fatalf("an agents file of no agents refused the start, so a restart after a quarantine "+
						"would crash-loop: %v", err)
				}
				if c.Agents == nil {
					t.Fatal("an agents file of no agents left the registry nil, which no reload can replace")
				}
				if c.Agents.Len() != 0 || authenticates(c, triageID, "triage-key-0123456789") {
					t.Fatalf("an agents file of no agents enrolled %d agent(s)", c.Agents.Len())
				}
				if c.AgentsPath() != path {
					t.Fatalf("AgentsPath = %q, want %q: the file must still be watched", c.AgentsPath(), path)
				}
			})
		})
	}
}

// The variable is not a live list: an operator closes its grant by leaving it
// unset, so a value that names no agent is still a mistake and still refused.
func TestTheVariableNamingNoAgentStillRefusesToStart(t *testing.T) {
	env := agentsEnv(t)
	env["VOUCHRYX_AGENTS"] = " \n \n"
	withEnv(t, env, func() {
		err := mustFail(t)
		if !strings.Contains(err.Error(), "VOUCHRYX_AGENTS names no agent") {
			t.Fatalf("the refusal does not say the variable names no agent: %v", err)
		}
	})
}

func TestRemovingTheLastAgentFromTheFileEnrolsNobodyAndNamesIt(t *testing.T) {
	env, path := agentsFileEnv(t, triageOnly())
	withEnv(t, env, func() {
		c, err := FromEnv()
		if err != nil {
			t.Fatal(err)
		}
		served := c
		replaceFile(t, path, "", 0o600)
		r, ok := c.ReloadAgents()
		if !ok || r.Err != nil || !r.Changed || r.Agents != 0 {
			t.Fatalf("removing the last agent was not taken as a change to no agents: %+v %v", r, ok)
		}
		if !reflect.DeepEqual(r.Removed, []string{triageID}) {
			t.Fatalf("Removed = %v, want the triage agent", r.Removed)
		}
		if authenticates(served, triageID, "triage-key-0123456789") {
			t.Fatal("the last agent removed from the file still authenticates")
		}
		// Enrolling again from no agents is an ordinary change.
		replaceFile(t, path, triageOnly(), 0o600)
		r, ok = c.ReloadAgents()
		if !ok || !r.Changed || r.Agents != 1 || len(r.Removed) != 0 {
			t.Fatalf("enrolling again from no agents: %+v %v", r, ok)
		}
		if !authenticates(served, triageID, "triage-key-0123456789") {
			t.Fatal("an agent enrolled again from no agents does not authenticate")
		}
	})
}

func TestAReloadNamesExactlyTheAgentsItRemoved(t *testing.T) {
	env, path := agentsFileEnv(t, triageAndScanner())
	withEnv(t, env, func() {
		c, err := FromEnv()
		if err != nil {
			t.Fatal(err)
		}
		replaceFile(t, path, triageOnly(), 0o600)
		r, ok := c.ReloadAgents()
		if !ok || !reflect.DeepEqual(r.Removed, []string{scannerID}) {
			t.Fatalf("Removed = %v (%+v), want the scanner alone", r.Removed, r)
		}
		replaceFile(t, path, triageAndScanner(), 0o600)
		if r, _ := c.ReloadAgents(); len(r.Removed) != 0 {
			t.Fatalf("adding an agent named %v as removed", r.Removed)
		}
	})
}

// A file that cannot be used removes nobody: the list held stays, and so does
// every token it issued. Only a usable list is a statement about who is enrolled.
func TestAFileThatCannotBeUsedRemovesNobody(t *testing.T) {
	env, path := agentsFileEnv(t, triageAndScanner())
	withEnv(t, env, func() {
		c, err := FromEnv()
		if err != nil {
			t.Fatal(err)
		}
		replaceFile(t, path, triageLine+"sha256:short\n", 0o600)
		r, ok := c.ReloadAgents()
		if !ok || r.Err == nil {
			t.Fatalf("control: the malformed file was not a failure: %+v", r)
		}
		if len(r.Removed) != 0 || c.Agents.Len() != 2 {
			t.Fatalf("a malformed file removed %v and left %d agent(s)", r.Removed, c.Agents.Len())
		}
	})
}
