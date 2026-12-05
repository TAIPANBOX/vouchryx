package config

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// VOUCHRYX_AGENTS_FILE (invariant 33): the agent registry read from a file the
// running service reads again, so enrolling an agent does not restart the
// service. Measured in the home lab on 2026-12-05: the restart that enrolling
// an agent took left every agent of the stack without a token for 2 min 10 s,
// because a new process asks Keyryx for a new working key and Keyryx starts it
// a publish-ahead time later. The file closes that cause; what it must never do
// is let a list this service cannot read in full replace one it can.

const (
	triageLine  = "agent://acme.example/agents/triage|agents|default|"
	scannerLine = "agent://acme.example/agents/scanner|agents|default|"
)

func triageOnly() string { return triageLine + testDigest("triage-key-0123456789") + "\n" }
func triageAndScanner() string {
	return triageOnly() + scannerLine + testDigest("scanner-key-0123456789") + "\n"
}

// agentsFileEnv is a working environment with the registry in a file, and the
// file's path. The trusted issuers are left out on purpose: a file that enrols
// an agent makes them optional, exactly as VOUCHRYX_AGENTS does.
func agentsFileEnv(t *testing.T, body string) (map[string]string, string) {
	t.Helper()
	env := baseXAAEnv(t)
	delete(env, "VOUCHRYX_TRUSTED_ISSUERS")
	path := write(t, "agents", body)
	env["VOUCHRYX_AGENTS_FILE"] = path
	return env, path
}

// replaceFile writes body beside path and renames it over path, the way an
// operator (or a ConfigMap) replaces a file without a reader seeing half of it.
func replaceFile(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	tmp := filepath.Join(filepath.Dir(path), ".agents.tmp")
	if err := os.WriteFile(tmp, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tmp, mode); err != nil { // the umask must not decide the test
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func authenticates(c Config, id, key string) bool {
	_, ok := c.Agents.AuthenticateSecret(id, key)
	return ok
}

func TestAnAgentsFileIsReadAtStart(t *testing.T) {
	env, path := agentsFileEnv(t, triageOnly())
	withEnv(t, env, func() {
		c, err := FromEnv()
		if err != nil {
			t.Fatalf("a well-formed agents file was refused: %v", err)
		}
		if c.Agents.Len() != 1 || !authenticates(c, "agent://acme.example/agents/triage", "triage-key-0123456789") {
			t.Fatalf("the registry in the file did not load: Len = %d", c.Agents.Len())
		}
		if c.AgentsPath() != path {
			t.Fatalf("AgentsPath = %q, want %q", c.AgentsPath(), path)
		}
	})
}

func TestTheAgentsFileAndTheVariableTogetherRefuseToStart(t *testing.T) {
	env, _ := agentsFileEnv(t, triageOnly())
	env["VOUCHRYX_AGENTS"] = strings.TrimSpace(triageOnly())
	withEnv(t, env, func() {
		err := mustFail(t)
		if !strings.Contains(err.Error(), "VOUCHRYX_AGENTS_FILE") || !strings.Contains(err.Error(), "VOUCHRYX_AGENTS ") {
			t.Fatalf("the error does not name both variables: %v", err)
		}
	})
}

func TestAnAgentsFileThatCannotBeUsedRefusesToStart(t *testing.T) {
	cases := map[string]func(t *testing.T, path string){
		"malformed line": func(t *testing.T, path string) {
			replaceFile(t, path, triageLine+"sha256:short\n", 0o600)
		},
		"no agent": func(t *testing.T, path string) {
			replaceFile(t, path, "\n\n", 0o600)
		},
		"missing": func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		},
		"others can write it": func(t *testing.T, path string) {
			replaceFile(t, path, triageOnly(), 0o602)
		},
		"its group can write it": func(t *testing.T, path string) {
			replaceFile(t, path, triageOnly(), 0o620)
		},
		"a directory": func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"too large": func(t *testing.T, path string) {
			replaceFile(t, path, triageOnly()+strings.Repeat("\n", maxAgentsFile), 0o600)
		},
		"a workload issuer nobody configured": func(t *testing.T, path string) {
			replaceFile(t, path, "agent://acme.example/agents/w|agents|default|workload:https://k3s.other.example#system:serviceaccount:a:b\n", 0o600)
		},
	}
	for name, spoil := range cases {
		t.Run(name, func(t *testing.T) {
			env, path := agentsFileEnv(t, triageOnly())
			spoil(t, path)
			withEnv(t, env, func() {
				err := mustFail(t)
				if !strings.Contains(err.Error(), "VOUCHRYX_AGENTS") {
					t.Fatalf("the error does not name the variable: %v", err)
				}
				if strings.Contains(err.Error(), "triage-key-0123456789") {
					t.Fatalf("the error carries a secret: %v", err)
				}
			})
		})
	}
	// The control: the same environment, unspoiled, comes up.
	env, _ := agentsFileEnv(t, triageOnly())
	withEnv(t, env, func() {
		if _, err := FromEnv(); err != nil {
			t.Fatalf("control: the good file was refused: %v", err)
		}
	})
}

func TestAnAgentAddedToTheFileIsEnrolledAfterAReload(t *testing.T) {
	env, path := agentsFileEnv(t, triageOnly())
	withEnv(t, env, func() {
		c, err := FromEnv()
		if err != nil {
			t.Fatal(err)
		}
		served := c // the copy api.Server holds
		if authenticates(served, "agent://acme.example/agents/scanner", "scanner-key-0123456789") {
			t.Fatal("control: the scanner authenticated before it was enrolled")
		}
		replaceFile(t, path, triageAndScanner(), 0o600)
		r, ok := c.ReloadAgents()
		if !ok || !r.Changed || r.Err != nil || r.Agents != 2 {
			t.Fatalf("the reload did not report the change: %+v %v", r, ok)
		}
		if !authenticates(served, "agent://acme.example/agents/scanner", "scanner-key-0123456789") {
			t.Fatal("an agent added to the file is not enrolled after the reload")
		}
		if !authenticates(served, "agent://acme.example/agents/triage", "triage-key-0123456789") {
			t.Fatal("an agent in the file before and after stopped authenticating")
		}
		// The next pass over the same file is quiet: what was taken is what is held.
		if r, ok := c.ReloadAgents(); ok {
			t.Fatalf("the pass after a change reported again: %+v", r)
		}
	})
}

func TestAnAgentRemovedFromTheFileIsNotEnrolledAfterAReload(t *testing.T) {
	env, path := agentsFileEnv(t, triageAndScanner())
	withEnv(t, env, func() {
		c, err := FromEnv()
		if err != nil {
			t.Fatal(err)
		}
		replaceFile(t, path, triageOnly(), 0o600)
		if _, ok := c.ReloadAgents(); !ok {
			t.Fatal("the reload reported nothing")
		}
		if authenticates(c, "agent://acme.example/agents/scanner", "scanner-key-0123456789") {
			t.Fatal("an agent removed from the file still authenticates: the reload merged instead of replacing")
		}
	})
}

func TestAnUnchangedAgentsFileReportsNothing(t *testing.T) {
	env, _ := agentsFileEnv(t, triageOnly())
	withEnv(t, env, func() {
		c, err := FromEnv()
		if err != nil {
			t.Fatal(err)
		}
		if r, ok := c.ReloadAgents(); ok {
			t.Fatalf("an unchanged file reported something: %+v", r)
		}
	})
}

// The core of the invariant: whatever is wrong with the file, the list already
// held stays in force, the failure is said once while it lasts, and the
// recovery is said once.
func TestAnAgentsFileThatCannotBeUsedLeavesTheEnrolledAgentsInForce(t *testing.T) {
	spoilers := map[string]func(t *testing.T, path string){
		"malformed line":      func(t *testing.T, p string) { replaceFile(t, p, triageLine+"sha256:short\n", 0o600) },
		"no agent":            func(t *testing.T, p string) { replaceFile(t, p, "", 0o600) },
		"a duplicate agent":   func(t *testing.T, p string) { replaceFile(t, p, triageOnly()+triageOnly(), 0o600) },
		"others can write it": func(t *testing.T, p string) { replaceFile(t, p, triageAndScanner(), 0o602) },
		"too large": func(t *testing.T, p string) {
			replaceFile(t, p, triageAndScanner()+strings.Repeat("\n", maxAgentsFile), 0o600)
		},
		"gone": func(t *testing.T, p string) {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
		},
		"a workload issuer nobody configured": func(t *testing.T, p string) {
			replaceFile(t, p, triageOnly()+"agent://acme.example/agents/w|agents|default|workload:https://k3s.other.example#system:serviceaccount:a:b\n", 0o600)
		},
	}
	for name, spoil := range spoilers {
		t.Run(name, func(t *testing.T) {
			env, path := agentsFileEnv(t, triageOnly())
			withEnv(t, env, func() {
				c, err := FromEnv()
				if err != nil {
					t.Fatal(err)
				}
				spoil(t, path)
				r, ok := c.ReloadAgents()
				if !ok || r.Err == nil || r.Changed {
					t.Fatalf("an unusable file was not reported as a failure: %+v %v", r, ok)
				}
				if !strings.Contains(r.Err.Error(), "VOUCHRYX_AGENTS_FILE") {
					t.Fatalf("the failure does not name the variable: %v", r.Err)
				}
				if !authenticates(c, "agent://acme.example/agents/triage", "triage-key-0123456789") || c.Agents.Len() != 1 {
					t.Fatal("an unusable file replaced the enrolled agents")
				}
				if r2, ok := c.ReloadAgents(); ok {
					t.Fatalf("the same failure was reported twice: %+v", r2)
				}
				replaceFile(t, path, triageAndScanner(), 0o600)
				r3, ok := c.ReloadAgents()
				if !ok || !r3.Recovered || !r3.Changed || r3.Err != nil {
					t.Fatalf("the recovery was not reported: %+v %v", r3, ok)
				}
				if !authenticates(c, "agent://acme.example/agents/scanner", "scanner-key-0123456789") {
					t.Fatal("the recovered file was not taken")
				}
			})
		})
	}
}

// A file that is put back exactly as it was held is a recovery, and nothing
// changed: said once, without claiming a change.
func TestAFileRestoredToWhatWasHeldIsARecoveryAndNotAChange(t *testing.T) {
	env, path := agentsFileEnv(t, triageOnly())
	withEnv(t, env, func() {
		c, err := FromEnv()
		if err != nil {
			t.Fatal(err)
		}
		replaceFile(t, path, "", 0o600)
		if r, ok := c.ReloadAgents(); !ok || r.Err == nil {
			t.Fatalf("control: the empty file was not a failure: %+v", r)
		}
		replaceFile(t, path, triageOnly(), 0o600)
		r, ok := c.ReloadAgents()
		if !ok || !r.Recovered || r.Changed {
			t.Fatalf("restoring the held file: %+v %v, want a recovery and no change", r, ok)
		}
	})
}

func TestWithTheVariableOrNothingThereIsNoAgentsFileToReload(t *testing.T) {
	t.Run("the variable", func(t *testing.T) {
		withEnv(t, agentsEnv(t), func() {
			c, err := FromEnv()
			if err != nil {
				t.Fatal(err)
			}
			if c.AgentsPath() != "" {
				t.Fatalf("AgentsPath = %q with the registry in VOUCHRYX_AGENTS", c.AgentsPath())
			}
			if r, ok := c.ReloadAgents(); ok {
				t.Fatalf("a registry with no file reported a reload: %+v", r)
			}
		})
	})
	// t.Setenv lasts for the (sub)test, so each source gets its own.
	t.Run("nothing", func(t *testing.T) {
		withEnv(t, baseXAAEnv(t), func() {
			c, err := FromEnv()
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := c.ReloadAgents(); ok || c.Agents != nil {
				t.Fatal("no registry at all and something reloaded or opened")
			}
		})
	})
}

// A FIFO in place of the file would block the open until a writer came, so the
// start would hang instead of refusing: it is refused before it is opened.
func TestAnAgentsFileThatIsAFIFOIsRefusedWithoutBlocking(t *testing.T) {
	env, path := agentsFileEnv(t, triageOnly())
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("no FIFO here: %v", err)
	}
	withEnv(t, env, func() {
		done := make(chan error, 1)
		go func() { _, err := FromEnv(); done <- err }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Fatalf("a FIFO was not refused as one: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("reading a FIFO as the agents file blocked the start")
		}
	})
}
