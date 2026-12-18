package main

import (
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/TAIPANBOX/vouchryx/internal/api"
	"github.com/TAIPANBOX/vouchryx/internal/config"
	"github.com/TAIPANBOX/vouchryx/internal/demo"
)

// watcher runs loopReloads with ticks the test owns, so no test here waits on
// a clock. Every send is on an unbuffered channel and is sent twice: the second
// send returns only once the loop is back at its select, which is after the
// first pass has finished.
type watcher struct {
	keyTick, agentsTick chan time.Time
	hup                 chan os.Signal
	done, stopped       chan struct{}
}

func startWatcher(t *testing.T, srv *api.Server) *watcher {
	t.Helper()
	w := &watcher{
		keyTick: make(chan time.Time), agentsTick: make(chan time.Time),
		hup: make(chan os.Signal), done: make(chan struct{}), stopped: make(chan struct{}),
	}
	go func() {
		defer close(w.stopped)
		loopReloads(srv, w.keyTick, w.agentsTick, w.hup, w.done)
	}()
	t.Cleanup(func() { close(w.done); <-w.stopped })
	return w
}

func (w *watcher) key()    { w.keyTick <- time.Time{}; w.keyTick <- time.Time{} }
func (w *watcher) agents() { w.agentsTick <- time.Time{}; w.agentsTick <- time.Time{} }
func (w *watcher) signal() { w.hup <- syscall.SIGHUP; w.hup <- syscall.SIGHUP }

// agentsAndKeysChanged sets up a service with a key set file and an agents file,
// then changes both on disk, so which pass read which is visible in the log.
func agentsAndKeysChanged(t *testing.T) (*api.Server, config.Config, *lockedBuffer, string, string) {
	t.Helper()
	path := agentsFileEnv(t, agentLine(triageAgent, "triage-key-0123456789"))
	trusted := os.Getenv("VOUCHRYX_TRUSTED_ISSUERS")
	jwks := trusted[strings.LastIndex(trusted, "|")+1:]
	logs := captureLog(t)
	cfg, err := config.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	other, err := demo.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := demo.WriteJWKS(jwks, &other.PublicKey, "idp-2"); err != nil {
		t.Fatal(err)
	}
	both := agentLine(triageAgent, "triage-key-0123456789") + agentLine(scannerAgent, "scanner-key-0123456789")
	if err := os.WriteFile(path, []byte(both), 0o600); err != nil {
		t.Fatal(err)
	}
	return serverFor(cfg), cfg, logs, path, jwks
}

func scannerEnrolled(cfg config.Config) bool {
	_, ok := cfg.Agents.AuthenticateSecret(scannerAgent, "scanner-key-0123456789")
	return ok
}

// The agents interval reads the agents file and nothing else (design 3, invariant
// 33): a tick of its own, so a removal does not wait for the key set interval.
func TestTheAgentsTickReadsTheAgentsFileAndLeavesTheKeySetsAlone(t *testing.T) {
	srv, cfg, logs, path, jwks := agentsAndKeysChanged(t)
	w := startWatcher(t, srv)
	w.agents()
	if !scannerEnrolled(cfg) || !strings.Contains(logs.String(), "the enrolled agents changed in "+path) {
		t.Fatalf("the agents tick did not read the agents file:\n%s", logs)
	}
	if strings.Contains(logs.String(), "changed in "+jwks) {
		t.Fatalf("the agents tick read the key set files too:\n%s", logs)
	}
}

// The key set interval keeps its own job and no longer reads the agents file.
func TestTheKeyTickReadsTheKeySetsAndLeavesTheAgentsFileAlone(t *testing.T) {
	srv, cfg, logs, path, jwks := agentsAndKeysChanged(t)
	w := startWatcher(t, srv)
	w.key()
	if !strings.Contains(logs.String(), "changed in "+jwks+", now holding kids [idp-2]") {
		t.Fatalf("the key tick did not read the key set file:\n%s", logs)
	}
	if scannerEnrolled(cfg) || strings.Contains(logs.String(), "the enrolled agents changed in "+path) {
		t.Fatalf("the key tick read the agents file:\n%s", logs)
	}
}

// A hang-up still reads everything at once.
func TestAHangUpReadsTheKeySetsAndTheAgentsFileTogether(t *testing.T) {
	srv, cfg, logs, _, jwks := agentsAndKeysChanged(t)
	w := startWatcher(t, srv)
	w.signal()
	if !scannerEnrolled(cfg) || !strings.Contains(logs.String(), "changed in "+jwks+", now holding kids [idp-2]") {
		t.Fatalf("the hang-up did not read both:\n%s", logs)
	}
}

// With the agents interval at 0 the startup log says the agents file is read at
// start and on SIGHUP only, while the key set interval keeps running.
func TestTheStartupLogSaysWhenTheAgentsFileIsReadOnlyOnAHangUp(t *testing.T) {
	agentsFileEnv(t, agentLine(triageAgent, "triage-key-0123456789"))
	t.Setenv("VOUCHRYX_AGENTS_RELOAD_SECONDS", "0")
	logs := captureLog(t)
	cfg, err := config.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	stop := watchFiles(serverFor(cfg), make(chan os.Signal))
	defer stop()
	if !strings.Contains(logs.String(), "VOUCHRYX_AGENTS_RELOAD_SECONDS is 0") {
		t.Fatalf("the log does not say the agents file is read only on a hang-up:\n%s", logs)
	}
}
