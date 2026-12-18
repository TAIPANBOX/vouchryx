package main

// These tests start the service the way the binary does, through run, with
// the environment an operator writes, and stop at the one call that would
// listen on a socket: serve is handed the configured *http.Server instead. What
// is asserted is what an operator or a caller can observe from outside: the
// exit code, what the process says, and what the handler answers.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
	"github.com/TAIPANBOX/vouchryx/internal/api"
	"github.com/TAIPANBOX/vouchryx/internal/config"
	"github.com/TAIPANBOX/vouchryx/internal/demo"
	"github.com/TAIPANBOX/vouchryx/internal/keyryxtest"
	"github.com/TAIPANBOX/vouchryx/internal/revoke"
	"github.com/TAIPANBOX/vouchryx/internal/signer"
)

// serverFor is the server main builds around a configuration, as far as the
// watcher needs one: the list a removed agent's revocation goes on.
func serverFor(cfg config.Config) *api.Server {
	return &api.Server{Cfg: cfg, Revs: revoke.New(), Now: time.Now}
}

const (
	ourIss = "https://vouchryx.acme.example"
	idpIss = "https://idp.acme.example"
)

// lockedBuffer is the log's output while a test runs. Goroutines run starts
// (the key set watcher, the working key's renewal) keep logging after run
// returns, so the buffer is written concurrently with the test reading it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// captureLog sends the standard logger to a buffer for the rest of the test.
func captureLog(t *testing.T) *lockedBuffer {
	t.Helper()
	buf := &lockedBuffer{}
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return buf
}

// cleanEnv unsets every VOUCHRYX_ variable the machine running the test may
// carry, so each test states its whole configuration.
func cleanEnv(t *testing.T) {
	t.Helper()
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "VOUCHRYX_") {
			t.Setenv(k, "")
		}
	}
}

// fileModeEnv configures the smallest service that starts: an issuer, a file
// signing key and one trusted issuer. It returns the signing key's kid and the
// trusted issuer's key set file.
func fileModeEnv(t *testing.T) (kid, trustedJWKS string) {
	t.Helper()
	cleanEnv(t)
	dir := t.TempDir()
	signing, err := demo.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	idp, err := demo.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "signing.pem")
	if err := demo.WriteKey(keyPath, signing); err != nil {
		t.Fatal(err)
	}
	trustedJWKS = filepath.Join(dir, "idp.jwks.json")
	if err := demo.WriteJWKS(trustedJWKS, &idp.PublicKey, "idp-1"); err != nil {
		t.Fatal(err)
	}
	kid, err = delegation.Thumbprint(delegation.FromPublic(&signing.PublicKey, ""))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("VOUCHRYX_ADDR", "127.0.0.1:4399")
	t.Setenv("VOUCHRYX_ISSUER", ourIss)
	t.Setenv("VOUCHRYX_SIGNING_KEY", keyPath)
	t.Setenv("VOUCHRYX_TRUSTED_ISSUERS", idpIss+"|"+ourIss+"|"+trustedJWKS)
	return kid, trustedJWKS
}

// started runs the service and returns the server serve was handed, the exit
// code and what the process wrote to stderr. serve answers err.
func started(t *testing.T, err error) (*http.Server, int, string) {
	t.Helper()
	var got *http.Server
	var stderr bytes.Buffer
	code := run(&stderr, func(s *http.Server) error {
		got = s
		return err
	})
	return got, code, stderr.String()
}

func get(t *testing.T, h http.Handler, path string) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec.Code, rec.Body.String()
}

func servedKids(t *testing.T, h http.Handler) []string {
	t.Helper()
	code, body := get(t, h, "/.well-known/jwks.json")
	if code != http.StatusOK {
		t.Fatalf("the key set answered %d: %s", code, body)
	}
	var set delegation.Set
	if err := json.Unmarshal([]byte(body), &set); err != nil {
		t.Fatalf("the key set is not a JWK Set: %v: %s", err, body)
	}
	var kids []string
	for _, k := range set.Keys {
		kids = append(kids, k.Kid)
	}
	return kids
}

// Invariant 8, at the binary's own seam: the exit code a launcher reads is 2,
// stderr names what is missing, and nothing listens.
func TestAnIncompleteConfigRefusesToStartWithExitCodeTwoAndListensNowhere(t *testing.T) {
	cleanEnv(t)
	captureLog(t)
	srv, code, stderr := started(t, nil)
	if code != 2 {
		t.Fatalf("exit code %d, want 2", code)
	}
	if srv != nil {
		t.Fatal("serve was called for a service that refused to start")
	}
	if !strings.Contains(stderr, "refusing to start") || !strings.Contains(stderr, "VOUCHRYX_ISSUER") {
		t.Fatalf("stderr does not say why it refused: %q", stderr)
	}
}

func TestAConfiguredServiceServesItsKeyOnTheConfiguredAddressWithBoundedTimeouts(t *testing.T) {
	kid, _ := fileModeEnv(t)
	logs := captureLog(t)
	srv, code, _ := started(t, errors.New("address already in use"))
	if srv == nil {
		t.Fatalf("serve was never called; exit code %d", code)
	}
	if srv.Addr != "127.0.0.1:4399" {
		t.Fatalf("listening on %q, want the configured VOUCHRYX_ADDR", srv.Addr)
	}
	// A slow sender holds a connection for as long as nothing bounds it.
	for name, d := range map[string]time.Duration{
		"ReadHeaderTimeout": srv.ReadHeaderTimeout, "ReadTimeout": srv.ReadTimeout,
		"WriteTimeout": srv.WriteTimeout, "IdleTimeout": srv.IdleTimeout,
	} {
		if d <= 0 {
			t.Errorf("%s is %v: a caller that trickles bytes ties up a connection forever", name, d)
		}
	}
	if kids := servedKids(t, srv.Handler); len(kids) != 1 || kids[0] != kid {
		t.Fatalf("the key set serves %v, want exactly the signing key %s", kids, kid)
	}
	// A listener that fails is a process that exits non-zero, and says why.
	if code != 1 {
		t.Fatalf("exit code %d after the listener failed, want 1", code)
	}
	if !strings.Contains(logs.String(), "address already in use") {
		t.Fatalf("the listener's error was not logged: %s", logs)
	}
	// An operator reads which build and which issuer from the first lines.
	for _, want := range []string{"version dev", "issuing as " + ourIss, "trusting 1 issuer(s)",
		"VOUCHRYX_REVOCATIONS_PATH is unset", "VOUCHRYX_EVENTS_PATH is unset",
		"VOUCHRYX_CLIENTS is unset", "VOUCHRYX_AGENTS is unset", "re-reading 1 watched file(s) and retrying any pending removal every 30s and on SIGHUP"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("the startup log does not say %q:\n%s", want, logs)
		}
	}
}

// Invariants 17 and 25: what the store holds is in force before the first
// request is answered, the standing ban included.
func TestTheRevocationsInTheStoreAreInForceWhenTheServiceAnswers(t *testing.T) {
	fileModeEnv(t)
	logs := captureLog(t)
	now := time.Now().Unix()
	path := filepath.Join(t.TempDir(), "revocations.ndjson")
	lines := []revokeLine{
		{Subject: "agent://acme.example/agents/triage", IssuedBefore: now, Expires: now + 600, Actor: "ops", Reason: "incident 7", Ban: true},
		{JTI: "jti-1", Expires: now + 600, Actor: "ops", Reason: "leaked"},
	}
	var raw []byte
	for _, l := range lines {
		b, err := json.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		raw = append(append(raw, b...), '\n')
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VOUCHRYX_REVOCATIONS_PATH", path)

	srv, code, stderr := started(t, errors.New("stop"))
	if srv == nil {
		t.Fatalf("serve was never called; exit %d: %s", code, stderr)
	}
	_, body := get(t, srv.Handler, "/v1/revocations")
	for _, want := range []string{"agent://acme.example/agents/triage", "jti-1"} {
		if !strings.Contains(body, want) {
			t.Errorf("the restored list does not name %s: %s", want, body)
		}
	}
	if !strings.Contains(logs.String(), "restored 2 active revocation(s) and 1 standing ban(s)") {
		t.Fatalf("the startup log does not say what was restored:\n%s", logs)
	}
}

type revokeLine struct {
	JTI          string `json:"jti,omitempty"`
	Subject      string `json:"subject,omitempty"`
	IssuedBefore int64  `json:"issued_before,omitempty"`
	Expires      int64  `json:"expires"`
	Actor        string `json:"actor"`
	Reason       string `json:"reason"`
	Ban          bool   `json:"ban,omitempty"`
}

func TestAHalfWrittenLastRevocationIsDiscardedAndSaidSo(t *testing.T) {
	fileModeEnv(t)
	logs := captureLog(t)
	path := filepath.Join(t.TempDir(), "revocations.ndjson")
	if err := os.WriteFile(path, []byte(`{"jti":"half`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VOUCHRYX_REVOCATIONS_PATH", path)
	if srv, code, stderr := started(t, errors.New("stop")); srv == nil {
		t.Fatalf("a torn last line refused the start: exit %d: %s", code, stderr)
	}
	if !strings.Contains(logs.String(), "discarded a half-written last revocation") {
		t.Fatalf("the torn line was dropped silently:\n%s", logs)
	}
}

func TestAStoreThatCannotBeReadRefusesToStart(t *testing.T) {
	fileModeEnv(t)
	captureLog(t)
	path := filepath.Join(t.TempDir(), "revocations.ndjson")
	if err := os.WriteFile(path, []byte("not a revocation\n{\"jti\":\"x\",\"expires\":1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VOUCHRYX_REVOCATIONS_PATH", path)
	srv, code, stderr := started(t, nil)
	if code != 2 || srv != nil {
		t.Fatalf("a store it cannot read did not refuse the start: exit %d, served %v", code, srv != nil)
	}
	if !strings.Contains(stderr, "refusing to start") {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestTheEventsFileIsOpenedAtStartAndOneThatCannotBeRefusesToStart(t *testing.T) {
	fileModeEnv(t)
	captureLog(t)
	path := filepath.Join(t.TempDir(), "events.ndjson")
	t.Setenv("VOUCHRYX_EVENTS_PATH", path)
	t.Setenv("VOUCHRYX_REVOKE_KEYS", "revoke-key-0123456789abcdef0123456789")
	// The request is made from inside serve: once serve returns, run closes the
	// events file on its way out, as the process does.
	status := 0
	var stderrBuf bytes.Buffer
	code := run(&stderrBuf, func(s *http.Server) error {
		req := httptest.NewRequest(http.MethodPost, "/v1/revoke", strings.NewReader(
			`{"subject":"agent://acme.example/agents/triage","actor":"ops","reason":"incident 7"}`))
		req.Header.Set("Authorization", "Bearer revoke-key-0123456789abcdef0123456789")
		rec := httptest.NewRecorder()
		s.Handler.ServeHTTP(rec, req)
		status = rec.Code
		return errors.New("stop")
	})
	if status != http.StatusOK {
		t.Fatalf("the revocation answered %d; exit %d: %s", status, code, stderrBuf.String())
	}
	raw, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(raw), "delegation_revoked") {
		t.Fatalf("VOUCHRYX_EVENTS_PATH was set and the revocation is not in it: %v %q", err, raw)
	}

	t.Setenv("VOUCHRYX_EVENTS_PATH", filepath.Join(t.TempDir(), "no-such-dir", "events.ndjson"))
	srv, code, stderr := started(t, nil)
	if code != 2 || srv != nil {
		t.Fatalf("an events path it cannot open did not refuse the start: exit %d", code)
	}
	if !strings.Contains(stderr, "events path") {
		t.Fatalf("stderr does not name the events path: %q", stderr)
	}
}

func TestTheStartupLogSaysWhichOptionalGrantsAreOpen(t *testing.T) {
	_, jwks := fileModeEnv(t)
	logs := captureLog(t)
	sum := sha256.Sum256([]byte("client-secret"))
	t.Setenv("VOUCHRYX_CLIENTS", "app|agent://acme.example/agents/app|sha256:"+hex.EncodeToString(sum[:]))
	t.Setenv("VOUCHRYX_RESOURCES", "https://api.acme.example")
	key := sha256.Sum256([]byte("triage-key-0123456789"))
	t.Setenv("VOUCHRYX_AGENTS", "agent://acme.example/agents/triage|agents|default|sha256:"+hex.EncodeToString(key[:]))
	t.Setenv("VOUCHRYX_WORKLOAD_ISSUERS", "https://k3s.acme.example|"+ourIss+"|"+jwks)
	t.Setenv("VOUCHRYX_JWKS_RELOAD_SECONDS", "0")
	if srv, code, stderr := started(t, errors.New("stop")); srv == nil {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, want := range []string{
		"Cross App Access is open: 1 resource(s) configured, DPoP required: false",
		"the client_credentials grant is open: 1 agent(s) enrolled, 1 workload issuer(s)",
		"VOUCHRYX_JWKS_RELOAD_SECONDS is 0, so 2 watched file(s) are read at start and again only on SIGHUP",
	} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("the startup log does not say %q:\n%s", want, logs)
		}
	}
}

// Invariant 29 from main's side: each pass of the watcher reads the files
// again and says what changed, what failed and what recovered.
func TestEachReloadPassSaysWhatChangedFailedAndRecovered(t *testing.T) {
	_, jwks := fileModeEnv(t)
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
	logReloads(serverFor(cfg))
	if !strings.Contains(logs.String(), "changed in "+jwks+", now holding kids [idp-2]") {
		t.Fatalf("a changed file was not reported:\n%s", logs)
	}
	if err := os.WriteFile(jwks, []byte("<html>bad gateway</html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	logReloads(serverFor(cfg))
	if !strings.Contains(logs.String(), "was not reloaded, the keys already held stay in force") {
		t.Fatalf("a broken file was not reported:\n%s", logs)
	}
	if err := demo.WriteJWKS(jwks, &other.PublicKey, "idp-2"); err != nil {
		t.Fatal(err)
	}
	logReloads(serverFor(cfg))
	if !strings.Contains(logs.String(), "is usable again") {
		t.Fatalf("a recovery was not reported:\n%s", logs)
	}
}

// With nothing to re-read, nothing is watched and nothing is said about it.
func TestWithNoKeySetFilesNothingIsWatched(t *testing.T) {
	logs := captureLog(t)
	stop := watchFiles(serverFor(config.Config{KeyReload: time.Second}), make(chan os.Signal))
	defer stop()
	if strings.Contains(logs.String(), "key set file") || strings.Contains(logs.String(), "re-reading") {
		t.Fatalf("a config with no key set files started a watcher:\n%s", logs)
	}
}

// keyryxEnv configures keyryx mode against a fake custody.
func keyryxEnv(t *testing.T) (*keyryxtest.Server, string) {
	t.Helper()
	fileKid, _ := fileModeEnv(t)
	fake := keyryxtest.New(t, signer.KeyName, "vouchryx", "canary-custody-bearer", time.Now)
	tokenFile := filepath.Join(t.TempDir(), "keyryx.token")
	if err := os.WriteFile(tokenFile, []byte(fake.Token), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VOUCHRYX_SIGNER", "keyryx")
	t.Setenv("VOUCHRYX_KEYRYX_URL", fake.URL)
	t.Setenv("VOUCHRYX_KEYRYX_CONSUMER", "vouchryx")
	t.Setenv("VOUCHRYX_KEYRYX_CREDENTIAL_FILE", tokenFile)
	t.Setenv("VOUCHRYX_KEYRYX_ROOT_PIN", fake.Root.Pin())
	return fake, fileKid
}

// Invariants 27 and 28 at the binary's seam: in keyryx mode the service comes
// up refusing, Keyryx certifies a working key, the statement verifies under the
// pinned root, health turns ok, and the served set is Keyryx's plus the file
// key's public half during the overlap.
func TestKeyryxModeServesTheCertifiedWorkingKeyAndTheFileKeyDuringTheOverlap(t *testing.T) {
	fake, fileKid := keyryxEnv(t)
	logs := captureLog(t)
	srv, code, stderr := started(t, errors.New("stop"))
	if srv == nil {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		c, _ := get(t, srv.Handler, "/healthz")
		if c == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("health never turned ok in keyryx mode; log:\n%s", logs)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if fake.Delegations() < 1 {
		t.Fatal("health is ok and Keyryx never certified a key")
	}
	published := fake.Published().Keys
	if len(published) == 0 {
		t.Fatal("Keyryx publishes nothing")
	}
	kids := servedKids(t, srv.Handler)
	if !contains(kids, published[0].Kid) {
		t.Fatalf("the served set %v does not carry the certified key %s", kids, published[0].Kid)
	}
	if !contains(kids, fileKid) || len(kids) != len(published)+1 {
		t.Fatalf("the served set %v is not Keyryx's %d key(s) plus the file key", kids, len(published))
	}
	if !strings.Contains(logs.String(), "checked against the delegation root pinned to "+strings.ReplaceAll(fake.Root.Pin(), ",", ", ")) {
		t.Fatalf("the startup log does not name the pinned root:\n%s", logs)
	}
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// A bind the whole network can reach is said out loud; loopback is not.
func TestABindTheNetworkCanReachIsSaidAndLoopbackIsNot(t *testing.T) {
	for addr, want := range map[string]string{
		"127.0.0.1:4310":  "",
		"[::1]:4310":      "",
		"localhost:4310":  "",
		"not-an-address":  "",
		":4310":           "listening on every interface",
		"0.0.0.0:4310":    "listening on every interface",
		"[::]:4310":       "listening on every interface",
		"10.0.0.5:4310":   "listening on a routable address",
		"192.0.2.10:4310": "listening on a routable address",
	} {
		got := bindWarning(addr)
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("bindWarning(%q) = %q, want one containing %q", addr, got, want)
		}
	}
}

// agentsFileEnv is fileModeEnv with the agent registry in a file the running
// service reads again (invariant 33). It returns the file.
func agentsFileEnv(t *testing.T, body string) string {
	t.Helper()
	fileModeEnv(t)
	path := filepath.Join(t.TempDir(), "agents")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VOUCHRYX_AGENTS_FILE", path)
	return path
}

func agentLine(id, key string) string {
	sum := sha256.Sum256([]byte(key))
	return id + "|agents|default|sha256:" + hex.EncodeToString(sum[:]) + "\n"
}

const (
	triageAgent  = "agent://acme.example/agents/triage"
	scannerAgent = "agent://acme.example/agents/scanner"
)

// Invariant 33 from main's side: each pass reads the agents file again and says
// what changed, what failed and what recovered, and never an enrolment key.
func TestEachReloadPassSaysWhatHappenedToTheAgentsFile(t *testing.T) {
	path := agentsFileEnv(t, agentLine(triageAgent, "triage-key-0123456789"))
	logs := captureLog(t)
	cfg, err := config.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	both := agentLine(triageAgent, "triage-key-0123456789") + agentLine(scannerAgent, "scanner-key-0123456789")
	if err := os.WriteFile(path, []byte(both), 0o600); err != nil {
		t.Fatal(err)
	}
	logReloads(serverFor(cfg))
	if !strings.Contains(logs.String(), "the enrolled agents changed in "+path+", now 2 agent(s)") {
		t.Fatalf("a changed agents file was not reported:\n%s", logs)
	}
	if err := os.WriteFile(path, []byte("agent://acme.example/agents/triage|agents|default|sha256:short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logReloads(serverFor(cfg))
	if !strings.Contains(logs.String(), "was not reloaded, the agents already enrolled stay enrolled") {
		t.Fatalf("a broken agents file was not reported:\n%s", logs)
	}
	if err := os.WriteFile(path, []byte(both), 0o600); err != nil {
		t.Fatal(err)
	}
	logReloads(serverFor(cfg))
	if !strings.Contains(logs.String(), "the agents file "+path+" is usable again") {
		t.Fatalf("a recovery was not reported:\n%s", logs)
	}
	if strings.Contains(logs.String(), "scanner-key-0123456789") || strings.Contains(logs.String(), "triage-key-0123456789") {
		t.Fatalf("an enrolment key reached the log:\n%s", logs)
	}
}

// A hang-up reads every file again at once, even with the interval off: an
// operator who enrolled an agent does not wait for a tick, and does not restart.
func TestAHangUpReadsTheAgentsFileAtOnceEvenWithTheIntervalOff(t *testing.T) {
	path := agentsFileEnv(t, agentLine(triageAgent, "triage-key-0123456789"))
	t.Setenv("VOUCHRYX_JWKS_RELOAD_SECONDS", "0")
	t.Setenv("VOUCHRYX_AGENTS_RELOAD_SECONDS", "0")
	logs := captureLog(t)
	cfg, err := config.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	hup := make(chan os.Signal, 1)
	stop := watchFiles(serverFor(cfg), hup)
	defer stop()
	if err := os.WriteFile(path, []byte(agentLine(triageAgent, "triage-key-0123456789")+agentLine(scannerAgent, "scanner-key-0123456789")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.Agents.AuthenticateSecret(scannerAgent, "scanner-key-0123456789"); ok {
		t.Fatal("control: the scanner was enrolled before the hang-up")
	}
	hup <- syscall.SIGHUP
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := cfg.Agents.AuthenticateSecret(scannerAgent, "scanner-key-0123456789"); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the hang-up did not read the agents file again:\n%s", logs)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(logs.String(), "SIGHUP") {
		t.Fatalf("the startup log does not say a hang-up reads the files again:\n%s", logs)
	}
}

// The interval reads the agents file too, without a hang-up.
func TestTheIntervalReadsTheAgentsFileAgain(t *testing.T) {
	path := agentsFileEnv(t, agentLine(triageAgent, "triage-key-0123456789"))
	t.Setenv("VOUCHRYX_AGENTS_RELOAD_SECONDS", "1")
	captureLog(t)
	cfg, err := config.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	stop := watchFiles(serverFor(cfg), make(chan os.Signal))
	defer stop()
	if err := os.WriteFile(path, []byte(agentLine(triageAgent, "triage-key-0123456789")+agentLine(scannerAgent, "scanner-key-0123456789")), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := cfg.Agents.AuthenticateSecret(scannerAgent, "scanner-key-0123456789"); ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the interval did not read the agents file again")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Invariant 35 from main's side: a pass that removes an agent revokes what it
// holds, through the server, and says so by name; a pass that removes the last
// agent enrols nobody and revokes it too. Before this, removing the last agent
// was refused as "names no agent" and every agent stayed enrolled.
func TestAPassThatRemovesAnAgentRevokesWhatItHoldsAndSaysSo(t *testing.T) {
	both := agentLine(triageAgent, "triage-key-0123456789") + agentLine(scannerAgent, "scanner-key-0123456789")
	path := agentsFileEnv(t, both)
	logs := captureLog(t)
	cfg, err := config.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	srv := serverFor(cfg)
	if err := os.WriteFile(path, []byte(agentLine(triageAgent, "triage-key-0123456789")), 0o600); err != nil {
		t.Fatal(err)
	}
	logReloads(srv)
	if _, ok := srv.Revs.Revoked("", scannerAgent, time.Now().Unix(), time.Now()); !ok {
		t.Fatalf("the removed scanner's tokens are not revoked:\n%s", logs)
	}
	if !strings.Contains(logs.String(), "removed ["+scannerAgent+"]; every token they held at their removal is revoked") {
		t.Fatalf("the revocation of a removed agent was not said:\n%s", logs)
	}
	if !strings.Contains(logs.String(), "VOUCHRYX_REVOCATIONS_PATH is unset") {
		t.Fatalf("the log does not say a restart forgets the revocation:\n%s", logs)
	}

	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	logReloads(srv)
	if !strings.Contains(logs.String(), "now 0 agent(s)") {
		t.Fatalf("removing the last agent was not taken:\n%s", logs)
	}
	if _, ok := srv.Revs.Revoked("", triageAgent, time.Now().Unix(), time.Now()); !ok {
		t.Fatalf("the last agent's tokens are not revoked:\n%s", logs)
	}
	if _, ok := cfg.Agents.AuthenticateSecret(triageAgent, "triage-key-0123456789"); ok {
		t.Fatal("the last agent removed from the file still authenticates")
	}
}

// A service that comes up on an agents file of no agents says so, because one
// that issues no agent token looks healthy otherwise.
func TestTheStartupLogSaysAnAgentsFileEnrolsNoAgent(t *testing.T) {
	agentsFileEnv(t, "")
	logs := captureLog(t)
	code := run(&bytes.Buffer{}, func(*http.Server) error { return nil })
	if code != 0 {
		t.Fatalf("an agents file of no agents refused the start (%d):\n%s", code, logs)
	}
	if !strings.Contains(logs.String(), "enrols no agent, so the client_credentials grant refuses every agent") {
		t.Fatalf("the startup log does not say no agent is enrolled:\n%s", logs)
	}
}

// The enrolled record beside the store (invariant 35) is read before the
// service answers; one the start cannot read refuses it, like an unreadable
// store, because a guess would revoke agents nobody removed or forget ones
// somebody did.
func TestAnEnrolledRecordTheStartCannotReadRefusesIt(t *testing.T) {
	agentsFileEnv(t, agentLine(triageAgent, "triage-key-0123456789"))
	store := filepath.Join(t.TempDir(), "revocations.ndjson")
	t.Setenv("VOUCHRYX_REVOCATIONS_PATH", store)
	if err := os.WriteFile(store+".enrolled", []byte("not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	captureLog(t)
	var stderr bytes.Buffer
	if code := run(&stderr, func(*http.Server) error { return nil }); code != 2 {
		t.Fatalf("an unreadable enrolled record started the service (%d)", code)
	}
	if !strings.Contains(stderr.String(), store+".enrolled") {
		t.Fatalf("the refusal does not name the record: %s", stderr.String())
	}
	// The control: with the record gone, the same environment starts and writes it.
	if err := os.Remove(store + ".enrolled"); err != nil {
		t.Fatal(err)
	}
	if code := run(&bytes.Buffer{}, func(*http.Server) error { return nil }); code != 0 {
		t.Fatalf("control: the start with no record failed (%d)", code)
	}
	if _, err := os.Stat(store + ".enrolled"); err != nil {
		t.Fatalf("the start did not write the enrolled record: %v", err)
	}
}

// Every pass that changes who is enrolled writes the enrolled record, so a
// crash right after a removal still revokes it at the next start.
func TestAPassThatRemovesAnAgentWritesTheEnrolledRecord(t *testing.T) {
	both := agentLine(triageAgent, "triage-key-0123456789") + agentLine(scannerAgent, "scanner-key-0123456789")
	path := agentsFileEnv(t, both)
	captureLog(t)
	cfg, err := config.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	srv := serverFor(cfg)
	srv.EnrolledPath = filepath.Join(t.TempDir(), "revocations.ndjson.enrolled")
	if _, err := srv.ReconcileEnrolled(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(agentLine(triageAgent, "triage-key-0123456789")), 0o600); err != nil {
		t.Fatal(err)
	}
	logReloads(srv)
	held, found, err := revoke.LoadEnrolled(srv.EnrolledPath)
	if err != nil || !found || len(held.Enrolled) != 1 || held.Enrolled[0] != triageAgent {
		t.Fatalf("after the removal the record holds %v (%v, %v), want the triage agent alone", held, found, err)
	}
}

// A removal found at the start (an agent the record enrols and the
// configuration does not) reaches the event stream like any other: the events
// writer is open before the start reconciles (invariant 35).
func TestARemovalFoundAtTheStartIsOnTheEventStream(t *testing.T) {
	agentsFileEnv(t, agentLine(triageAgent, "triage-key-0123456789"))
	store := filepath.Join(t.TempDir(), "revocations.ndjson")
	t.Setenv("VOUCHRYX_REVOCATIONS_PATH", store)
	events := filepath.Join(t.TempDir(), "events.ndjson")
	t.Setenv("VOUCHRYX_EVENTS_PATH", events)
	if err := revoke.SaveEnrolled(store+".enrolled", revoke.EnrolledRecord{Enrolled: []string{triageAgent, scannerAgent}}); err != nil {
		t.Fatal(err)
	}
	captureLog(t)
	var stderr bytes.Buffer
	if code := run(&stderr, func(*http.Server) error { return nil }); code != 0 {
		t.Fatalf("the start failed (%d): %s", code, stderr.String())
	}
	raw, err := os.ReadFile(events)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, "delegation_revoked") && strings.Contains(line, scannerAgent) && strings.Contains(line, "agents_file") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the removal revoked at the start is not on the event stream: %q", raw)
	}
}

// With no file to watch, a removal the list could not take is still tried
// again: the loop runs while there is an enrolled record (invariant 35).
func TestWithNoWatchedFileAPendingRemovalIsStillRetried(t *testing.T) {
	fileModeEnv(t)
	t.Setenv("VOUCHRYX_TRUSTED_ISSUERS", "")
	_ = os.Unsetenv("VOUCHRYX_TRUSTED_ISSUERS")
	t.Setenv("VOUCHRYX_AGENTS", strings.TrimSpace(agentLine(triageAgent, "triage-key-0123456789")))
	t.Setenv("VOUCHRYX_JWKS_RELOAD_SECONDS", "0")
	logs := captureLog(t)
	cfg, err := config.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	var sec atomic.Int64
	sec.Store(time.Now().Unix())
	clock := func() time.Time { return time.Unix(sec.Load(), 0) }
	srv := &api.Server{Cfg: cfg, Revs: revoke.NewWithClock(clock), Now: clock}
	srv.EnrolledPath = filepath.Join(t.TempDir(), "revocations.ndjson.enrolled")
	lapse := sec.Load() + 60
	for i := 0; i < revoke.MaxEntries; i++ {
		if err := srv.Revs.Add(revoke.Entry{JTI: fmt.Sprintf("filler-%d", i), Expires: lapse, Actor: "t", Reason: "fill"}); err != nil {
			t.Fatal(err)
		}
	}
	if got := srv.RevokeRemovedAgents([]string{scannerAgent}); len(got.Failed) != 1 {
		t.Fatalf("control: the full list took the removal: %+v", got)
	}
	sec.Store(lapse + 1)
	hup := make(chan os.Signal, 1)
	stop := watchFiles(srv, hup)
	defer stop()
	hup <- syscall.SIGHUP
	deadline := time.Now().Add(5 * time.Second)
	for len(srv.PendingRemovals()) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("with no watched file the pending removal was never retried:\n%s", logs)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A record the pass could not write is said, because a restart would then
// miss that pass's removals.
func TestARecordThatCouldNotBeWrittenIsSaid(t *testing.T) {
	logs := captureLog(t)
	logRemovals(api.AgentsReload{RecordErr: errors.New("no space left on device")})
	if !strings.Contains(logs.String(), "enrolled record could not be written") || !strings.Contains(logs.String(), "no space left") {
		t.Fatalf("a failed write of the enrolled record was not said:\n%s", logs)
	}
}

// dueStore is a store that is always due and counts its compactions.
type dueStore struct {
	compactions int
	err         error
}

func (d *dueStore) Append(revoke.Entry) error { return nil }
func (d *dueStore) Due(int) bool              { return true }
func (d *dueStore) Compact(es []revoke.Entry) (revoke.Compacted, error) {
	d.compactions++
	return revoke.Compacted{Entries: len(es), Recovered: d.err == nil}, d.err
}

// Every watcher pass asks the store whether a compaction is due and runs it
// (invariant 17): the file no longer grows until the next start, and a store
// that refused a write takes writes again at the next pass, not the next
// restart. What happened is said, and so is a compaction that failed.
func TestAPassCompactsADueStoreAndSaysSo(t *testing.T) {
	logs := captureLog(t)
	srv := serverFor(config.Config{})
	st := &dueStore{}
	srv.Store = st
	logReloads(srv)
	if st.compactions != 1 {
		t.Fatalf("a pass ran %d compaction(s) of a store that was due, want 1", st.compactions)
	}
	if !strings.Contains(logs.String(), "compacted the revocation store") || !strings.Contains(logs.String(), "takes writes again") {
		t.Fatalf("the pass did not say it compacted the store and that it recovered:\n%s", logs)
	}
	st.err = errors.New("no space left on device")
	logReloads(srv)
	if !strings.Contains(logs.String(), "could not be compacted") || !strings.Contains(logs.String(), "no space left") {
		t.Fatalf("a failed compaction was not said:\n%s", logs)
	}
}

// lockStore is a store whose lock file is no longer the one it holds.
type lockStore struct{ dueStore }

func (l *lockStore) Due(int) bool { return false }
func (l *lockStore) LockIntact() error {
	return errors.New("the lock /var/lib/vouchryx/revocations.ndjson.lock this process holds is gone")
}

// A lock file removed while the service runs excludes nobody (invariant 38):
// the watcher's pass asks the store and says so loudly, every pass, so an
// operator reading the log learns that a second process could now start.
func TestAPassSaysWhenTheStoresLockIsNoLongerInPlace(t *testing.T) {
	logs := captureLog(t)
	srv := serverFor(config.Config{})
	srv.Store = &lockStore{}
	logReloads(srv)
	if !strings.Contains(logs.String(), "WARNING: one process per revocation store is no longer enforced") ||
		!strings.Contains(logs.String(), "revocations.ndjson.lock") {
		t.Fatalf("a pass over a store whose lock is gone did not say so:\n%s", logs)
	}
	logs = captureLog(t)
	srv.Store = &dueStore{}
	logReloads(srv)
	if strings.Contains(logs.String(), "no longer enforced") {
		t.Fatalf("a pass over a store that cannot tell warned anyway:\n%s", logs)
	}
}

// A second start on a store another process holds refuses before it does
// anything outside itself (invariant 38): in keyryx mode it does not start
// asking Keyryx for a working key, because a second process restarting in a
// loop would otherwise spend the bounded live keys of the consumer the first
// one signs with.
func TestASecondStartOnAHeldStoreRefusesBeforeItAsksKeyryx(t *testing.T) {
	fake, _ := keyryxEnv(t)
	logs := captureLog(t)
	path := filepath.Join(t.TempDir(), "revocations.ndjson")
	held, _, err := revoke.OpenStore(path, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	t.Setenv("VOUCHRYX_REVOCATIONS_PATH", path)
	srv, code, stderr := started(t, errors.New("stop"))
	if srv != nil || code != 2 {
		t.Fatalf("a start on a held store was not refused: exit %d", code)
	}
	if !strings.Contains(stderr, path) {
		t.Fatalf("the refusal does not name the store:\n%s", stderr)
	}
	if strings.Contains(logs.String(), "signing with a working key Keyryx certifies") || fake.Delegations() != 0 {
		t.Fatalf("the refused start set up its Keyryx signer first (%d delegation(s)):\n%s", fake.Delegations(), logs)
	}
}
