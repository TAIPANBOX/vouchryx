package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
	"github.com/TAIPANBOX/vouchryx/internal/config"
	"github.com/TAIPANBOX/vouchryx/internal/demo"
)

// The carrier of invariant 36: it fetches a peer's signed list and writes it,
// byte for byte, by rename. It checks nothing a forger could not satisfy and
// holds no key; the reader decides.

func TestTheCarrierWritesTheBodyByteForByteByRename(t *testing.T) {
	const body = "aGVhZGVy.cGF5bG9hZA.c2ln" // whatever the peer answered, exactly
	var ua atomic.Value
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua.Store(r.Header.Get("User-Agent"))
		_, _ = w.Write([]byte(body))
	}))
	defer peer.Close()
	dir := t.TempDir()
	to := filepath.Join(dir, "forge.jws")
	var stderr bytes.Buffer
	if code := peerSync([]string{"--from", peer.URL + "/v1/revocations.jws", "--to", to, "--once"}, &stderr, nil); code != 0 {
		t.Fatalf("the carrier failed (%d): %s", code, stderr.String())
	}
	got, err := os.ReadFile(to)
	if err != nil || string(got) != body {
		t.Fatalf("the file holds %q, %v", got, err)
	}
	if fi, _ := os.Stat(to); fi.Mode().Perm() != 0o644 {
		t.Fatalf("the file's mode is %v; vouchryx reads it as another user", fi.Mode().Perm())
	}
	if ua.Load() != peerSyncUserAgent {
		t.Fatalf("the carrier said it was %q", ua.Load())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("the carrier left a temporary file behind: %v", entries)
	}
}

func TestTheCarrierLeavesTheFileAsItWasOnAFailure(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"an error status": func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "down", http.StatusServiceUnavailable) },
		// A redirect is refused even to a place that would answer: the list is
		// fetched from the address the operator gave.
		"a redirect": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/moved" {
				_, _ = w.Write([]byte("moved"))
				return
			}
			http.Redirect(w, r, "/moved", http.StatusFound)
		},
		"a body over the cap": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(bytes.Repeat([]byte("a"), delegation.MaxSnapshotBytes+1))
		},
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			peer := httptest.NewServer(h)
			defer peer.Close()
			to := filepath.Join(t.TempDir(), "forge.jws")
			if err := os.WriteFile(to, []byte("held"), 0o644); err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			if code := peerSync([]string{"--from", peer.URL, "--to", to, "--once"}, &stderr, nil); code != 1 {
				t.Fatalf("a failed fetch exited %d", code)
			}
			if got, _ := os.ReadFile(to); string(got) != "held" {
				t.Fatalf("a failed fetch replaced the file with %d bytes", len(got))
			}
		})
	}
}

func TestTheCarrierRefusesArgumentsThatCouldNotMeanWhatTheySay(t *testing.T) {
	abs := filepath.Join(t.TempDir(), "f.jws")
	for name, args := range map[string][]string{
		"no source":           {"--to", abs},
		"not a URL":           {"--from", "forge.example/v1/revocations.jws", "--to", abs},
		"another scheme":      {"--from", "file:///etc/passwd", "--to", abs},
		"userinfo":            {"--from", "https://u:p@forge.example/x", "--to", abs},
		"a relative target":   {"--from", "https://127.0.0.1:1/x", "--to", "f.jws"},
		"too often":           {"--from", "https://127.0.0.1:1/x", "--to", abs, "--every", "500ms"},
		"too seldom":          {"--from", "https://127.0.0.1:1/x", "--to", abs, "--every", "31s"},
		"a timeout too long":  {"--from", "https://127.0.0.1:1/x", "--to", abs, "--timeout", "31s"},
		"an argument":         {"--from", "https://127.0.0.1:1/x", "--to", abs, "extra"},
		"an unknown flag":     {"--from", "https://127.0.0.1:1/x", "--to", abs, "--key", "k"},
		"a timeout too short": {"--from", "https://127.0.0.1:1/x", "--to", abs, "--timeout", "10ms"},
	} {
		// A carrier that started anyway fetches once from a port nobody
		// listens on and stops at once, so it answers 0 rather than hanging.
		var stderr bytes.Buffer
		stopped := make(chan struct{})
		close(stopped)
		if code := peerSync(args, &stderr, stopped); code != 2 {
			t.Errorf("%s: the carrier started (%d)", name, code)
		}
	}
}

// The loop fetches on every tick, writes only what changed, says a failure
// once and the recovery once, and stops when told.
func TestTheCarrierFetchesUntilStoppedAndSaysAFailureOnce(t *testing.T) {
	var n atomic.Int64
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch c := n.Add(1); {
		case c == 2 || c == 3:
			http.Error(w, "down", http.StatusBadGateway)
		default:
			_, _ = w.Write([]byte("list-" + time.Now().Format("150405.000000000")))
		}
	}))
	defer peer.Close()
	to := filepath.Join(t.TempDir(), "forge.jws")
	stop := make(chan struct{})
	done := make(chan int, 1)
	var stderr lockedBuffer
	go func() {
		done <- peerSync([]string{"--from", peer.URL, "--to", to, "--every", "1s"}, &stderr, stop)
	}()
	deadline := time.Now().Add(20 * time.Second)
	for n.Load() < 5 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	close(stop)
	if code := <-done; code != 0 {
		t.Fatalf("the carrier exited %d", code)
	}
	if n.Load() < 5 {
		t.Fatalf("the carrier fetched %d time(s) in 20s", n.Load())
	}
	out := stderr.String()
	if strings.Count(out, "502 Bad Gateway") != 1 || !strings.Contains(out, "answers again") {
		t.Fatalf("a failure was not said once and its recovery once:\n%s", out)
	}
	if got, _ := os.ReadFile(to); !strings.HasPrefix(string(got), "list-") {
		t.Fatalf("the file holds %q", got)
	}
}

// Invariant 36 from main's side: each peer line is said at the start, and a
// peer marked `unread` is said to be unread.
func TestTheStartupLogSaysWhatEachPeerLineMeans(t *testing.T) {
	fileModeEnv(t)
	forge, err := demo.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	jwks := filepath.Join(dir, "forge.jwks.json")
	if err := demo.WriteJWKS(jwks, &forge.PublicKey, "forge-1"); err != nil {
		t.Fatal(err)
	}
	const forgeIss = "https://vouchryx.forge.example"
	t.Setenv("VOUCHRYX_WORKLOAD_ISSUERS", forgeIss+"|"+ourIss+"|"+jwks+"|peer")
	for line, want := range map[string]string{
		forgeIss + "|unread":                         "is NOT read (unread)",
		forgeIss + "|" + filepath.Join(dir, "f.jws"): "reading the signed revocation list of the peer " + forgeIss,
	} {
		t.Setenv("VOUCHRYX_PEER_REVOCATIONS", line)
		logs := captureLog(t)
		if code := run(&bytes.Buffer{}, func(*http.Server) error { return nil }); code != 0 {
			t.Fatalf("%q refused the start (%d):\n%s", line, code, logs)
		}
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("%q: the startup log does not say %q:\n%s", line, want, logs)
		}
	}
	// A peer with no line refuses the start, naming the variable.
	t.Setenv("VOUCHRYX_PEER_REVOCATIONS", "")
	var stderr bytes.Buffer
	if code := run(&stderr, func(*http.Server) error { return nil }); code != 2 || !strings.Contains(stderr.String(), "VOUCHRYX_PEER_REVOCATIONS") {
		t.Fatalf("a peer with no revocations line started (%d): %s", code, stderr.String())
	}
}

// signedList is a peer's signed list as the peer's own route serves it.
func signedList(t *testing.T, k *ecdsa.PrivateKey, kid, iss string, asOf int64) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	h, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": kid, "typ": delegation.RevocationListTyp})
	c, _ := json.Marshal(map[string]any{"iss": iss, "as_of": asOf, "revocations": []any{}})
	signing := enc(h) + "." + enc(c)
	sum := sha256.Sum256([]byte(signing))
	r, sig, err := ecdsa.Sign(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	pad := func(n *big.Int) []byte { b := make([]byte, 32); return n.FillBytes(b) }
	return signing + "." + enc(append(pad(r), pad(sig)...))
}

// One hang-up reaches both watchers: the peers' lists are read at once, with
// their own interval far off, and the files' watcher hears it too.
func TestAHangUpReadsThePeersListsAtOnce(t *testing.T) {
	fileModeEnv(t)
	forge, err := demo.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	jwks := filepath.Join(dir, "forge.jwks.json")
	if err := demo.WriteJWKS(jwks, &forge.PublicKey, "forge-1"); err != nil {
		t.Fatal(err)
	}
	const forgeIss = "https://vouchryx.forge.example"
	list := filepath.Join(dir, "forge.jws")
	t.Setenv("VOUCHRYX_WORKLOAD_ISSUERS", forgeIss+"|"+ourIss+"|"+jwks+"|peer")
	t.Setenv("VOUCHRYX_PEER_REVOCATIONS", forgeIss+"|"+list)
	t.Setenv("VOUCHRYX_PEER_REVOCATIONS_RELOAD_SECONDS", "30")
	logs := captureLog(t)
	cfg, err := config.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	srv := serverFor(cfg)
	srv.PeerLists = peerLists(cfg)
	in := make(chan os.Signal, 1)
	files, peers := fanOut(in)
	stop := watchPeerLists(srv, peers)
	defer stop()
	if !strings.Contains(logs.String(), "was not taken") {
		t.Fatalf("the first read at the start, of a file not yet written, is not said:\n%s", logs)
	}
	if err := os.WriteFile(list, []byte(signedList(t, forge, "forge-1", forgeIss, time.Now().Unix())), 0o644); err != nil {
		t.Fatal(err)
	}
	in <- syscall.SIGHUP
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), "holding the list "+forgeIss) {
		if time.Now().After(deadline) {
			t.Fatalf("the hang-up did not read the peer's list:\n%s", logs)
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-files:
	case <-time.After(5 * time.Second):
		t.Fatal("the files' watcher never heard the hang-up")
	}
}

// A carrier killed between writing and renaming leaves a temporary beside its
// target; the next carrier for that target removes it at its start, and never
// another target's, which may be another carrier's write in flight.
func TestTheCarrierSweepsOnlyItsOwnTargetsTemporaries(t *testing.T) {
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("aGVhZGVy.cGF5bG9hZA.c2ln"))
	}))
	defer peer.Close()
	dir := t.TempDir()
	to := filepath.Join(dir, "forge[1].jws")
	mine := filepath.Join(dir, ".forge[1].jws.peer-sync-123")
	theirs := filepath.Join(dir, ".lab.jws.peer-sync-456")
	unrelated := filepath.Join(dir, "notes.txt")
	for _, f := range []string{mine, theirs, unrelated} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stderr bytes.Buffer
	if code := peerSync([]string{"--from", peer.URL + "/v1/revocations.jws", "--to", to, "--once"}, &stderr, nil); code != 0 {
		t.Fatalf("the carrier failed (%d): %s", code, stderr.String())
	}
	if _, err := os.Stat(mine); !os.IsNotExist(err) {
		t.Fatalf("the temporary a stopped carrier left is still there: %v", err)
	}
	for _, f := range []string{theirs, unrelated} {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("the carrier removed %s, which is not its own: %v", f, err)
		}
	}
	if !strings.Contains(stderr.String(), mine) {
		t.Fatalf("the sweep is not said: %s", stderr.String())
	}
}
