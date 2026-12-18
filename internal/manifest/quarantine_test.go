package manifest_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
	"github.com/TAIPANBOX/vouchryx/internal/demo"
)

// Invariant 35 in the built binary: an agent removed from the agents file
// loses the token it already holds, on the public list a gateway polls, and
// removing the last agent enrols nobody. Measured on stack-k8s on 2026-12-10
// against v0.10.0: a removed agent's token kept working until it expired, and
// a file with the last agent removed was refused while every agent stayed.
func TestARemovedAgentLosesItsLiveTokenInTheRealBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	_, r := load(t)
	bin := filepath.Join(t.TempDir(), "vouchryx")
	build := exec.Command("go", "build", "-o", bin, "./cmd/vouchryx")
	build.Dir = r
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building: %v\n%s", err, out)
	}
	const triage, triageKey = "agent://acme.example/agents/triage", "quarantine-triage-key-0123456789"
	const scanner, scannerKey = "agent://acme.example/agents/scanner", "quarantine-scanner-key-0123456789"
	line := func(id, key string) string {
		sum := sha256.Sum256([]byte(key))
		return id + "|agents|default|sha256:" + hex.EncodeToString(sum[:]) + "\n"
	}
	dir := t.TempDir()
	agentsPath := filepath.Join(dir, "agents")
	replace := func(body string) {
		tmp := filepath.Join(dir, ".agents.tmp")
		if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, agentsPath); err != nil {
			t.Fatal(err)
		}
	}
	replace(line(triage, triageKey) + line(scanner, scannerKey))

	full := workingEnvironment(t, r)
	delete(full, "VOUCHRYX_TRUSTED_ISSUERS")
	full["VOUCHRYX_AGENTS_FILE"] = agentsPath
	full["VOUCHRYX_JWKS_RELOAD_SECONDS"] = "0"
	full["VOUCHRYX_AGENTS_RELOAD_SECONDS"] = "0"
	env := []string{}
	for k, v := range full {
		env = append(env, k+"="+v)
	}
	addr, issuer := full["VOUCHRYX_ADDR"], full["VOUCHRYX_ISSUER"]
	logs := &lockedLog{}
	cmd := exec.Command(bin)
	cmd.Env = env
	cmd.Stderr = logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	defer func() { _ = cmd.Process.Kill(); <-exited }()
	if !waitFor(addr, 10*time.Second) {
		t.Fatalf("the service never listened on %s:\n%s", addr, logs.String())
	}

	holder, err := demo.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	// issue returns the status and, on success, the token's jti, sub and iat.
	issue := func(id, key string) (int, string, string, int64) {
		n++
		proof, err := demo.Proof(holder, "POST", issuer+"/v1/token", fmt.Sprintf("q-%d-%d", n, time.Now().UnixNano()), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest("POST", "http://"+addr+"/v1/token", strings.NewReader("grant_type=client_credentials"))
		req.Header.Set("content-type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", proof)
		req.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(key))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, "", "", 0
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return resp.StatusCode, "", "", 0
		}
		var body struct {
			AccessToken string `json:"access_token"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(body.AccessToken, ".")
		raw, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		var c struct {
			JTI string  `json:"jti"`
			Sub string  `json:"sub"`
			Iat float64 `json:"iat"`
		}
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, c.JTI, c.Sub, int64(c.Iat)
	}
	// gateway is a door polling this process's public list, the agent-stack-go
	// consumer tokenfuse's gateway mirrors.
	gateway := func(jti, sub string, iat int64) bool {
		resp, err := http.Get("http://" + addr + "/v1/revocations")
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		snap, err := delegation.ParseSnapshot(raw)
		if err != nil {
			t.Fatalf("the public list does not parse: %v\n%s", err, raw)
		}
		revs := delegation.NewRevocations(time.Minute, delegation.FailClosed)
		if err := revs.Install(snap, time.Now()); err != nil {
			t.Fatal(err)
		}
		return revs.Check(jti, sub, iat, time.Now()).Revoked
	}
	hangUp := func() {
		if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatalf("sending SIGHUP: %v", err)
		}
	}
	waitLog := func(s string) {
		deadline := time.Now().Add(10 * time.Second)
		for !strings.Contains(logs.String(), s) {
			if time.Now().After(deadline) {
				t.Fatalf("the log never said %q:\n%s", s, logs.String())
			}
			time.Sleep(50 * time.Millisecond)
		}
	}

	code, sJTI, sSub, sIat := issue(scanner, scannerKey)
	if code != http.StatusOK || sSub != scanner {
		t.Fatalf("the scanner got %d (%q) before its removal", code, sSub)
	}
	code, tJTI, tSub, tIat := issue(triage, triageKey)
	if code != http.StatusOK {
		t.Fatalf("the triage agent got %d", code)
	}
	if gateway(sJTI, sSub, sIat) || gateway(tJTI, tSub, tIat) {
		t.Fatal("control: a token was revoked before any agent was removed")
	}

	replace(line(triage, triageKey))
	hangUp()
	waitLog("removed [" + scanner + "]; every token they held at their removal is revoked")
	if !gateway(sJTI, sSub, sIat) {
		t.Fatalf("the token the removed scanner held is not refused by a door reading the list:\n%s", logs.String())
	}
	if gateway(tJTI, tSub, tIat) {
		t.Fatal("removing the scanner revoked the triage agent's token")
	}
	if code, _, _, _ := issue(scanner, scannerKey); code != http.StatusUnauthorized {
		t.Fatalf("the removed scanner got %d for a new token", code)
	}

	// The last agent: an empty file is the state "no agent", taken and revoked.
	replace("")
	hangUp()
	waitLog("now 0 agent(s)")
	waitLog("removed [" + triage + "]; every token they held at their removal is revoked")
	if !gateway(tJTI, tSub, tIat) {
		t.Fatalf("the last agent's token is not refused after the file named no agent:\n%s", logs.String())
	}
	if code, _, _, _ := issue(triage, triageKey); code != http.StatusUnauthorized {
		t.Fatalf("the last agent got %d with no agent enrolled", code)
	}
	select {
	case err := <-exited:
		t.Fatalf("the process ended during the test (%v):\n%s", err, logs.String())
	default:
	}
	if strings.Contains(logs.String(), triageKey) || strings.Contains(logs.String(), scannerKey) {
		t.Fatalf("an enrolment key reached the log:\n%s", logs.String())
	}
}

// The review of #94: a removal made while the service is down used to revoke
// nothing, because the diff needed the previous list in memory. With a
// revocation store the enrolled agents are kept beside it, and the start
// revokes the agent the configuration no longer names.
func TestAnAgentRemovedWhileTheBinaryWasDownLosesItsTokenAtTheStart(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	_, r := load(t)
	bin := filepath.Join(t.TempDir(), "vouchryx")
	build := exec.Command("go", "build", "-o", bin, "./cmd/vouchryx")
	build.Dir = r
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building: %v\n%s", err, out)
	}
	const triage, triageKey = "agent://acme.example/agents/triage", "down-triage-key-0123456789"
	const scanner, scannerKey = "agent://acme.example/agents/scanner", "down-scanner-key-0123456789"
	line := func(id, key string) string {
		sum := sha256.Sum256([]byte(key))
		return id + "|agents|default|sha256:" + hex.EncodeToString(sum[:]) + "\n"
	}
	dir := t.TempDir()
	agentsPath := filepath.Join(dir, "agents")
	replace := func(body string) {
		tmp := filepath.Join(dir, ".agents.tmp")
		if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, agentsPath); err != nil {
			t.Fatal(err)
		}
	}
	replace(line(triage, triageKey) + line(scanner, scannerKey))

	full := workingEnvironment(t, r)
	delete(full, "VOUCHRYX_TRUSTED_ISSUERS")
	full["VOUCHRYX_AGENTS_FILE"] = agentsPath
	full["VOUCHRYX_REVOCATIONS_PATH"] = filepath.Join(dir, "revocations.ndjson")
	env := []string{}
	for k, v := range full {
		env = append(env, k+"="+v)
	}
	addr, issuer := full["VOUCHRYX_ADDR"], full["VOUCHRYX_ISSUER"]
	start := func() (*exec.Cmd, *lockedLog, chan error) {
		logs := &lockedLog{}
		cmd := exec.Command(bin)
		cmd.Env = env
		cmd.Stderr = logs
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		exited := make(chan error, 1)
		go func() { exited <- cmd.Wait() }()
		if !waitFor(addr, 10*time.Second) {
			t.Fatalf("the service never listened on %s:\n%s", addr, logs.String())
		}
		return cmd, logs, exited
	}

	cmd, _, exited := start()
	holder, err := demo.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := demo.Proof(holder, "POST", issuer+"/v1/token", fmt.Sprintf("down-%d", time.Now().UnixNano()), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("POST", "http://"+addr+"/v1/token", strings.NewReader("grant_type=client_credentials"))
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	req.Header.Set("DPoP", proof)
	req.SetBasicAuth(url.QueryEscape(scanner), url.QueryEscape(scannerKey))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the scanner got %d", resp.StatusCode)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(strings.Split(body.AccessToken, ".")[1])
	var c struct {
		JTI string  `json:"jti"`
		Iat float64 `json:"iat"`
	}
	_ = json.Unmarshal(raw, &c)

	// Stopped hard, the scanner taken out while nothing runs, started again.
	_ = cmd.Process.Kill()
	<-exited
	replace(line(triage, triageKey))
	cmd, logs, exited := start()
	defer func() { _ = cmd.Process.Kill(); <-exited }()

	list, err := http.Get("http://" + addr + "/v1/revocations")
	if err != nil {
		t.Fatal(err)
	}
	listRaw, _ := io.ReadAll(list.Body)
	_ = list.Body.Close()
	snap, err := delegation.ParseSnapshot(listRaw)
	if err != nil {
		t.Fatal(err)
	}
	revs := delegation.NewRevocations(time.Minute, delegation.FailClosed)
	if err := revs.Install(snap, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !revs.Check(c.JTI, scanner, int64(c.Iat), time.Now()).Revoked {
		t.Fatalf("the token of an agent removed while the service was down is not refused after the start:\n%s\n%s",
			listRaw, logs.String())
	}
	if revs.Check("other", triage, int64(c.Iat), time.Now()).Revoked {
		t.Fatal("the start revoked an agent that is still enrolled")
	}
	if !strings.Contains(logs.String(), "removed ["+scanner+"]; every token they held at their removal is revoked") {
		t.Fatalf("the start did not say it revoked the removed agent:\n%s", logs.String())
	}
}
