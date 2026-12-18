package manifest_test

import (
	"crypto/ecdsa"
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
	"testing"
	"time"

	"github.com/TAIPANBOX/vouchryx/internal/demo"
)

// Two real processes of this binary, one per site (CLAUDE.md invariant 34): the
// forge issues its agent a token addressed to the cloud, and the cloud, which
// marks the forge as a peer in VOUCHRYX_WORKLOAD_ISSUERS and binds the agent to
// it, issues the agent its own token in exchange. Everything a launcher sets is
// read from the environment, the forge's key set is the one the forge serves,
// and the replay cache is the one main wires.
func TestAPeerSitesAgentIsIssuedACloudTokenByTheRealBinary(t *testing.T) {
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
	const edge, edgeKey = "agent://forge.example/agents/edge", "manifest-forge-edge-key-0123456789"
	sum := sha256.Sum256([]byte(edgeKey))

	forgeEnv, cloudEnv := workingEnvironment(t, r), workingEnvironment(t, r)
	forgeIss, cloudIss := forgeEnv["VOUCHRYX_ISSUER"], cloudEnv["VOUCHRYX_ISSUER"]
	delete(forgeEnv, "VOUCHRYX_TRUSTED_ISSUERS")
	forgeEnv["VOUCHRYX_AGENTS"] = edge + "|edge|forge|sha256:" + hex.EncodeToString(sum[:])
	forgeEnv["VOUCHRYX_ALLOWED_AUDIENCES"] = forgeIss + "," + cloudIss

	start := func(name string, full map[string]string) *lockedLog {
		env := []string{}
		for k, v := range full {
			env = append(env, k+"="+v)
		}
		logs := &lockedLog{}
		cmd := exec.Command(bin)
		cmd.Env = env
		cmd.Stderr = logs
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		exited := make(chan error, 1)
		go func() { exited <- cmd.Wait() }()
		t.Cleanup(func() { _ = cmd.Process.Kill(); <-exited })
		if !waitFor(full["VOUCHRYX_ADDR"], 10*time.Second) {
			t.Fatalf("the %s never listened:\n%s", name, logs.String())
		}
		return logs
	}
	forgeLogs := start("forge", forgeEnv)

	// The cloud trusts the key set the forge actually serves.
	resp, err := http.Get(forgeIss + "/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	jwks, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	jwksPath := filepath.Join(t.TempDir(), "forge.jwks.json")
	if err := os.WriteFile(jwksPath, jwks, 0o600); err != nil {
		t.Fatal(err)
	}
	delete(cloudEnv, "VOUCHRYX_TRUSTED_ISSUERS")
	cloudEnv["VOUCHRYX_WORKLOAD_ISSUERS"] = forgeIss + "|" + cloudIss + "|" + jwksPath + "|peer"
	cloudEnv["VOUCHRYX_AGENTS"] = edge + "|edge|forge|workload:" + forgeIss + "#" + edge
	cloudEnv["VOUCHRYX_PEER_REVOCATIONS"] = forgeIss + "|unread"
	cloudLogs := start("cloud", cloudEnv)

	holder, err := demo.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	post := func(iss string, k *ecdsa.PrivateKey, form url.Values, basic bool) (int, map[string]any) {
		n++
		proof, err := demo.Proof(k, "POST", iss+"/v1/token", fmt.Sprintf("peer-%d-%d", n, time.Now().UnixNano()), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		form.Set("grant_type", "client_credentials")
		req, _ := http.NewRequest("POST", iss+"/v1/token", strings.NewReader(form.Encode()))
		req.Header.Set("content-type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", proof)
		if basic {
			req.SetBasicAuth(url.QueryEscape(edge), url.QueryEscape(edgeKey))
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		return resp.StatusCode, body
	}
	forgeToken := func() string {
		code, body := post(forgeIss, holder, url.Values{"resource": {cloudIss}}, true)
		tok, _ := body["access_token"].(string)
		if code != http.StatusOK || tok == "" {
			t.Fatalf("the forge did not issue its agent a token for the cloud: %d %v\n%s", code, body, forgeLogs.String())
		}
		return tok
	}
	present := func(k *ecdsa.PrivateKey, assertion string) (int, map[string]any) {
		return post(cloudIss, k, url.Values{
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {assertion},
		}, false)
	}

	first := forgeToken()
	code, body := present(holder, first)
	if code != http.StatusOK {
		t.Fatalf("the cloud refused the forge's agent: %d %v\n%s", code, body, cloudLogs.String())
	}
	tok, _ := body["access_token"].(string)
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWS: %q", tok)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	_ = json.Unmarshal(raw, &claims)
	if claims["iss"] != cloudIss || claims["sub"] != edge || claims["aud"] != cloudIss || claims["auth_src"] != "workload:"+forgeIss {
		t.Fatalf("the cloud token's claims = %v", claims)
	}

	if code, _ := present(holder, first); code != http.StatusBadRequest {
		t.Fatalf("the same forge token presented twice answered %d the second time", code)
	}
	thief, err := demo.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	second := forgeToken()
	if code, _ := present(thief, second); code != http.StatusBadRequest {
		t.Fatalf("a forge token presented with another key answered %d", code)
	}
	if code, _ := present(holder, second); code != http.StatusOK {
		t.Fatalf("after a thief's attempt the holder's own token answered %d\n%s", code, cloudLogs.String())
	}
	for _, reason := range []string{"peer_assertion_replayed", "peer_assertion_key_mismatch"} {
		if !strings.Contains(cloudLogs.String(), reason) {
			t.Errorf("the cloud's log does not name %s:\n%s", reason, cloudLogs.String())
		}
	}
}

// Invariant 36 end to end, three real processes: the forge, the carrier
// (`vouchryx peer-sync`, the same binary) and the cloud, which reads the
// forge's signed list from the file the carrier writes. Before the first list
// arrives the cloud refuses the forge's agent and spends nothing; once it has
// arrived the same token is exchanged; a subject revocation at the forge then
// refuses the forge token issued before it, is mirrored onto the agent the
// cloud binds, and a token the forge issues after it is exchanged again.
func TestTwoRealSitesShareOneRevocation(t *testing.T) {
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
	const edge, edgeKey = "agent://forge.example/agents/edge", "manifest-forge-edge-key-0123456789"
	const revokeKey = "manifest-forge-revoke-key-0123456789"
	sum := sha256.Sum256([]byte(edgeKey))

	forgeEnv, cloudEnv := workingEnvironment(t, r), workingEnvironment(t, r)
	forgeIss, cloudIss := forgeEnv["VOUCHRYX_ISSUER"], cloudEnv["VOUCHRYX_ISSUER"]
	delete(forgeEnv, "VOUCHRYX_TRUSTED_ISSUERS")
	forgeEnv["VOUCHRYX_AGENTS"] = edge + "|edge|forge|sha256:" + hex.EncodeToString(sum[:])
	forgeEnv["VOUCHRYX_ALLOWED_AUDIENCES"] = forgeIss + "," + cloudIss
	forgeEnv["VOUCHRYX_REVOKE_KEYS"] = revokeKey

	run := func(name string, full map[string]string, args ...string) *lockedLog {
		env := []string{}
		for k, v := range full {
			env = append(env, k+"="+v)
		}
		logs := &lockedLog{}
		cmd := exec.Command(bin, args...)
		cmd.Env = env
		cmd.Stderr = logs
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		exited := make(chan error, 1)
		go func() { exited <- cmd.Wait() }()
		t.Cleanup(func() { _ = cmd.Process.Kill(); <-exited })
		if addr := full["VOUCHRYX_ADDR"]; len(args) == 0 && !waitFor(addr, 10*time.Second) {
			t.Fatalf("the %s never listened:\n%s", name, logs.String())
		}
		return logs
	}
	forgeLogs := run("forge", forgeEnv)

	resp, err := http.Get(forgeIss + "/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	jwks, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	dir := t.TempDir()
	jwksPath := filepath.Join(dir, "forge.jwks.json")
	if err := os.WriteFile(jwksPath, jwks, 0o600); err != nil {
		t.Fatal(err)
	}
	listPath := filepath.Join(dir, "forge.revocations.jws")
	delete(cloudEnv, "VOUCHRYX_TRUSTED_ISSUERS")
	cloudEnv["VOUCHRYX_WORKLOAD_ISSUERS"] = forgeIss + "|" + cloudIss + "|" + jwksPath + "|peer"
	cloudEnv["VOUCHRYX_AGENTS"] = edge + "|edge|forge|workload:" + forgeIss + "#" + edge
	cloudEnv["VOUCHRYX_PEER_REVOCATIONS"] = forgeIss + "|" + listPath
	cloudEnv["VOUCHRYX_PEER_REVOCATIONS_RELOAD_SECONDS"] = "1"
	cloudLogs := run("cloud", cloudEnv)

	holder, err := demo.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	post := func(iss string, form url.Values, basic bool) (int, map[string]any) {
		n++
		proof, err := demo.Proof(holder, "POST", iss+"/v1/token", fmt.Sprintf("sites-%d-%d", n, time.Now().UnixNano()), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		form.Set("grant_type", "client_credentials")
		req, _ := http.NewRequest("POST", iss+"/v1/token", strings.NewReader(form.Encode()))
		req.Header.Set("content-type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", proof)
		if basic {
			req.SetBasicAuth(url.QueryEscape(edge), url.QueryEscape(edgeKey))
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		return resp.StatusCode, body
	}
	forgeToken := func() string {
		code, body := post(forgeIss, url.Values{"resource": {cloudIss}}, true)
		tok, _ := body["access_token"].(string)
		if code != http.StatusOK || tok == "" {
			t.Fatalf("the forge did not issue its agent a token for the cloud: %d %v\n%s", code, body, forgeLogs.String())
		}
		return tok
	}
	present := func(assertion string) (int, map[string]any) {
		return post(cloudIss, url.Values{
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {assertion},
		}, false)
	}
	eventually := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("%s did not happen in 15s\ncloud:\n%s", what, cloudLogs.String())
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// No list yet: refused, logged, and the token is not spent.
	first := forgeToken()
	if code, body := present(first); code != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("with no list from the forge the cloud answered %d %v", code, body)
	}
	eventually("the cloud's log saying why", func() bool {
		return strings.Contains(cloudLogs.String(), "peer_revocations_never_read")
	})

	carrierLogs := run("carrier", map[string]string{"PATH": os.Getenv("PATH")},
		"peer-sync", "--from", forgeIss+"/v1/revocations.jws", "--to", listPath, "--every", "1s")
	eventually("the cloud reading the forge's list", func() bool {
		return strings.Contains(cloudLogs.String(), "holding the list "+forgeIss+" signed as of")
	})
	if code, body := present(first); code != http.StatusOK {
		t.Fatalf("once the list arrived the same forge token answered %d %v\ncarrier:\n%s\ncloud:\n%s", code, body, carrierLogs.String(), cloudLogs.String())
	}

	// A subject revocation at the forge.
	held := forgeToken()
	req, _ := http.NewRequest("POST", forgeIss+"/v1/revoke", strings.NewReader(
		`{"subject":"`+edge+`","actor":"user://forge.example/op","reason":"incident at the forge"}`))
	req.Header.Set("Authorization", "Bearer "+revokeKey)
	req.Header.Set("content-type", "application/json")
	rr, err := http.DefaultClient.Do(req)
	if err != nil || rr.StatusCode != http.StatusOK {
		t.Fatalf("the forge refused the revocation: %v %v", rr, err)
	}
	_ = rr.Body.Close()
	// Until the next list reaches the cloud the held token still works: that
	// window is the carrier's interval plus the reread, which the README states.
	eventually("the forge's revocation reaching the cloud", func() bool {
		return strings.Contains(cloudLogs.String(), ", 1 entr(ies)")
	})
	if code, body := present(held); code != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("a forge token issued before the forge revoked its agent answered %d %v", code, body)
	}
	eventually("the refusal naming the peer's list", func() bool {
		return strings.Contains(cloudLogs.String(), "peer_assertion_revoked")
	})
	eventually("the mirror onto the cloud's agent", func() bool {
		resp, err := http.Get(cloudIss + "/v1/revocations")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return strings.Contains(string(b), `"subject":"`+edge+`"`)
	})

	// Revoking is not banning: a token the forge issues from the next second on
	// is exchanged again.
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(1100 * time.Millisecond)))
	if code, body := present(forgeToken()); code != http.StatusOK {
		t.Fatalf("a forge token issued after the revocation answered %d %v\n%s", code, body, cloudLogs.String())
	}
}
