// The declaration in components.json is only worth reading if this repository
// proves it, and proves it by RUNNING rather than by describing.
//
// estate-gates cannot do this. It has no Go toolchain, no Rust one and no
// Python one, and building twenty-two repositories in its CI is a matrix it
// does not have. This repository already runs `go test ./... -race` on every
// push, so the marginal cost of a few process starts is seconds.
//
// What is proved here is exactly the `checked` bucket and nothing else. The
// `declared` bucket is not asserted against anything, on purpose: a test that
// pretended to verify a sentence about purpose would be the failure this whole
// design exists to avoid.
package manifest_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
	"github.com/TAIPANBOX/vouchryx/internal/demo"
	"github.com/TAIPANBOX/vouchryx/internal/keyryxtest"
)

type manifest struct {
	Schema     string `json:"schema"`
	Repo       string `json:"repo"`
	Components []struct {
		Name    string `json:"name"`
		Class   string `json:"class"`
		Checked struct {
			Package       string `json:"package"`
			ListenDefault string `json:"listen_default"`
			HealthPath    string `json:"health_path"`
			Env           map[string]struct {
				Required bool `json:"required"`
			} `json:"env"`
			MissingRequiredExitCode int `json:"missing_required_exit_code"`
		} `json:"checked"`
		Declared map[string]struct {
			Why string `json:"why"`
		} `json:"declared"`
	} `json:"components"`
}

func root(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		dir = filepath.Dir(dir)
	}
	t.Fatal("no go.mod above the test's working directory")
	return ""
}

func load(t *testing.T) (manifest, string) {
	t.Helper()
	r := root(t)
	raw, err := os.ReadFile(filepath.Join(r, "components.json"))
	if err != nil {
		t.Fatalf("components.json: %v", err)
	}
	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("components.json is not JSON this reader understands: %v", err)
	}
	if len(m.Components) == 0 {
		t.Fatal("components.json declares nothing, so this test measured nothing")
	}
	return m, r
}

// THE ONE THAT CLOSES THE HOLE. A binary this repository builds and does not
// declare is invisible from outside by construction, which is what estate-gates
// invariant 18 says about its own `runs` field.
func TestEveryBinaryThisRepositoryBuildsIsDeclaredAndTheReverse(t *testing.T) {
	m, r := load(t)

	// From the repository root, not from this package's directory: `./...`
	// resolves against the working directory and a test runs in its own.
	list := exec.Command("go", "list", "-f",
		`{{if eq .Name "main"}}{{.ImportPath}}{{end}}`, "./...")
	list.Dir = r
	out, err := list.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	built := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line != "" {
			built[line] = true
		}
	}
	if len(built) == 0 {
		t.Fatal("go list found no main package, so this test measured nothing")
	}

	declared := map[string]bool{}
	for _, c := range m.Components {
		if c.Checked.Package == "" {
			t.Errorf("component %q declares no package", c.Name)
			continue
		}
		declared[c.Checked.Package] = true
	}

	for p := range built {
		if !declared[p] {
			t.Errorf("this repository builds %s and components.json does not declare it. "+
				"A component nobody declared is one no deployment can be checked against.", p)
		}
	}
	for p := range declared {
		if !built[p] {
			t.Errorf("components.json declares %s and this repository does not build it", p)
		}
	}
}

// Every VOUCHRYX_ name in non-test source, against every one declared.
//
// It reads STRING LITERALS rather than walking calls to os.Getenv, and that is
// not laziness: config.go reads VOUCHRYX_ADDR through a local `env(name,
// fallback)` helper, so a reader that followed os.Getenv call sites would miss
// it and report a set that is quietly one short.
func TestEveryEnvironmentVariableThisRepositoryReadsIsDeclaredAndTheReverse(t *testing.T) {
	m, r := load(t)

	name := regexp.MustCompile(`"(VOUCHRYX_[A-Z0-9_]+)"`)
	read := map[string]bool{}
	err := filepath.Walk(filepath.Join(r, "internal"), func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, mm := range name.FindAllStringSubmatch(string(b), -1) {
			read[mm[1]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(read) == 0 {
		t.Fatal("no VOUCHRYX_ variable was found in the source, so this test measured nothing")
	}

	declared := map[string]bool{}
	for _, c := range m.Components {
		for k := range c.Checked.Env {
			declared[k] = true
		}
	}
	for v := range read {
		if !declared[v] {
			t.Errorf("this repository reads %s and components.json does not declare it", v)
		}
	}
	for v := range declared {
		if !read[v] {
			t.Errorf("components.json declares %s and nothing in this repository reads it", v)
		}
	}
}

// The declared default is the constant the service actually starts on.
func TestTheDeclaredListenDefaultIsTheOneTheServiceUses(t *testing.T) {
	m, r := load(t)
	b, err := os.ReadFile(filepath.Join(r, "internal", "config", "config.go"))
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`DefaultAddr\s*=\s*"([^"]+)"`).FindStringSubmatch(string(b))
	if found == nil {
		t.Fatal("config.go no longer defines DefaultAddr, so this test measured nothing")
	}
	for _, c := range m.Components {
		if c.Class != "service" {
			continue
		}
		if c.Checked.ListenDefault != found[1] {
			t.Errorf("components.json says %s listens on %q by default; config.go says %q",
				c.Name, c.Checked.ListenDefault, found[1])
		}
	}
}

// AND THE HALF NO CENTRAL FILE COULD EVER DO: start it.
//
// Removing one required variable at a time must produce the declared exit code,
// and a service started with only its required variables must answer its
// declared health path with no credential.
//
// wardryx one repository over starts happily with an EMPTY environment: it has
// no required variable at all, and comes up saying it has zero policies and an
// in-memory store. That difference between two services is invisible in any
// source-reading check and obvious in one that runs them.
//
// CORRECTED 2026-08-28. This comment used to add "and installs a built-in admin
// key", and that was false. `ParseKeys("")` there returns an empty map, so with
// no WARDRYX_KEYS there is no key of any kind and every /v1 route answers 401.
// It is fail-closed, and wardryx's own components.json now declares that and
// proves it by starting the service, which is where a claim about another
// repository's authentication belongs. Written here from reading its code
// rather than running it, believed for two days, and settled by `env -i`.
func TestTheServiceRefusesWithoutEachRequiredVariableAndAnswersItsHealthPath(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	m, r := load(t)

	var svc = m.Components[0]
	for _, c := range m.Components {
		if c.Class == "service" {
			svc = c
			break
		}
	}
	if svc.Class != "service" {
		t.Skip("this repository declares no service")
	}

	bin := filepath.Join(t.TempDir(), "svc")
	build := exec.Command("go", "build", "-o", bin, svc.Checked.Package)
	build.Dir = r
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the declared package: %v\n%s", err, out)
	}

	full := workingEnvironment(t, r)

	required := []string{}
	for k, v := range svc.Checked.Env {
		if v.Required {
			required = append(required, k)
		}
	}
	sort.Strings(required)
	if len(required) == 0 {
		t.Fatal("the service declares no required variable, so the refusal half measured nothing")
	}

	for _, missing := range required {
		env := []string{}
		for k, v := range full {
			if k != missing {
				env = append(env, k+"="+v)
			}
		}
		cmd := exec.Command(bin)
		cmd.Env = env
		err := cmd.Run()
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Errorf("without %s the service did not exit with a status: %v", missing, err)
			continue
		}
		if exit.ExitCode() != svc.Checked.MissingRequiredExitCode {
			t.Errorf("without %s the service exited %d; components.json declares %d",
				missing, exit.ExitCode(), svc.Checked.MissingRequiredExitCode)
		}
	}

	// AND THE CONVERSE, which a first version of this test did not check and
	// which therefore let `required: false` be written over a variable the
	// service actually refuses to start without. Declaring a required variable
	// optional is the direction that hurts: a launcher reads the declaration,
	// leaves it out, and the plane never comes up.
	for k, v := range svc.Checked.Env {
		if v.Required {
			continue
		}
		env := []string{}
		for kk, vv := range full {
			if kk != k {
				env = append(env, kk+"="+vv)
			}
		}
		cmd := exec.Command(bin)
		cmd.Env = env
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			var exit *exec.ExitError
			if errors.As(err, &exit) && exit.ExitCode() == svc.Checked.MissingRequiredExitCode {
				t.Errorf("components.json declares %s optional and the service exits %d "+
					"without it, which is what it does for a REQUIRED one", k,
					svc.Checked.MissingRequiredExitCode)
			}
		case <-time.After(2 * time.Second):
			// Still running without it, which is what optional means.
			_ = cmd.Process.Kill()
			<-done
		}
	}

	// And with everything it asked for, it answers where it said it would.
	env := []string{}
	for k, v := range full {
		env = append(env, k+"="+v)
	}
	cmd := exec.Command(bin)
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()

	addr := full["VOUCHRYX_ADDR"]
	if !waitFor(addr, 10*time.Second) {
		t.Fatalf("the service never listened on its declared default %s", addr)
	}
	url := "http://" + addr + svc.Checked.HealthPath
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET %s with no credential answered %d; a declared health path a "+
			"launcher polls must answer without one", url, resp.StatusCode)
	}
}

// The smallest environment the declaration says will work, built here rather
// than copied from a launcher, because the point is that the DECLARATION is
// sufficient.
func workingEnvironment(t *testing.T, r string) map[string]string {
	t.Helper()
	dir := t.TempDir()

	key := filepath.Join(dir, "signing.pem")
	gen := exec.Command("go", "run", "./cmd/vouchryx-demo", "keygen", "-out", filepath.Join(dir, "idp"), "-kid", "t")
	gen.Dir = r
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("minting a trusted issuer with this repository's own client: %v\n%s", err, out)
	}
	gen2 := exec.Command("go", "run", "./cmd/vouchryx-demo", "keygen", "-out", filepath.Join(dir, "signing"))
	gen2.Dir = r
	if out, err := gen2.CombinedOutput(); err != nil {
		t.Fatalf("minting a signing key: %v\n%s", err, out)
	}
	_ = key

	port, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	return map[string]string{
		"PATH":                     os.Getenv("PATH"),
		"HOME":                     os.Getenv("HOME"),
		"VOUCHRYX_ADDR":            addr,
		"VOUCHRYX_ISSUER":          "http://" + addr,
		"VOUCHRYX_SIGNING_KEY":     filepath.Join(dir, "signing.pem"),
		"VOUCHRYX_TRUSTED_ISSUERS": "https://idp.test|http://" + addr + "|" + filepath.Join(dir, "idp.jwks.json"),
	}
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func waitFor(addr string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

// Every `declared` entry carries its own reason. A declaration with no why is a
// claim wearing the costume of a decision.
func TestEveryDeclaredEntryCarriesItsReason(t *testing.T) {
	m, _ := load(t)
	for _, c := range m.Components {
		if len(c.Declared) == 0 {
			continue
		}
		for k, v := range c.Declared {
			if strings.TrimSpace(v.Why) == "" {
				t.Errorf("%s: declared entry %q has no `why`", c.Name, k)
			}
		}
	}
}

// A revocation outlives the process that recorded it. Killed, not stopped
// politely: SIGKILL gives the process no chance to flush anything, which is
// what a crash or an out-of-memory kill does.
func TestARevocationSurvivesARealRestart(t *testing.T) {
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
	full := workingEnvironment(t, r)
	full["VOUCHRYX_REVOKE_KEYS"] = "restart-test-key-0123456789"
	full["VOUCHRYX_REVOCATIONS_PATH"] = filepath.Join(t.TempDir(), "revocations.ndjson")
	env := []string{}
	for k, v := range full {
		env = append(env, k+"="+v)
	}
	addr := full["VOUCHRYX_ADDR"]
	start := func() *exec.Cmd {
		cmd := exec.Command(bin)
		cmd.Env = env
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if !waitFor(addr, 10*time.Second) {
			_ = cmd.Process.Kill()
			t.Fatalf("the service never listened on %s", addr)
		}
		return cmd
	}

	first := start()
	body := `{"actor":"user://acme/alice","reason":"credential in a paste","subject":"agent://acme/triage"}`
	req, err := http.NewRequest("POST", "http://"+addr+"/v1/revoke", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+full["VOUCHRYX_REVOKE_KEYS"])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the revocation answered %d before the restart", resp.StatusCode)
	}
	_ = first.Process.Kill()
	_ = first.Wait()

	second := start()
	defer func() { _ = second.Process.Kill(); _ = second.Wait() }()
	resp, err = http.Get("http://" + addr + "/v1/revocations")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got struct {
		Revocations []struct {
			Subject string `json:"subject"`
		} `json:"revocations"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	for _, e := range got.Revocations {
		if e.Subject == "agent://acme/triage" {
			return
		}
	}
	t.Fatalf("after a restart the list holds %+v; the revocation made before it is gone", got.Revocations)
}

// A VOUCHRYX_REVOCATIONS_PATH the service cannot open is the same class of
// mistake as a missing required variable: a service that logged and carried
// on would come up unable to keep a revocation and look healthy anyway.
func TestABadRevocationsPathRefusesToStart(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	m, r := load(t)
	var svc = m.Components[0]
	for _, c := range m.Components {
		if c.Class == "service" {
			svc = c
			break
		}
	}
	if svc.Class != "service" {
		t.Skip("this repository declares no service")
	}

	bin := filepath.Join(t.TempDir(), "vouchryx")
	build := exec.Command("go", "build", "-o", bin, "./cmd/vouchryx")
	build.Dir = r
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building: %v\n%s", err, out)
	}

	full := workingEnvironment(t, r)
	full["VOUCHRYX_REVOCATIONS_PATH"] = filepath.Join(t.TempDir(), "does-not-exist", "revocations.ndjson")
	env := []string{}
	for k, v := range full {
		env = append(env, k+"="+v)
	}

	cmd := exec.Command(bin)
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("a bad VOUCHRYX_REVOCATIONS_PATH did not exit with a status: %v", err)
		}
		if exit.ExitCode() != svc.Checked.MissingRequiredExitCode {
			t.Fatalf("a bad VOUCHRYX_REVOCATIONS_PATH exited %d, want %d (components.json's missing_required_exit_code)",
				exit.ExitCode(), svc.Checked.MissingRequiredExitCode)
		}
	case <-time.After(2 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatal("the service is still running with a revocations path it cannot open; " +
			"it must refuse to start rather than come up unable to keep a revocation")
	}
	if waitFor(full["VOUCHRYX_ADDR"], 300*time.Millisecond) {
		t.Fatal("the service listened despite a revocations path it could not open")
	}
}

// An empty audience in VOUCHRYX_TRUSTED_ISSUERS is refused by the BUILT binary,
// not only by the config package's own tests (CLAUDE.md invariant 22). The
// binary must exit with the declared code, and say on stderr which issuer.
func TestAnEmptyAudienceInTrustedIssuersRefusesTheBinaryNamingTheIssuer(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	m, r := load(t)
	var svc = m.Components[0]
	for _, c := range m.Components {
		if c.Class == "service" {
			svc = c
			break
		}
	}
	if svc.Class != "service" {
		t.Skip("this repository declares no service")
	}

	bin := filepath.Join(t.TempDir(), "vouchryx")
	build := exec.Command("go", "build", "-o", bin, "./cmd/vouchryx")
	build.Dir = r
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building: %v\n%s", err, out)
	}

	full := workingEnvironment(t, r)
	// iss|aud|jwks-path: blank the aud and keep the rest of the working line.
	parts := strings.SplitN(full["VOUCHRYX_TRUSTED_ISSUERS"], "|", 3)
	parts[1] = ""
	full["VOUCHRYX_TRUSTED_ISSUERS"] = strings.Join(parts, "|")
	env := []string{}
	for k, v := range full {
		env = append(env, k+"="+v)
	}

	var stderr bytes.Buffer
	cmd := exec.Command(bin)
	cmd.Env = env
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("an empty audience did not exit with a status: %v", err)
		}
		if exit.ExitCode() != svc.Checked.MissingRequiredExitCode {
			t.Fatalf("an empty audience exited %d, want %d (components.json's missing_required_exit_code)",
				exit.ExitCode(), svc.Checked.MissingRequiredExitCode)
		}
		if !strings.Contains(stderr.String(), parts[0]) || !strings.Contains(stderr.String(), "empty audience") {
			t.Fatalf("the refusal does not name the issuer %s: %q", parts[0], stderr.String())
		}
	case <-time.After(2 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatal("the service is still running with a trusted issuer that has no audience; " +
			"it must refuse to start rather than accept a token for any audience")
	}
}

// One action stops an agent and keeps it stopped across a crash, and one
// action lets it back (invariant 25), measured on the BUILT binary with no
// trusted issuer at all: an agents-only service, the shape a launcher runs
// when its agents have no human identity provider (invariant 23).
func TestAnAgentIsStoppedAndLetBackAcrossARealRestart(t *testing.T) {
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
	const agent, enrolment, revokeKey = "agent://acme.example/agents/triage", "manifest-enrolment-key-0123456789", "manifest-revoke-key-0123456789"
	sum := sha256.Sum256([]byte(enrolment))
	full := workingEnvironment(t, r)
	delete(full, "VOUCHRYX_TRUSTED_ISSUERS")
	full["VOUCHRYX_AGENTS"] = agent + "|agents|default|sha256:" + hex.EncodeToString(sum[:])
	full["VOUCHRYX_REVOKE_KEYS"] = revokeKey
	full["VOUCHRYX_REVOCATIONS_PATH"] = filepath.Join(t.TempDir(), "revocations.ndjson")
	env := []string{}
	for k, v := range full {
		env = append(env, k+"="+v)
	}
	addr, issuer := full["VOUCHRYX_ADDR"], full["VOUCHRYX_ISSUER"]
	start := func() *exec.Cmd {
		cmd := exec.Command(bin)
		cmd.Env = env
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if !waitFor(addr, 10*time.Second) {
			_ = cmd.Process.Kill()
			t.Fatalf("the agents-only service never listened on %s", addr)
		}
		return cmd
	}
	holder, err := demo.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	issue := func() int {
		n++
		proof, err := demo.Proof(holder, "POST", issuer+"/v1/token", fmt.Sprintf("manifest-%d-%d", n, time.Now().UnixNano()), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest("POST", "http://"+addr+"/v1/token", strings.NewReader("grant_type=client_credentials"))
		req.Header.Set("content-type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", proof)
		req.SetBasicAuth(url.QueryEscape(agent), url.QueryEscape(enrolment))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	admin := func(path, body string) int {
		req, _ := http.NewRequest("POST", "http://"+addr+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+revokeKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	first := start()
	if got := issue(); got != http.StatusOK {
		_ = first.Process.Kill()
		t.Fatalf("before the ban the enrolled agent got %d", got)
	}
	if got := admin("/v1/revoke", `{"subject":"`+agent+`","ban":true,"actor":"user://acme.example/op","reason":"stopped"}`); got != http.StatusOK {
		_ = first.Process.Kill()
		t.Fatalf("the ban answered %d", got)
	}
	if got := issue(); got != http.StatusBadRequest {
		_ = first.Process.Kill()
		t.Fatalf("right after the ban the agent got %d", got)
	}
	_ = first.Process.Kill()
	_ = first.Wait()

	second := start()
	defer func() { _ = second.Process.Kill(); _ = second.Wait() }()
	if got := issue(); got != http.StatusBadRequest {
		t.Fatalf("after a SIGKILL and a restart the banned agent got %d: the ban did not survive", got)
	}
	if got := admin("/v1/revoke/lift", `{"subject":"`+agent+`","actor":"user://acme.example/op","reason":"fixed"}`); got != http.StatusOK {
		t.Fatalf("the lift answered %d", got)
	}
	if got := issue(); got != http.StatusOK {
		t.Fatalf("after the lift the agent got %d", got)
	}
}

// A scoped revoke key read from the environment by the built binary does only
// what it names (invariant 30): it bans a person inside its prefix, is refused
// an agent and a lift, and a scope the binary cannot read exactly stops the
// start without the key in the message.
func TestAScopedRevokeKeyHoldsInTheRealBinary(t *testing.T) {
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
	const agent, enrolment = "agent://acme.example/agents/triage", "manifest-enrolment-key-0123456789"
	const fullKey, bridgeKey = "manifest-revoke-key-0123456789", "manifest-bridge-key-0123456789"
	sum := sha256.Sum256([]byte(enrolment))
	full := workingEnvironment(t, r)
	delete(full, "VOUCHRYX_TRUSTED_ISSUERS")
	full["VOUCHRYX_AGENTS"] = agent + "|agents|default|sha256:" + hex.EncodeToString(sum[:])
	full["VOUCHRYX_REVOKE_KEYS"] = fullKey + "," + bridgeKey + "|ban+revoke|user://acme.example/"
	envOf := func(m map[string]string) []string {
		var env []string
		for k, v := range m {
			env = append(env, k+"="+v)
		}
		return env
	}
	addr := full["VOUCHRYX_ADDR"]
	cmd := exec.Command(bin)
	cmd.Env = envOf(full)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	if !waitFor(addr, 10*time.Second) {
		t.Fatalf("the service never listened on %s", addr)
	}
	post := func(path, key, body string) int {
		req, _ := http.NewRequest("POST", "http://"+addr+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	ban := func(subject string) string {
		return `{"subject":"` + subject + `","ban":true,"actor":"agent://acme.example/idp-bridge","reason":"disabled at the IdP"}`
	}
	if got := post("/v1/revoke", bridgeKey, ban(agent)); got != http.StatusForbidden {
		t.Fatalf("the bridge key banning an agent answered %d, want 403", got)
	}
	if got := post("/v1/revoke", bridgeKey, ban("user://acme.example/ana")); got != http.StatusOK {
		t.Fatalf("the bridge key banning a person answered %d", got)
	}
	lift := `{"subject":"user://acme.example/ana","actor":"user://acme.example/op","reason":"back"}`
	if got := post("/v1/revoke/lift", bridgeKey, lift); got != http.StatusForbidden {
		t.Fatalf("the bridge key's lift answered %d, want 403", got)
	}
	if got := post("/v1/revoke/lift", fullKey, lift); got != http.StatusOK {
		t.Fatalf("control: the bare key's lift answered %d", got)
	}

	bad := map[string]string{}
	for k, v := range full {
		bad[k] = v
	}
	bad["VOUCHRYX_REVOKE_KEYS"] = fullKey + "," + bridgeKey + "|ban+steal|user://acme.example/"
	refused := exec.Command(bin)
	refused.Env = envOf(bad)
	out, err := refused.CombinedOutput()
	if err == nil {
		t.Fatalf("a malformed scope started the service: %s", out)
	}
	if !strings.Contains(string(out), "VOUCHRYX_REVOKE_KEYS") || strings.Contains(string(out), bridgeKey) {
		t.Fatalf("the refusal must name the variable and never the key: %s", out)
	}
}

// A provider rotates its signing key while the service runs. The key set a
// trusted issuer publishes is a file this service reads, and until it re-read
// that file a token signed with the new key was refused for as long as the
// process lived: found 2026-11-04 by the live run against Keycloak 26.8.1,
// whose new key was in the provider's published set within the second.
//
// The real binary, the real file replaced the way a refresh job replaces it
// (written beside, renamed over), and no wait longer than the reload interval
// this test sets.
func TestAProviderThatRotatesItsKeyIsFollowedByARealProcess(t *testing.T) {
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
	full := workingEnvironment(t, r)
	addr, issuer := full["VOUCHRYX_ADDR"], full["VOUCHRYX_ISSUER"]
	dir := filepath.Dir(full["VOUCHRYX_SIGNING_KEY"])
	jwksPath := filepath.Join(dir, "idp.jwks.json")
	full["VOUCHRYX_TRUSTED_ISSUERS"] += "|unbound"
	full["VOUCHRYX_JWKS_RELOAD_SECONDS"] = "1"

	oldKey, err := demo.ReadKey(filepath.Join(dir, "idp.pem"))
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := demo.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	holder, err := demo.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	publish := func(keys map[string]*ecdsa.PrivateKey) {
		var set delegation.Set
		for kid, k := range keys {
			set.Keys = append(set.Keys, delegation.FromPublic(&k.PublicKey, kid))
		}
		body, err := json.Marshal(set)
		if err != nil {
			t.Fatal(err)
		}
		beside := jwksPath + ".new"
		if err := os.WriteFile(beside, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(beside, jwksPath); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	exchange := func(key *ecdsa.PrivateKey, kid string) error {
		n++
		now := time.Now()
		subject, err := demo.InputToken(key, kid, "https://idp.test", issuer, "user://acme.example/ada", now, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		actor, err := demo.ActorToken(key, kid, "https://idp.test", issuer, "agent://acme.example/agents/triage", &holder.PublicKey, now, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := demo.Proof(holder, "POST", issuer+"/v1/token", fmt.Sprintf("rotation-%d-%d", n, now.UnixNano()), now)
		if err != nil {
			t.Fatal(err)
		}
		_, err = demo.Exchange(context.Background(), http.DefaultClient, "http://"+addr+"/v1/token", subject, actor, proof)
		return err
	}
	until := func(d time.Duration, want bool, key *ecdsa.PrivateKey, kid string) bool {
		deadline := time.Now().Add(d)
		for time.Now().Before(deadline) {
			if (exchange(key, kid) == nil) == want {
				return true
			}
			time.Sleep(200 * time.Millisecond)
		}
		return false
	}

	publish(map[string]*ecdsa.PrivateKey{"t": oldKey})
	cmd := exec.Command(bin)
	for k, v := range full {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	if !waitFor(addr, 10*time.Second) {
		t.Fatalf("the service never listened on %s", addr)
	}

	if err := exchange(oldKey, "t"); err != nil {
		t.Fatalf("before the rotation a token from the provider's key was refused: %v", err)
	}
	if err := exchange(newKey, "t2"); err == nil {
		t.Fatal("a token signed by a key the file does not hold was exchanged")
	}

	publish(map[string]*ecdsa.PrivateKey{"t": oldKey, "t2": newKey})
	if !until(10*time.Second, true, newKey, "t2") {
		t.Fatal("ten seconds after the provider's new key was published, a token signed by it was still refused: the process does not follow its key set file")
	}
	if err := exchange(oldKey, "t"); err != nil {
		t.Fatalf("adding the new key took the old one away: %v", err)
	}

	// A file that is not a key set is not a decision to trust nobody: the keys
	// already held stay in force, and the process goes on.
	if err := os.WriteFile(jwksPath, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2500 * time.Millisecond)
	if err := exchange(newKey, "t2"); err != nil {
		t.Fatalf("a broken key set file took the held keys away: %v", err)
	}

	// Removing a key from the file is how an operator stops trusting it.
	publish(map[string]*ecdsa.PrivateKey{"t2": newKey})
	if !until(10*time.Second, false, oldKey, "t") {
		t.Fatal("ten seconds after the old key was removed from the file, a token signed by it was still exchanged")
	}
	if err := exchange(newKey, "t2"); err != nil {
		t.Fatalf("the remaining key stopped working: %v", err)
	}
}

// VOUCHRYX_SIGNING_KEYS_PUBLISHED is read by the built binary: the keys it names
// are served beside the file key with a cache lifetime, a rewrite of the file is
// followed without a restart, and the setting refuses the start in keyryx mode
// (CLAUDE.md invariant 32).
func TestThePublishedKeysFileIsReadByTheRealBinary(t *testing.T) {
	envOf := func(m map[string]string) []string {
		var out []string
		for k, v := range m {
			out = append(out, k+"="+v)
		}
		return out
	}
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
	full := workingEnvironment(t, r)
	addr := full["VOUCHRYX_ADDR"]
	published := filepath.Join(t.TempDir(), "published.jwks.json")
	publish := func(keys ...*ecdsa.PrivateKey) string {
		set := delegation.Set{Keys: []delegation.JWK{}}
		var kid string
		for _, k := range keys {
			j := delegation.FromPublic(&k.PublicKey, "")
			var err error
			if kid, err = delegation.Thumbprint(j); err != nil {
				t.Fatal(err)
			}
			j.Kid = kid
			set.Keys = append(set.Keys, j)
		}
		body, err := json.Marshal(set)
		if err != nil {
			t.Fatal(err)
		}
		beside := published + ".new"
		if err := os.WriteFile(beside, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(beside, published); err != nil {
			t.Fatal(err)
		}
		return kid
	}
	next, err := demo.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	prev, err := demo.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	nextKid := publish(next)
	full["VOUCHRYX_SIGNING_KEYS_PUBLISHED"] = published
	full["VOUCHRYX_JWKS_RELOAD_SECONDS"] = "1"

	cmd := exec.Command(bin)
	cmd.Env = envOf(full)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	if !waitFor(addr, 10*time.Second) {
		t.Fatalf("the service never listened on %s", addr)
	}
	served := func() ([]string, string) {
		resp, err := http.Get("http://" + addr + "/.well-known/jwks.json")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var set delegation.Set
		if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
			t.Fatal(err)
		}
		var kids []string
		for _, k := range set.Keys {
			kids = append(kids, k.Kid)
		}
		return kids, resp.Header.Get("Cache-Control")
	}
	kids, cache := served()
	if len(kids) != 2 || kids[1] != nextKid {
		t.Fatalf("served kids %v, want the file key and the published next key %s", kids, nextKid)
	}
	if cache != "public, max-age=60" {
		t.Fatalf("the key set answered Cache-Control %q", cache)
	}
	active := kids[0]

	prevKid := publish(prev)
	deadline := time.Now().Add(10 * time.Second)
	for {
		kids, _ = served()
		if len(kids) == 2 && kids[0] == active && kids[1] == prevKid {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("ten seconds after the published file changed the binary serves %v, want %s and %s", kids, active, prevKid)
		}
		time.Sleep(200 * time.Millisecond)
	}

	// The setting is file mode's: with the keyryx signer the start is refused.
	bad := map[string]string{}
	for k, v := range full {
		bad[k] = v
	}
	bad["VOUCHRYX_SIGNER"] = "keyryx"
	bad["VOUCHRYX_KEYRYX_URL"] = "http://127.0.0.1:1"
	bad["VOUCHRYX_KEYRYX_CONSUMER"] = "vouchryx"
	bad["VOUCHRYX_KEYRYX_CREDENTIAL_FILE"] = published
	bad["VOUCHRYX_KEYRYX_ROOT_PIN"] = keyryxtest.NewRoot(t).Pin()
	port, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	bad["VOUCHRYX_ADDR"] = fmt.Sprintf("127.0.0.1:%d", port)
	// Bounded: a binary that accepted the setting would come up and wait for
	// Keyryx instead of exiting, and this test must fail rather than hang.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	refused := exec.CommandContext(ctx, bin)
	refused.Env = envOf(bad)
	out, err := refused.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(out), "VOUCHRYX_SIGNING_KEYS_PUBLISHED") {
		t.Fatalf("the published key set with the keyryx signer: err %v, output %s; want exit 2 naming the variable", err, out)
	}
}

// Invariant 33 in the built binary: an agent enrolled in VOUCHRYX_AGENTS_FILE
// while the process runs gets its token after a SIGHUP, with the interval off so
// nothing else could have read the file; the agent already enrolled is never
// refused meanwhile; and a file that cannot be used, read on the next hang-up,
// leaves both enrolled. The same process throughout: no restart, so no wait for
// a new working key. Red with SIGHUP unsubscribed, where a hang-up ends the
// process.
func TestAnAgentIsEnrolledInTheRealBinaryWithoutARestart(t *testing.T) {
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
	const triage, triageKey = "agent://acme.example/agents/triage", "manifest-triage-key-0123456789"
	const scanner, scannerKey = "agent://acme.example/agents/scanner", "manifest-scanner-key-0123456789"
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
	replace(line(triage, triageKey))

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
	issue := func(id, key string) int {
		n++
		proof, err := demo.Proof(holder, "POST", issuer+"/v1/token", fmt.Sprintf("enrol-%d-%d", n, time.Now().UnixNano()), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest("POST", "http://"+addr+"/v1/token", strings.NewReader("grant_type=client_credentials"))
		req.Header.Set("content-type", "application/x-www-form-urlencoded")
		req.Header.Set("DPoP", proof)
		req.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(key))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0 // the process is gone
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	hangUp := func() {
		if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatalf("sending SIGHUP: %v", err)
		}
	}

	if got := issue(triage, triageKey); got != http.StatusOK {
		t.Fatalf("the agent enrolled at start got %d", got)
	}
	if got := issue(scanner, scannerKey); got != http.StatusUnauthorized {
		t.Fatalf("control: the scanner got %d before it was enrolled", got)
	}

	replace(line(triage, triageKey) + line(scanner, scannerKey))
	hangUp()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if got := issue(triage, triageKey); got != http.StatusOK {
			t.Fatalf("the agent enrolled before got %d while the file was read again:\n%s", got, logs.String())
		}
		if issue(scanner, scannerKey) == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the scanner was never enrolled after the hang-up:\n%s", logs.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	replace(line(triage, triageKey) + "agent://acme.example/agents/broken|agents|default|sha256:short\n")
	hangUp()
	deadline = time.Now().Add(10 * time.Second)
	for !strings.Contains(logs.String(), "was not reloaded, the agents already enrolled stay enrolled") {
		if time.Now().After(deadline) {
			t.Fatalf("the broken file was never reported:\n%s", logs.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got := issue(scanner, scannerKey); got != http.StatusOK {
		t.Fatalf("a broken file dropped an enrolled agent: the scanner got %d", got)
	}
	if got := issue(triage, triageKey); got != http.StatusOK {
		t.Fatalf("a broken file dropped an enrolled agent: the triage agent got %d", got)
	}
	select {
	case err := <-exited:
		t.Fatalf("the process ended during the test (%v), so this was not one process:\n%s", err, logs.String())
	default:
	}
	if strings.Contains(logs.String(), triageKey) || strings.Contains(logs.String(), scannerKey) {
		t.Fatalf("an enrolment key reached the log:\n%s", logs.String())
	}
}

// lockedLog is a process's stderr read while the process still writes it.
type lockedLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
