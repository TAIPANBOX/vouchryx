package manifest_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// One process owns a revocation store (invariant 38). A second built binary
// started on the same VOUCHRYX_REVOCATIONS_PATH refuses to start and names the
// path; the lock is the kernel's, so a SIGKILL releases it and the next start
// takes the store.

// storeBinaries builds the binary and returns two environments that differ
// only in their listen address and share one revocation store.
func storeBinaries(t *testing.T) (bin, store string, first, second []string, firstAddr, secondAddr string) {
	t.Helper()
	_, r := load(t)
	bin = filepath.Join(t.TempDir(), "vouchryx")
	build := exec.Command("go", "build", "-o", bin, "./cmd/vouchryx")
	build.Dir = r
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building: %v\n%s", err, out)
	}
	full := workingEnvironment(t, r)
	store = filepath.Join(t.TempDir(), "revocations.ndjson")
	full["VOUCHRYX_REVOCATIONS_PATH"] = store
	firstAddr = full["VOUCHRYX_ADDR"]
	port, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	secondAddr = fmt.Sprintf("127.0.0.1:%d", port)
	for k, v := range full {
		first = append(first, k+"="+v)
		if k == "VOUCHRYX_ADDR" {
			v = secondAddr
		}
		second = append(second, k+"="+v)
	}
	return bin, store, first, second, firstAddr, secondAddr
}

func startListening(t *testing.T, bin string, env []string, addr string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(bin)
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if !waitFor(addr, 10*time.Second) {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("the service never listened on %s", addr)
	}
	return cmd
}

func TestASecondProcessOnTheSameStoreRefusesToStart(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	m, _ := load(t)
	bin, store, first, second, firstAddr, secondAddr := storeBinaries(t)
	owner := startListening(t, bin, first, firstAddr)
	defer func() { _ = owner.Process.Kill(); _ = owner.Wait() }()

	var stderr bytes.Buffer
	other := exec.Command(bin)
	other.Env = second
	other.Stderr = &stderr
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- other.Wait() }()
	select {
	case err := <-done:
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("the second process did not exit with a status: %v", err)
		}
		if want := m.Components[0].Checked.MissingRequiredExitCode; exit.ExitCode() != want {
			t.Fatalf("the second process exited %d, want %d", exit.ExitCode(), want)
		}
	case <-time.After(10 * time.Second):
		_ = other.Process.Kill()
		<-done
		t.Fatal("a second process on the same revocation store is still running; " +
			"two would each answer for revocations the other cannot see")
	}
	if !strings.Contains(stderr.String(), store) {
		t.Fatalf("the refusal does not name the store %s:\n%s", store, stderr.String())
	}
	if waitFor(secondAddr, 300*time.Millisecond) {
		t.Fatal("the second process listened on a store another process holds")
	}
	if !waitFor(firstAddr, time.Second) {
		t.Fatal("the process that holds the store stopped answering")
	}
}

func TestTheLockIsReleasedByAKill(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	bin, store, first, second, firstAddr, secondAddr := storeBinaries(t)
	owner := startListening(t, bin, first, firstAddr)
	_ = owner.Process.Kill()
	_ = owner.Wait()
	next := startListening(t, bin, second, secondAddr)
	defer func() { _ = next.Process.Kill(); _ = next.Wait() }()
	if _, err := os.Stat(store + ".lock"); err != nil {
		t.Fatalf("the store's lock file is not beside it: %v", err)
	}
}
