package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
)

// peerSyncUserAgent is generic on purpose: it names the tool, never the site.
const peerSyncUserAgent = "vouchryx-peer-sync"

// peerSync is `vouchryx peer-sync`, the carrier of invariant 36: it fetches a
// peer site's GET /v1/revocations.jws and writes the body, byte for byte, to a
// file by rename, for this site's vouchryx to read. It holds no key and checks
// nothing a forger could not satisfy: the signature, the issuer and the signed
// moment are checked by the reader, so the carrier is trusted with nothing
// beyond delivering. It runs beside vouchryx, on the network that has a route
// out, so the process that holds the signing key needs none.
//
// One fetch: a GET with a timeout, no redirect followed, a body of at most the
// size a signed list may be, written only on a 200. A fetch that fails leaves
// the file as it was; the reader then ages the list it holds into a refusal.
// stop, when not nil, ends the loop (a test's); otherwise SIGINT or SIGTERM do.
func peerSync(args []string, stderr io.Writer, stop <-chan struct{}) int {
	fs := flag.NewFlagSet("peer-sync", flag.ContinueOnError)
	fs.SetOutput(stderr)
	from := fs.String("from", "", "the peer's signed list, https://<peer>/v1/revocations.jws")
	to := fs.String("to", "", "the absolute path of the file this site's vouchryx reads (VOUCHRYX_PEER_REVOCATIONS)")
	every := fs.Duration("every", 3*time.Second, "how often to fetch, from 1s to 30s")
	timeout := fs.Duration("timeout", 5*time.Second, "how long one fetch may take, from 1s to 30s")
	once := fs.Bool("once", false, "fetch once and exit: 0 when the file was written")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := peerSyncArgs(*from, *to, *every, *timeout, fs.NArg()); err != nil {
		fmt.Fprintf(stderr, "vouchryx peer-sync: refusing to start: %v\n", err)
		return 2
	}
	sweepTemporaries(*to, stderr)
	client := &http.Client{
		Timeout: *timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("a redirect is not followed: the list is fetched from the address given")
		},
	}
	if *once {
		if err := fetchOnce(client, *from, *to); err != nil {
			fmt.Fprintf(stderr, "vouchryx peer-sync: %v\n", err)
			return 1
		}
		return 0
	}
	if stop == nil {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		ch := make(chan struct{})
		go func() { <-sig; close(ch) }()
		stop = ch
	}
	fmt.Fprintf(stderr, "vouchryx peer-sync: fetching %s into %s every %v\n", *from, *to, *every)
	t := time.NewTicker(*every)
	defer t.Stop()
	failure := ""
	for {
		err := fetchOnce(client, *from, *to)
		switch {
		case err != nil && err.Error() != failure:
			failure = err.Error()
			fmt.Fprintf(stderr, "vouchryx peer-sync: %v; the file is left as it was, and the list in it ages\n", err)
		case err == nil && failure != "":
			failure = ""
			fmt.Fprintf(stderr, "vouchryx peer-sync: %s answers again\n", *from)
		}
		select {
		case <-stop:
			return 0
		case <-t.C:
		}
	}
}

// peerSyncArgs refuses a carrier that could not mean what it says.
func peerSyncArgs(from, to string, every, timeout time.Duration, extra int) error {
	u, err := url.Parse(from)
	switch {
	case extra > 0:
		return errors.New("peer-sync takes flags only")
	case from == "" || err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil:
		return fmt.Errorf("--from %q is not an http or https URL with a host and no userinfo", from)
	case to == "" || !filepath.IsAbs(to):
		return fmt.Errorf("--to %q is not an absolute path", to)
	case every < time.Second || every > 30*time.Second:
		return fmt.Errorf("--every %v is outside 1s to 30s: the reader refuses a list older than a minute", every)
	case timeout < time.Second || timeout > 30*time.Second:
		return fmt.Errorf("--timeout %v is outside 1s to 30s", timeout)
	}
	return nil
}

// fetchOnce fetches the list once and, on a 200, writes it by rename: a
// temporary file in the same directory, synced, then renamed over the target,
// so the reader sees the old list or the new one and never a part of either.
func fetchOnce(c *http.Client, from, to string) error {
	ctx, cancel := context.WithTimeout(context.Background(), c.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, from, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", peerSyncUserAgent)
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("fetching %s: %w", from, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetching %s: %s", from, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, delegation.MaxSnapshotBytes+1))
	if err != nil {
		return fmt.Errorf("reading %s: %w", from, err)
	}
	if len(body) > delegation.MaxSnapshotBytes {
		return fmt.Errorf("%s answered more than a signed list may be (%d bytes)", from, delegation.MaxSnapshotBytes)
	}
	if held, err := os.ReadFile(to); err == nil && bytes.Equal(held, body) { // #nosec G304 -- operator-supplied path, the file this carrier writes
		return nil
	}
	return writeByRename(to, body)
}

// tempPrefix names this target's temporaries, so a carrier sweeps only its
// own and never another peer's carrier's in the same directory.
func tempPrefix(to string) string { return "." + filepath.Base(to) + ".peer-sync-" }

// sweepTemporaries removes the temporaries a carrier killed between writing
// and renaming left beside its target. It runs once, before the first fetch,
// so nothing of this process's own is in flight.
func sweepTemporaries(to string, stderr io.Writer) {
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(to), globEscape(tempPrefix(to))+"*"))
	if err != nil {
		return
	}
	for _, m := range matches {
		if err := os.Remove(m); err == nil {
			fmt.Fprintf(stderr, "vouchryx peer-sync: removed %s, left by a carrier stopped mid-write\n", m)
		}
	}
}

// globEscape quotes the pattern characters of a file name for filepath.Glob.
func globEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`*?[\`, r) {
			b.WriteRune('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func writeByRename(to string, body []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(to), tempPrefix(to)+"*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil { // #nosec G302 -- a signed list is public, and vouchryx reads it as another user
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, to)
}
