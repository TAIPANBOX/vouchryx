package peerlist

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
)

const (
	peerIss = "https://vouchryx.forge.example"
	peerKid = "forge-1"
	edge    = "agent://forge.example/agents/edge"
)

type entry = map[string]any

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func pad(n *big.Int) []byte {
	b := n.Bytes()
	return append(make([]byte, 32-len(b)), b...)
}

func sign(t *testing.T, k *ecdsa.PrivateKey, asOf int64, entries ...entry) string {
	t.Helper()
	if entries == nil {
		entries = []entry{}
	}
	h, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": peerKid, "typ": delegation.RevocationListTyp})
	c, _ := json.Marshal(map[string]any{"iss": peerIss, "as_of": asOf, "revocations": entries})
	in := b64(h) + "." + b64(c)
	sum := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64(append(pad(r), pad(s)...))
}

type stand struct {
	k    *ecdsa.PrivateKey
	keys delegation.Set
	path string
	l    *List
	now  time.Time
}

func newStand(t *testing.T) *stand {
	t.Helper()
	k := newKey(t)
	path := filepath.Join(t.TempDir(), "forge.jws")
	return &stand{k: k, keys: delegation.Set{Keys: []delegation.JWK{delegation.FromPublic(&k.PublicKey, peerKid)}},
		path: path, l: New(peerIss, path), now: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)}
}

func (s *stand) write(t *testing.T, raw string) {
	t.Helper()
	if err := os.WriteFile(s.path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (s *stand) read() Read { return s.l.ReadSignedFile(s.keys, s.now) }

// The age is the peer's: a list delivered late is as old as it is, measured
// from the moment the peer signed it, never from when this site read it.
func TestAListIsAgedFromItsSignedMomentNotItsDelivery(t *testing.T) {
	s := newStand(t)
	signed := s.now.Add(-50 * time.Second)
	s.write(t, sign(t, s.k, signed.Unix()))
	if r := s.read(); !r.Changed || r.Err != nil {
		t.Fatalf("the list was not taken: %+v", r)
	}
	if a := s.l.Check("x", []string{edge}, 0, signed.Add(MaxAge)); a.Revoked {
		t.Fatalf("a list exactly the maximum age old refused a miss: %+v", a)
	}
	if a := s.l.Check("x", []string{edge}, 0, signed.Add(MaxAge+time.Second)); !a.Revoked || a.Basis != delegation.BasisStale {
		t.Fatalf("a list a second past the maximum age, from its signed moment, answered %+v", a)
	}
}

func TestNothingHeldRefusesEveryMiss(t *testing.T) {
	s := newStand(t)
	if a := s.l.Check("x", []string{edge}, 0, s.now); !a.Revoked || a.Basis != delegation.BasisNever {
		t.Fatalf("a list never read answered %+v", a)
	}
	if _, ok := s.l.AsOf(); ok {
		t.Fatal("a list never read has a moment")
	}
}

func TestEveryNameTheCredentialGivesIsAsked(t *testing.T) {
	s := newStand(t)
	const local = "agent://acme.example/agents/edge"
	s.write(t, sign(t, s.k, s.now.Unix(), entry{"subject": local, "issued_before": s.now.Unix(), "expires": s.now.Add(time.Hour).Unix()}))
	s.read()
	if a := s.l.Check("x", []string{edge, local}, s.now.Unix(), s.now); a.Basis != delegation.BasisListed {
		t.Fatalf("the second name was not asked: %+v", a)
	}
	if a := s.l.Check("x", []string{edge}, s.now.Unix(), s.now); a.Revoked {
		t.Fatalf("an unlisted name was refused: %+v", a)
	}
}

// Cut at every byte, the file never verifies, never panics, and never empties
// the list held: its entry still refuses.
func TestAHostilePeerListFileNeverPanicsAndNeverEmptiesTheHeldList(t *testing.T) {
	s := newStand(t)
	good := sign(t, s.k, s.now.Unix(), entry{"jti": "dead", "expires": s.now.Add(time.Hour).Unix()})
	s.write(t, good)
	if r := s.read(); !r.Changed {
		t.Fatalf("the good list was not taken: %+v", r)
	}
	next := sign(t, s.k, s.now.Unix()+1)
	for i := 0; i < len(next); i++ {
		s.write(t, next[:i])
		if r := s.read(); r.Changed {
			t.Fatalf("a list cut at byte %d was taken", i)
		}
		if a := s.l.Check("dead", []string{edge}, 0, s.now); a.Basis != delegation.BasisListed {
			t.Fatalf("a list cut at byte %d emptied the held list: %+v", i, a)
		}
	}
	for _, hostile := range []string{"", "{}", "null", strings.Repeat(".", 3), next + ".", next + "\n", "\x00" + next} {
		s.write(t, hostile)
		if r := s.read(); r.Changed {
			t.Fatalf("%q was taken", hostile)
		}
	}
}

func TestAFailureIsReportedOnceAndTheRecoveryOnce(t *testing.T) {
	s := newStand(t)
	s.write(t, sign(t, s.k, s.now.Unix()))
	s.read()
	s.write(t, "garbage")
	if r := s.read(); r.Err == nil || !r.Noteworthy() {
		t.Fatalf("a broken file was not reported: %+v", r)
	}
	if r := s.read(); r.Noteworthy() {
		t.Fatalf("the same failure was reported twice: %+v", r)
	}
	s.write(t, sign(t, s.k, s.now.Unix()+1))
	if r := s.read(); !r.Recovered || !r.Changed || r.Err != nil {
		t.Fatalf("the recovery was not reported: %+v", r)
	}
	if r := s.read(); r.Noteworthy() {
		t.Fatalf("an unchanged file was reported: %+v", r)
	}
}

func TestAFileThatIsGoneLeavesTheListHeld(t *testing.T) {
	s := newStand(t)
	s.write(t, sign(t, s.k, s.now.Unix(), entry{"jti": "dead", "expires": s.now.Add(time.Hour).Unix()}))
	s.read()
	if err := os.Remove(s.path); err != nil {
		t.Fatal(err)
	}
	if r := s.read(); r.Err == nil {
		t.Fatalf("a missing file was not reported: %+v", r)
	}
	if a := s.l.Check("dead", nil, 0, s.now); a.Basis != delegation.BasisListed {
		t.Fatalf("a missing file emptied the held list: %+v", a)
	}
}

func TestAnOversizedOrIrregularFileIsRefusedWithoutBlocking(t *testing.T) {
	s := newStand(t)
	s.write(t, strings.Repeat("a", MaxFileBytes+1))
	if r := s.read(); r.Err == nil || !strings.Contains(r.Err.Error(), ErrTooLarge.Error()) {
		t.Fatalf("an oversized file was not refused as such: %+v", r)
	}
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("no FIFO here:", err)
	}
	l := New(peerIss, fifo)
	done := make(chan Read, 1)
	go func() { done <- l.ReadSignedFile(s.keys, s.now) }()
	select {
	case r := <-done:
		if r.Err == nil || !strings.Contains(r.Err.Error(), ErrNotARegularFile.Error()) {
			t.Fatalf("a FIFO was not refused: %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading a FIFO blocked")
	}
}

// A subject entry is handed on to be mirrored once, however often the list
// carrying it is read again, and a new moment for the same subject is new.
func TestASubjectEntryIsHandedOnOnce(t *testing.T) {
	s := newStand(t)
	e := entry{"subject": edge, "issued_before": s.now.Unix(), "expires": s.now.Add(time.Hour).Unix()}
	s.write(t, sign(t, s.k, s.now.Unix(), e, entry{"jti": "j", "expires": s.now.Add(time.Hour).Unix()}))
	if r := s.read(); len(r.New) != 1 || r.New[0].Subject != edge {
		t.Fatalf("the subject entry was not handed on: %+v", r.New)
	}
	s.write(t, sign(t, s.k, s.now.Unix()+1, e))
	if r := s.read(); !r.Changed || len(r.New) != 0 {
		t.Fatalf("the same entry was handed on twice: %+v", r)
	}
	s.write(t, sign(t, s.k, s.now.Unix()+2, e, entry{"subject": edge, "issued_before": s.now.Unix() + 2, "expires": s.now.Add(time.Hour).Unix()}))
	if r := s.read(); len(r.New) != 1 || r.New[0].IssuedBefore != s.now.Unix()+2 {
		t.Fatalf("a second revocation of the subject was not handed on: %+v", r.New)
	}
	// An entry already expired is not handed on.
	s.write(t, sign(t, s.k, s.now.Unix()+3, entry{"subject": "agent://forge.example/agents/old", "issued_before": 1, "expires": s.now.Unix()}))
	if r := s.read(); len(r.New) != 0 {
		t.Fatalf("an expired entry was handed on: %+v", r.New)
	}
}

// Whatever the peer sends over time, what this site remembers about it is one
// list: subjects named once and gone from the next list are forgotten.
func TestWhatIsRememberedOfAPeerIsBoundedByOneList(t *testing.T) {
	s := newStand(t)
	for i := 0; i < 50; i++ {
		var es []entry
		for j := 0; j < 20; j++ {
			es = append(es, entry{"subject": fmt.Sprintf("agent://forge.example/agents/a-%d-%d", i, j), "issued_before": s.now.Unix(), "expires": s.now.Add(time.Hour).Unix()})
		}
		s.now = s.now.Add(time.Second)
		s.write(t, sign(t, s.k, s.now.Unix(), es...))
		if r := s.read(); !r.Changed || len(r.New) != 20 {
			t.Fatalf("list %d: %+v", i, r)
		}
	}
	if n := len(s.l.seen); n != 20 {
		t.Fatalf("this site remembers %d subjects of a peer whose list names 20", n)
	}
}

// A list naming one subject at many moments hands it on once, at the latest.
func TestOneSubjectAtManyMomentsIsHandedOnOnceAtTheLatest(t *testing.T) {
	s := newStand(t)
	var es []entry
	for i := 0; i < 30; i++ {
		es = append(es, entry{"subject": edge, "issued_before": s.now.Unix() - int64(i), "expires": s.now.Add(time.Hour).Unix()})
	}
	s.write(t, sign(t, s.k, s.now.Unix(), es...))
	if r := s.read(); len(r.New) != 1 || r.New[0].IssuedBefore != s.now.Unix() {
		t.Fatalf("one subject at thirty moments was handed on as %+v", r.New)
	}
}

// Opening the file never blocks, whatever the path names: a FIFO with no
// writer opens at once (and its descriptor is then refused).
func TestOpeningAFIFOForReadingDoesNotBlock(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("no FIFO here:", err)
	}
	done := make(chan error, 1)
	go func() {
		f, err := openForRead(fifo)
		if err == nil {
			_ = f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("a FIFO could not be opened to be judged: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("opening a FIFO with no writer blocked")
	}
}

// A carrier that swaps a FIFO in and out under the same name, as fast as it
// can, never blocks the reader: the type is judged on the descriptor opened,
// not on a stat taken before the open.
func TestAFIFOSwappedUnderTheReaderNeverBlocksIt(t *testing.T) {
	s := newStand(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "forge.jws")
	fifo := filepath.Join(dir, "fifo")
	regular := filepath.Join(dir, "regular")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("no FIFO here:", err)
	}
	stop := make(chan struct{})
	var swaps sync.WaitGroup
	swaps.Add(1)
	go func() {
		defer swaps.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if i%2 == 0 {
				_ = os.WriteFile(regular, []byte("x"), 0o600)
				_ = os.Rename(regular, path)
			} else {
				_ = os.Remove(fifo)
				_ = syscall.Mkfifo(fifo, 0o600)
				_ = os.Rename(fifo, path)
			}
		}
	}()
	l := New(peerIss, path)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 3000; i++ {
			l.ReadSignedFile(s.keys, s.now)
		}
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("a FIFO swapped in under the reader blocked it")
	}
	close(stop)
	swaps.Wait()
}

// A token's entry that also names its subject, with no moment, revokes the
// token and not the subject, so it is not handed on to be mirrored; one with a
// moment is the subject's revocation at the peer, and is.
func TestATokensEntryNamingItsSubjectIsNotHandedOnAsTheSubjects(t *testing.T) {
	s := newStand(t)
	exp := s.now.Add(time.Hour).Unix()
	s.write(t, sign(t, s.k, s.now.Unix(),
		entry{"jti": "tok-1", "subject": edge, "expires": exp},
		entry{"jti": "tok-2", "subject": "agent://forge.example/agents/other", "issued_before": s.now.Unix(), "expires": exp},
		entry{"jti": "tok-3", "issued_before": s.now.Unix(), "expires": exp}))
	r := s.read()
	if r.Err != nil || r.Entries != 3 {
		t.Fatalf("control: the list was not read: %+v", r)
	}
	if len(r.New) != 1 || r.New[0].Subject != "agent://forge.example/agents/other" {
		t.Fatalf("handed on %+v, want only the entry with a moment", r.New)
	}
}

// An entry already expired matches no token and is not handed on.
func TestAnExpiredSubjectEntryIsNotHandedOn(t *testing.T) {
	s := newStand(t)
	s.write(t, sign(t, s.k, s.now.Unix(),
		entry{"subject": edge, "issued_before": s.now.Unix() - 120, "expires": s.now.Unix()}))
	if r := s.read(); r.Err != nil || len(r.New) != 0 {
		t.Fatalf("an expired entry was handed on: %+v", r)
	}
}
