// Command vouchryx issues short-lived, sender-constrained delegation tokens.
//
// It is the mechanism agent-passport SPEC section 2 points at and deliberately
// does not provide: the Passport NAMES an agent and records who acted on whose
// behalf; it does not prove possession and carries no freshness. RFC 8693 token
// exchange with nested `act`, sender-constrained by RFC 9449 DPoP, is that
// proof. Nothing here replaces `on_behalf_of`; this is what makes it provable.
//
// Configuration, all required except the first:
//
//	VOUCHRYX_ADDR             where to listen (default 127.0.0.1:4310)
//	VOUCHRYX_ISSUER           the `iss` this service puts on every token
//	VOUCHRYX_SIGNING_KEY      PEM EC private key; ES256 is what it issues, unless VOUCHRYX_SIGNER=keyryx
//	VOUCHRYX_SIGNER           "file" (default) or "keyryx": a working key Keyryx certifies, in memory, renewed
//	VOUCHRYX_KEYRYX_URL       keyryx custody API origin, required with keyryx
//	VOUCHRYX_KEYRYX_CONSUMER  the consumer name Keyryx's policy grants the key to, required with keyryx
//	VOUCHRYX_KEYRYX_SOCKET    the unix socket custody gave this consumer, or
//	VOUCHRYX_KEYRYX_CREDENTIAL_FILE  its key or projected token file: exactly one of the two with keyryx
//	VOUCHRYX_KEYRYX_ROOT_PIN  the delegation root's kids (ES384 and ML-DSA-65), required with keyryx
//	VOUCHRYX_TRUSTED_ISSUERS  `iss|aud|jwks-path[|unbound]` per line; optional once VOUCHRYX_AGENTS enrols an agent
//	VOUCHRYX_SIGNING_KEYS_PUBLISHED  a JWK Set of public keys served beside the file key and never signing, optional, file mode only
//	VOUCHRYX_JWKS_RELOAD_SECONDS  how often the key set files above are read again, default 30; 0 never
//	VOUCHRYX_AGENTS_RELOAD_SECONDS  how often the agents file is read again, default 5; 0 only on SIGHUP
//	VOUCHRYX_TTL_SECONDS      default 300, capped at one hour
//	VOUCHRYX_EVENTS_PATH      agent-event NDJSON, optional
//	VOUCHRYX_REVOCATIONS_PATH where revocations are kept across a restart, optional
//	VOUCHRYX_CLIENTS          Cross App Access client table, optional; unset closes the grant
//	VOUCHRYX_RESOURCES        Cross App Access resources, required once VOUCHRYX_CLIENTS is set
//	VOUCHRYX_XAA_REQUIRE_DPOP "true" or "false" (default), optional
//	VOUCHRYX_ALLOWED_AUDIENCES audiences a token may be issued for, optional
//	VOUCHRYX_AGENTS           agents issued their own credential, optional; unset closes client_credentials
//	VOUCHRYX_AGENTS_FILE      the same table in a file, read again every VOUCHRYX_AGENTS_RELOAD_SECONDS and on SIGHUP; not with VOUCHRYX_AGENTS;
//	                          a file of no agents enrols nobody, and a removed agent's tokens are revoked
//	VOUCHRYX_WORKLOAD_ISSUERS `iss|aud|jwks-path[|peer]` per cluster whose service-account tokens prove an agent
//	VOUCHRYX_PEER_REVOCATIONS `iss|path` or `iss|unread`, one per `|peer` issuer: its signed revocation list
//	VOUCHRYX_PEER_REVOCATIONS_RELOAD_SECONDS  how often those files are read again, default 3, 1 to 30
//
// `vouchryx peer-sync --from <peer>/v1/revocations.jws --to <file>` is the
// keyless carrier that writes a peer's signed list to that file (peersync.go).
package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
	"github.com/TAIPANBOX/agent-stack-go/v2/event"
	"github.com/TAIPANBOX/vouchryx/internal/api"
	"github.com/TAIPANBOX/vouchryx/internal/audit"
	"github.com/TAIPANBOX/vouchryx/internal/config"
	"github.com/TAIPANBOX/vouchryx/internal/peerlist"
	"github.com/TAIPANBOX/vouchryx/internal/revoke"
	"github.com/TAIPANBOX/vouchryx/internal/xaa"
)

// version is overridden at build time via -ldflags (see Dockerfile).
var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "peer-sync" {
		os.Exit(peerSync(os.Args[2:], os.Stderr, nil))
	}
	os.Exit(run(os.Stderr, func(s *http.Server) error { return s.ListenAndServe() }))
}

// run starts the service and returns the process's exit code: 2 when it
// refuses to start, 1 when serve fails. serve is handed the configured server;
// main's listens on its address.
func run(stderr io.Writer, serve func(*http.Server) error) int {
	cfg, err := config.FromEnv()
	if err != nil {
		// Refusing to start beats starting wrong. A token service that came up
		// trusting nothing would issue nothing and look healthy; one that came
		// up trusting a default would issue everything.
		fmt.Fprintf(stderr, "vouchryx: refusing to start: %v\n", err)
		return 2
	}

	revs := revoke.New()
	srv := &api.Server{
		Cfg:    cfg,
		Revs:   revs,
		Proofs: delegation.NewVerifier(),
		// Wired unconditionally, whether or not VOUCHRYX_CLIENTS is set: the
		// jwt-bearer grant is closed by Cfg.XAAClients being nil regardless,
		// and Server.Replay is assumed non-nil by construction, the same
		// convention Revs and Proofs already follow.
		Replay: xaa.NewReplayCache(),
		// The peer assertions' jti cache (invariant 34), its own so a flood of
		// one grant cannot crowd the other's out; wired unconditionally for the
		// same reason, and a peer assertion is refused while it is nil. It
		// holds each peer to its own share (xaa.MaxReplayEntriesPerIssuer).
		PeerReplay: xaa.NewReplayCache(),
		Now:        time.Now,
		Started:    time.Now(),
	}
	// The events writer opens before the store, because the start revokes
	// agents removed while it was down (ReconcileEnrolled, invariant 35) and
	// those revocations belong on the bus like any other.
	if cfg.EventsPath != "" {
		w, err := event.NewWriter(cfg.EventsPath)
		if err != nil {
			fmt.Fprintf(stderr, "vouchryx: refusing to start: events path %s: %v\n", cfg.EventsPath, err)
			return 2
		}
		defer func() { _ = w.Close() }()
		srv.Events = w
	} else {
		log.Printf("vouchryx: VOUCHRYX_EVENTS_PATH is unset, so no delegation is recorded on the bus")
	}
	if cfg.RevocationsPath != "" {
		st, got, err := revoke.OpenStore(cfg.RevocationsPath, time.Now())
		if err != nil {
			fmt.Fprintf(stderr, "vouchryx: refusing to start: %v\n", err)
			return 2
		}
		// Every active entry, and every ban that still stands after its own
		// revocation half expired (invariant 25): a restart that restored the
		// first and not the second would let a stopped agent back in.
		for _, e := range append(append([]revoke.Entry{}, got.Active...), got.Standing...) {
			if err := revs.Add(e); err != nil {
				fmt.Fprintf(stderr, "vouchryx: refusing to start: restoring %s: %v\n", cfg.RevocationsPath, err)
				return 2
			}
		}
		if got.TornTail {
			log.Printf("vouchryx: discarded a half-written last revocation in %s; no caller was told it was durable",
				cfg.RevocationsPath)
		}
		log.Printf("vouchryx: restored %d active revocation(s) and %d standing ban(s) from %s, dropped %d expired",
			len(got.Active), len(revs.Bans()), cfg.RevocationsPath, got.Expired)
		log.Printf("vouchryx: this process holds the lock %s.lock: one process owns a revocation store, "+
			"and a second one started on it refuses to start", cfg.RevocationsPath)
		defer func() { _ = st.Close() }()
		// Assigned only here, where st is known non-nil: a nil *revoke.Store in
		// the interface field would make `s.Store != nil` true and the first
		// revocation would panic.
		srv.Store = st
		// The audit journal opens once the store is this process's own and
		// before the reconcile below, whose revocations it records
		// (invariant 39).
		j, ok := openAudit(cfg, srv, stderr)
		if !ok {
			return 2
		}
		if j != nil {
			defer func() { _ = j.Close() }()
		}
		// The enrolled record beside the store (invariant 35): an agent taken
		// out of the configuration while this was down is revoked before the
		// first request is answered.
		srv.EnrolledPath = revoke.EnrolledPath(cfg.RevocationsPath)
		rec, err := srv.ReconcileEnrolled()
		if err != nil {
			fmt.Fprintf(stderr, "vouchryx: refusing to start: %v\n", err)
			return 2
		}
		logRemovals(rec)
	} else {
		log.Printf("vouchryx: VOUCHRYX_REVOCATIONS_PATH is unset, so a restart forgets every revocation " +
			"and a revoked token that has not expired works again, and an agent removed while this is down " +
			"keeps the tokens it holds")
		j, ok := openAudit(cfg, srv, stderr)
		if !ok {
			return 2
		}
		if j != nil {
			defer func() { _ = j.Close() }()
		}
	}

	// The signer is built only once the store is this process's own
	// (invariant 38): in keyryx mode building it asks Keyryx for a working key,
	// and a second process on a held store refuses before it asks anybody for
	// anything, so a refused start never costs the running one a certification.
	sg, err := buildSigner(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "vouchryx: refusing to start: %v\n", err)
		return 2
	}
	srv.Signer = sg

	if cfg.XAAClients != nil {
		log.Printf("vouchryx: Cross App Access is open: %d resource(s) configured, DPoP required: %v",
			len(cfg.XAAResources), cfg.XAARequireDPoP)
	} else {
		log.Printf("vouchryx: VOUCHRYX_CLIENTS is unset, so the jwt-bearer grant (Cross App Access) " +
			"answers unauthorized_client to every call")
	}

	if cfg.Agents != nil && cfg.Agents.Len() == 0 {
		// The agents file's quarantine state (invariant 35): said, because a
		// service that issues no agent token looks healthy otherwise.
		log.Printf("vouchryx: the agents file %s enrols no agent, so the client_credentials grant refuses every agent "+
			"until one is enrolled", cfg.AgentsPath())
	} else if cfg.Agents != nil {
		log.Printf("vouchryx: the client_credentials grant is open: %d agent(s) enrolled, %d workload issuer(s)",
			cfg.Agents.Len(), cfg.WorkloadCount())
		if p := cfg.AgentsPath(); p != "" {
			log.Printf("vouchryx: the enrolled agents are read from %s, and read again without a restart", p)
		}
	} else {
		log.Printf("vouchryx: VOUCHRYX_AGENTS is unset, so the client_credentials grant " +
			"answers unauthorized_client to every call")
	}

	// A hang-up reads every watched file again at once (invariant 33), so an
	// operator who enrolled an agent neither waits for a tick nor restarts this:
	// a restart in keyryx mode issues no token until the new working key starts.
	// One subscription, handed to both watchers: the files and the peers' lists.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	filesHup, peersHup := fanOut(hup)

	srv.PeerLists = peerLists(cfg)
	stopPeers := watchPeerLists(srv, peersHup)
	defer stopPeers()

	stopWatch := watchFiles(srv, filesHup)
	defer stopWatch()

	if warn := bindWarning(cfg.Addr); warn != "" {
		log.Printf("vouchryx: %s", warn)
	}
	log.Printf("vouchryx: version %s, listening on %s, issuing as %s, trusting %d issuer(s), ttl %v",
		version, cfg.Addr, cfg.Issuer, cfg.TrustedCount(), cfg.TTL)

	server := &http.Server{
		Addr:              cfg.Addr,
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		// A caller that trickles bytes, or never sends the last one, must not
		// tie up a connection here forever: this service already caps every
		// body at 64KiB, and a slow sender is the same denial by another
		// route if nothing bounds how long it may take.
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  120 * time.Second,
	}
	if err := serve(server); err != nil {
		log.Printf("vouchryx: %v", err)
		return 1
	}
	return 0
}

// watchFiles reads the files this service reads again for the life of the
// process, on two intervals: the key set files of the trusted and workload
// issuers and of the published keys every cfg.KeyReload (invariant 29), and the
// agents file with the retry of a removal the revocation list could not take
// every cfg.AgentsReload (invariants 33 and 35), and all of them at once on
// every value hup delivers. A provider rotates its signing key while this
// runs, and an operator enrols or removes an agent while it runs; the file is
// the only way either reaches it, because nothing here fetches from anywhere.
// The agents have an interval of their own because a removal is a quarantine
// and waits for the next read. The agents file is read through the server,
// which revokes what a removed agent holds (invariant 35). It returns the
// function that stops it.
func watchFiles(srv *api.Server, hup <-chan os.Signal) func() {
	cfg := srv.Cfg
	keyFiles := cfg.TrustedCount() + cfg.WorkloadCount()
	if cfg.PublishedPath() != "" {
		keyFiles++
	}
	// With no agents file the agents pass still runs while there is an enrolled
	// record, because a removal the list could not take (it was full) is
	// tried again on every pass (invariant 35).
	watchAgents := cfg.AgentsPath() != "" || srv.EnrolledPath != ""
	if keyFiles == 0 && !watchAgents {
		return func() {}
	}
	var keyTick, agentsTick <-chan time.Time
	var stops []func()
	if keyFiles > 0 {
		if cfg.KeyReload == 0 {
			log.Printf("vouchryx: VOUCHRYX_JWKS_RELOAD_SECONDS is 0, so %d watched file(s) are read at start and again only on SIGHUP; "+
				"a provider that rotates its signing key is refused until then", keyFiles)
			if cfg.PublishedPath() != "" {
				log.Printf("vouchryx: and a change to %s is not published until then", config.PublishedVar)
			}
		} else {
			log.Printf("vouchryx: re-reading %d watched file(s) every %v and on SIGHUP", keyFiles, cfg.KeyReload)
			t := time.NewTicker(cfg.KeyReload)
			keyTick = t.C
			stops = append(stops, t.Stop)
		}
	}
	if watchAgents {
		if cfg.AgentsReload == 0 {
			log.Printf("vouchryx: VOUCHRYX_AGENTS_RELOAD_SECONDS is 0, so the agents file is read at start and again only on SIGHUP; " +
				"a removal the revocation list could not take is tried again, and the revocation store is compacted, only then")
		} else {
			log.Printf("vouchryx: re-reading the agents file, retrying any pending removal and compacting the revocation store when due, every %v and on SIGHUP",
				cfg.AgentsReload)
			t := time.NewTicker(cfg.AgentsReload)
			agentsTick = t.C
			stops = append(stops, t.Stop)
		}
	}
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		loopReloads(srv, keyTick, agentsTick, hup, done)
	}()
	// Stopping waits for the pass in flight, so no pass runs while the store
	// it compacts is being closed.
	return func() {
		for _, stop := range stops {
			stop()
		}
		close(done)
		<-stopped
	}
}

// loopReloads runs the key set pass on every keyTick, the agents pass on every
// agentsTick and both on every hang-up until done closes. A nil tick never
// fires, which is what VOUCHRYX_JWKS_RELOAD_SECONDS=0 and
// VOUCHRYX_AGENTS_RELOAD_SECONDS=0 mean.
func loopReloads(srv *api.Server, keyTick, agentsTick <-chan time.Time, hup <-chan os.Signal, done <-chan struct{}) {
	for {
		select {
		case <-done:
			return
		case <-keyTick:
			logKeyReloads(srv)
		case <-agentsTick:
			logAgentReloads(srv)
		case <-hup:
			logReloads(srv)
		}
	}
}

// peerLists builds the held list of every peer whose file is read (invariant
// 36), holding nothing until its first read verifies, and says at the start
// what each peer line means.
func peerLists(cfg config.Config) map[string]*peerlist.List {
	out := map[string]*peerlist.List{}
	for _, p := range cfg.PeerRevocations {
		if p.Unread {
			log.Printf("vouchryx: %s: the signed revocation list of the peer %s is NOT read (unread): a revocation "+
				"at that site does not reach this one, and its agents are refused here only by a ban here",
				config.PeerRevocationsVar, p.Iss)
			continue
		}
		out[p.Iss] = peerlist.New(p.Iss, p.Path)
		log.Printf("vouchryx: %s: reading the signed revocation list of the peer %s from %s every %v and on SIGHUP; "+
			"its agents are refused while no list verifies or the one held is older than %v",
			config.PeerRevocationsVar, p.Iss, p.Path, cfg.PeerListReload, peerlist.MaxAge)
	}
	return out
}

// watchPeerLists reads every peer's file at once, then every
// cfg.PeerListReload and on every hang-up, on its own interval, independent of
// the key sets', because a list ages in a minute. It returns the function that
// stops it.
func watchPeerLists(srv *api.Server, hup <-chan os.Signal) func() {
	if len(srv.PeerLists) == 0 {
		return func() {}
	}
	logPeerLists(srv)
	t := time.NewTicker(srv.Cfg.PeerListReload)
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-done:
				return
			case <-t.C:
				logPeerLists(srv)
			case <-hup:
				logPeerLists(srv)
			}
		}
	}()
	// Stopping waits for the pass in flight, as the files' watcher does: a
	// mirror writes to the store, which is closed after this returns.
	return func() { t.Stop(); close(done); <-stopped }
}

// fanOut hands every value in delivers to both outputs. A value an output has
// not yet taken is not queued twice: a pass already pending reads the files
// the second hang-up asked for.
func fanOut(in <-chan os.Signal) (<-chan os.Signal, <-chan os.Signal) {
	a, b := make(chan os.Signal, 1), make(chan os.Signal, 1)
	go func() {
		for v := range in {
			for _, out := range []chan os.Signal{a, b} {
				select {
				case out <- v:
				default:
				}
			}
		}
	}()
	return a, b
}

// logPeerLists is one pass over the peers' files: what changed, failed or
// recovered said once, and every mirror by name.
func logPeerLists(srv *api.Server) {
	for _, p := range srv.ReadPeerLists() {
		switch {
		case p.Err != nil:
			log.Printf("vouchryx: %s: the signed revocation list of %s was not taken, the list already held stays "+
				"and ages from its own as_of: %v", config.PeerRevocationsVar, p.Iss, p.Err)
		case p.Changed:
			log.Printf("vouchryx: %s: holding the list %s signed as of %d, %d entr(ies)",
				config.PeerRevocationsVar, p.Iss, p.AsOf, p.Entries)
		}
		if p.Recovered {
			log.Printf("vouchryx: %s: the list file of %s at %s is usable again", config.PeerRevocationsVar, p.Iss, p.Path)
		}
		if len(p.Mirrored) > 0 {
			durable := "kept across a restart"
			switch {
			case p.StoreErr != nil:
				durable = fmt.Sprintf("NOT written to VOUCHRYX_REVOCATIONS_PATH (%v)", p.StoreErr)
			case !p.Durable:
				durable = "not kept across a restart, VOUCHRYX_REVOCATIONS_PATH is unset"
			}
			log.Printf("vouchryx: %s: %s revoked %v; every token they hold here, issued until now, is revoked; %s",
				config.PeerRevocationsVar, p.Iss, p.Mirrored, durable)
			if p.AuditErr != nil {
				log.Printf("vouchryx: %s: the mirror of %s's revocation of %v is in force and NOT in %s (%v)",
					config.PeerRevocationsVar, p.Iss, p.Mirrored, audit.Var, p.AuditErr)
			}
		}
		for id, err := range p.Failed {
			log.Printf("vouchryx: %s: %s revoked %s, which could NOT be revoked here yet (%v); tried again on every "+
				"pass as of the moment it was first seen", config.PeerRevocationsVar, p.Iss, id, err)
		}
	}
}

// logReloads is the pass a hang-up runs: the key set pass and the agents pass.
func logReloads(srv *api.Server) {
	logKeyReloads(srv)
	logAgentReloads(srv)
}

// logKeyReloads is the key set files' pass: every one read again, and what
// changed, failed or recovered said once.
func logKeyReloads(srv *api.Server) {
	cfg := srv.Cfg
	for _, r := range cfg.ReloadKeys() {
		switch {
		case r.Err != nil:
			log.Printf("vouchryx: %s: the key set of %s was not reloaded, the keys already held stay in force: %v", r.Name, r.Iss, r.Err)
		case r.Changed:
			log.Printf("vouchryx: %s: the key set of %s changed in %s, now holding kids %v", r.Name, r.Iss, r.Path, r.Kids)
		case r.Recovered:
			log.Printf("vouchryx: %s: the key set file of %s at %s is usable again", r.Name, r.Iss, r.Path)
		}
	}
}

// logAgentReloads is the agents pass: the agents file read again, every
// revocation a removed agent led to said by name, then the store's upkeep.
func logAgentReloads(srv *api.Server) {
	if r, ok := srv.ReloadAgents(); ok {
		switch {
		case r.Err != nil:
			log.Printf("vouchryx: %s was not reloaded, the agents already enrolled stay enrolled: %v", config.AgentsFileVar, r.Err)
		case r.Changed:
			log.Printf("vouchryx: %s: the enrolled agents changed in %s, now %d agent(s)", config.AgentsFileVar, r.Path, r.Agents)
		case r.Recovered:
			log.Printf("vouchryx: %s: the agents file %s is usable again", config.AgentsFileVar, r.Path)
		}
		logRemovals(r)
	}
	if c, ok := srv.CompactStore(false); ok {
		logCompaction(c)
	}
	if err := srv.StoreLockErr(); err != nil {
		log.Printf("vouchryx: WARNING: one process per revocation store is no longer enforced: %v", err)
	}
}

// logCompaction says what a compaction of the revocation store did
// (invariant 17): how many entries the file holds now, that a store which had
// refused a write takes writes again, and how many removals only memory held it
// made durable; or that it failed, and that the old file stands.
func logCompaction(c api.StoreCompaction) {
	if c.Err != nil {
		log.Printf("vouchryx: the revocation store could not be compacted, and the next pass tries again: %v", c.Err)
		return
	}
	log.Printf("vouchryx: compacted the revocation store to %d entr(y/ies)", c.Entries)
	if c.Recovered {
		log.Printf("vouchryx: the revocation store had refused a write and takes writes again: " +
			"every revocation in force here is on disk now")
	}
	if c.Undurable > 0 {
		log.Printf("vouchryx: %d removal(s) of an agent the store had refused are durable now", c.Undurable)
	}
	if c.RecordErr != nil {
		log.Printf("vouchryx: the enrolled record could not be written after the compaction, and is written again on the next pass: %v", c.RecordErr)
	}
}

// logRemovals says what the server did about each agent a reload removed
// (invariant 35): revoked, and whether a restart keeps the revocation; or not
// revoked, and why, because then what it holds lives out its expiry.
func logRemovals(r api.AgentsReload) {
	if len(r.Revoked) > 0 {
		durable := "kept across a restart"
		switch {
		case r.StoreErr != nil:
			durable = fmt.Sprintf("NOT written to VOUCHRYX_REVOCATIONS_PATH (%v), so a restart forgets it", r.StoreErr)
		case !r.Durable:
			durable = "not kept across a restart, VOUCHRYX_REVOCATIONS_PATH is unset"
		}
		log.Printf("vouchryx: %s: removed %v; every token they held at their removal is revoked and refused by every "+
			"door at its next poll of /v1/revocations; %s", r.Source, r.Revoked, durable)
	}
	for id, err := range r.Failed {
		log.Printf("vouchryx: %s: removed %s, which gets no new token, but its live tokens could NOT be revoked "+
			"yet (%v); retried on every pass until the list takes it, and refused at the exchange until then", r.Source, id, err)
	}
	for _, id := range r.Expired {
		log.Printf("vouchryx: %s: gave up the pending removal of %s: every token it could hold has expired",
			r.Source, id)
	}
	if r.RecordErr != nil {
		log.Printf("vouchryx: the enrolled record could not be written, so a restart would not see this pass's "+
			"removals; written again on the next pass: %v", r.RecordErr)
	}
	if r.AuditErr != nil {
		log.Printf("vouchryx: %s: a removal is in force and NOT in %s, which takes no more writes until a restart: %v",
			r.Source, audit.Var, r.AuditErr)
	}
}

// openAudit opens the audit journal (invariant 39) and hands it to srv, or
// says at startup that there is none. A journal that cannot be opened refuses
// the start (invariant 8): an operator who set the path was promised a record.
func openAudit(cfg config.Config, srv *api.Server, stderr io.Writer) (*audit.Journal, bool) {
	if cfg.AuditPath == "" {
		log.Printf("vouchryx: %s is unset, so an operator's revoke, ban or lift and an agent's removal "+
			"have no durable record: the log line is all that is kept of who did it and why", audit.Var)
		return nil, true
	}
	j, got, err := audit.Open(cfg.AuditPath, config.OwnedPaths())
	if err != nil {
		fmt.Fprintf(stderr, "vouchryx: refusing to start: %v\n", err)
		return nil, false
	}
	if got.GroupAccess {
		log.Printf("vouchryx: %s %s may be read or written by its group (a volume mounted with a group adds those bits); "+
			"others may not, and only this service's user owns it", audit.Var, cfg.AuditPath)
	}
	if got.TornTail {
		log.Printf("vouchryx: cut a half-written last line off %s; no caller was told it was kept", cfg.AuditPath)
	}
	log.Printf("vouchryx: every revoke, ban, lift and agent removal is appended to %s and synced before it is "+
		"answered; the journal is never compacted and never served", cfg.AuditPath)
	// Assigned only here, where j is known non-nil, for the reason srv.Store is.
	srv.Audit = j
	return j, true
}

// bindWarning says something when this binds somewhere the whole network can
// reach. It does not refuse: a deployment behind an ingress binds 0.0.0.0 on
// purpose, and a service that refused would be one an operator works around by
// disabling the check. What it must not do is stay silent, which is how the MCP
// broker's own default bind went unexamined until 2026-08-05.
func bindWarning(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	switch host {
	case "", "0.0.0.0", "::", "[::]":
		return "listening on every interface. This service mints delegation tokens; " +
			"put it behind something that authenticates, or bind it to loopback"
	}
	if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() {
		return "listening on a routable address. This service mints delegation tokens; " +
			"put it behind something that authenticates"
	}
	return ""
}
