// Package config reads what this service trusts, from the environment.
//
// Everything here is a statement about WHO this service will believe, so every
// value is required and none has a permissive default. A token-exchange service
// that started with no trusted issuer and issued nothing would be useless; one
// that started with a default issuer would be worse.
package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/TAIPANBOX/agent-stack-go/v2/delegation"
	"github.com/TAIPANBOX/vouchryx/internal/agents"
	"github.com/TAIPANBOX/vouchryx/internal/statement"
	"github.com/TAIPANBOX/vouchryx/internal/xaa"
)

// DefaultTTL is how long an issued delegation lives.
//
// Short by design and not tunable upwards without saying so: the revocation
// list is what stops a token early, and every second of TTL is a second a
// stolen token works if the list is not consulted. Five minutes is long enough
// for a fan-out of sub-agent calls and short enough that a missed revocation is
// a bounded failure rather than an open one.
const DefaultTTL = 5 * time.Minute

// MaxTTL caps what an operator may set, because a long-lived delegation token
// is the thing this service exists to avoid.
const MaxTTL = time.Hour

// Issuer is one party whose tokens this service will accept as input.
type Issuer struct {
	// Iss is the exact `iss` claim required. Not a prefix and not a pattern:
	// a pattern here is how a service ends up trusting `evil-acme.example`
	// because it configured `acme.example`.
	Iss string
	// Audience is the `aud` this service requires, so a token minted for
	// somebody else cannot be spent here.
	Audience string
	// Keys is the issuer's JWKS as read from its file. Offline verification,
	// for the reason the plan gives: the PDP runs at a 3.2 ms p50 and a
	// network fetch inside the request path taxes every delegation. It is the
	// set at the moment FindIssuer or FindWorkloadIssuer was asked, and the file
	// is read again while the service runs (invariant 29): code outside this
	// package never holds an issuer from Trusted or Workloads directly, because
	// that copy is the set as it was at start.
	Keys delegation.Set
	// Unbound marks an issuer whose subject tokens carry no `cnf.jkt`. Set
	// only by the operator, with a fourth `|unbound` field on its
	// VOUCHRYX_TRUSTED_ISSUERS line; never read from a token (invariant 26).
	Unbound bool
	// Peer marks a workload issuer that is another site's vouchryx, whose
	// assertion is that site's agent token and is held to the peer rules
	// (invariant 34). Set only by the operator, with a fourth `|peer` field on
	// its VOUCHRYX_WORKLOAD_ISSUERS line; never read from a token.
	Peer bool
	// src is where Keys came from and what refreshes them. Nil for an issuer
	// built by hand (a test), which then keeps the Keys it was built with.
	src *keySource
}

// current is the issuer as it stands now: the same line, the key set the file
// held at its last good read.
func (i Issuer) current() Issuer {
	if i.src != nil {
		i.Keys = i.src.current()
	}
	return i
}

// Config is everything this process needs.
type Config struct {
	Addr       string
	Issuer     string
	SigningKey *ecdsa.PrivateKey
	KeyID      string
	// Signer says where the working signing key comes from: "file" (the default,
	// VOUCHRYX_SIGNING_KEY) or "keyryx" (a delegated key Keyryx certifies).
	Signer string
	// Keyryx says how this service reaches Keyryx. Set only when Signer is "keyryx".
	Keyryx     *KeyryxConfig
	TTL        time.Duration
	Trusted    []Issuer
	EventsPath string
	// KeyReload is how often the key set files of Trusted and Workloads are read
	// again, VOUCHRYX_JWKS_RELOAD_SECONDS; 0 never (invariant 29).
	KeyReload time.Duration
	// AgentsReload is how often the agents file (and the pending-removal retry)
	// is read again, VOUCHRYX_AGENTS_RELOAD_SECONDS; 0 never by interval, SIGHUP
	// only (invariants 33 and 35).
	AgentsReload time.Duration
	// RevokeKeys are the bearer keys that may call POST /v1/revoke and
	// POST /v1/revoke/lift. OPTIONAL, because making it required would stop
	// every existing bring-up. When it is empty, both routes refuse every call
	// rather than accepting one from whoever can reach the port: the thing that
	// ends an agent's authority must fail closed, never open. A bare key may do
	// everything; a scoped entry only the rights it names, for the subjects its
	// prefix covers (invariant 30).
	RevokeKeys []RevokeKey
	// RevocationsPath is where revocations are kept so a restart cannot
	// un-revoke a token. OPTIONAL, like RevokeKeys, because making it required
	// would stop every existing bring-up; unset, the service says at startup
	// that a restart forgets.
	RevocationsPath string
	// AuditPath is the audit journal (VOUCHRYX_AUDIT_PATH, invariant 39):
	// every revoke, ban, lift and agent removal, appended and synced before it
	// is answered. OPTIONAL like RevocationsPath; unset, the service says at
	// startup that those actions have no durable record.
	AuditPath string
	// XAAClients is the parsed VOUCHRYX_CLIENTS table for the Cross App
	// Access jwt-bearer grant. OPTIONAL: nil (VOUCHRYX_CLIENTS unset) is what
	// makes that grant answer unauthorized_client to every call, fail closed
	// exactly as an empty RevokeKeys closes /v1/revoke.
	XAAClients *xaa.Clients
	// XAAResources is the parsed VOUCHRYX_RESOURCES list: the only audiences
	// the jwt-bearer grant may issue an access token for. REQUIRED once
	// XAAClients is non-nil (checked below, not by this field's own
	// emptiness): without one the grant would verify an assertion and then
	// have nothing to name as `aud`.
	XAAResources []string
	// XAARequireDPoP makes a DPoP proof mandatory on the jwt-bearer grant.
	// OPTIONAL; false (VOUCHRYX_XAA_REQUIRE_DPOP unset or "false") accepts a
	// bearer token when the caller sends no proof (D2 of the interop plan).
	XAARequireDPoP bool
	// AllowedAudiences is the parsed VOUCHRYX_ALLOWED_AUDIENCES list.
	AllowedAudiences []string
	// Agents is the parsed VOUCHRYX_AGENTS registry: the agents this service
	// issues their own credential to (the client_credentials grant, invariant
	// 23). OPTIONAL: nil closes that grant, fail closed, the way a nil
	// XAAClients closes Cross App Access.
	Agents *agents.Registry
	// Workloads are the parsed VOUCHRYX_WORKLOAD_ISSUERS: the clusters whose
	// projected service-account tokens prove which agent is asking. Kept apart
	// from Trusted on purpose: a workload token is a credential presented TO
	// this service, never a subject or an actor to exchange, and an issuer in
	// one table gains nothing in the other.
	Workloads []Issuer
	// PeerRevocations is VOUCHRYX_PEER_REVOCATIONS: for each peer site among
	// Workloads, the file its signed revocation list is read from, or its
	// `unread` marker (invariant 36). Every peer has exactly one line.
	PeerRevocations []PeerRevocation
	// PeerListReload is how often each peer's file is read again,
	// VOUCHRYX_PEER_REVOCATIONS_RELOAD_SECONDS.
	PeerListReload time.Duration
	// published is VOUCHRYX_SIGNING_KEYS_PUBLISHED: the public keys served beside
	// the file key and never used to sign (invariant 32). Read through
	// PublishedKeys, which returns the set the file held at its last good read.
	published *keySource
	// agentsFile is VOUCHRYX_AGENTS_FILE, the file Agents was read from and is
	// read again from (invariant 33); nil when the registry came from
	// VOUCHRYX_AGENTS or nothing.
	agentsFile *agentsFile
}

// KeyryxConfig is how a service with VOUCHRYX_SIGNER=keyryx reaches Keyryx.
type KeyryxConfig struct {
	// BaseURL is the custody API origin, VOUCHRYX_KEYRYX_URL.
	BaseURL string
	// Consumer is the consumer name custody's policy grants the key to,
	// VOUCHRYX_KEYRYX_CONSUMER.
	Consumer string
	// Socket is the unix socket custody gave this consumer,
	// VOUCHRYX_KEYRYX_SOCKET. Exactly one of Socket and BearerFile is set.
	Socket string
	// BearerFile holds the consumer's key or projected token,
	// VOUCHRYX_KEYRYX_CREDENTIAL_FILE.
	BearerFile string
	// RootPin is the delegation root's kids the working key's statement must
	// verify under, VOUCHRYX_KEYRYX_ROOT_PIN (CLAUDE.md invariant 28).
	RootPin statement.Pin
}

// signerFromEnv reads VOUCHRYX_SIGNER and, for keyryx, the variables that say how
// to reach Keyryx. A Keyryx variable with any other signer is refused by name, so
// a line an operator wrote is never silently ignored.
func signerFromEnv() (string, *KeyryxConfig, error) {
	keyryxVars := []string{"VOUCHRYX_KEYRYX_URL", "VOUCHRYX_KEYRYX_CONSUMER", "VOUCHRYX_KEYRYX_SOCKET", "VOUCHRYX_KEYRYX_CREDENTIAL_FILE", "VOUCHRYX_KEYRYX_ROOT_PIN"}
	switch os.Getenv("VOUCHRYX_SIGNER") {
	case "", "file":
		for _, v := range keyryxVars {
			if os.Getenv(v) != "" {
				return "", nil, fmt.Errorf("%s is set, but VOUCHRYX_SIGNER is not keyryx, so it has no meaning here", v)
			}
		}
		return "file", nil, nil
	case "keyryx":
		k := &KeyryxConfig{
			BaseURL:    os.Getenv("VOUCHRYX_KEYRYX_URL"),
			Consumer:   os.Getenv("VOUCHRYX_KEYRYX_CONSUMER"),
			Socket:     os.Getenv("VOUCHRYX_KEYRYX_SOCKET"),
			BearerFile: os.Getenv("VOUCHRYX_KEYRYX_CREDENTIAL_FILE"),
		}
		if k.BaseURL == "" {
			return "", nil, errors.New("VOUCHRYX_KEYRYX_URL is required when VOUCHRYX_SIGNER=keyryx: the custody API, for example http://keyryx:4340")
		}
		if k.Consumer == "" {
			return "", nil, errors.New("VOUCHRYX_KEYRYX_CONSUMER is required when VOUCHRYX_SIGNER=keyryx: the consumer name Keyryx's policy grants the key to")
		}
		if (k.Socket == "") == (k.BearerFile == "") {
			return "", nil, errors.New("VOUCHRYX_SIGNER=keyryx needs exactly one of VOUCHRYX_KEYRYX_SOCKET and VOUCHRYX_KEYRYX_CREDENTIAL_FILE")
		}
		// The pin is what the working key's statement is checked against. Without
		// one this service has no root to check it under, and would sign on Keyryx's
		// word alone, so it is required, and a malformed one refuses the start.
		raw := os.Getenv("VOUCHRYX_KEYRYX_ROOT_PIN")
		if raw == "" {
			return "", nil, errors.New("VOUCHRYX_KEYRYX_ROOT_PIN is required when VOUCHRYX_SIGNER=keyryx: the kids of the delegation root, so the working key's statement can be checked against it")
		}
		pin, err := statement.ParsePin(raw)
		if err != nil {
			return "", nil, fmt.Errorf("VOUCHRYX_KEYRYX_ROOT_PIN: %w", err)
		}
		k.RootPin = pin
		return "keyryx", k, nil
	default:
		return "", nil, fmt.Errorf("VOUCHRYX_SIGNER is %q; it takes file (the default) or keyryx", os.Getenv("VOUCHRYX_SIGNER"))
	}
}

// DefaultAddr is where this service listens when nothing says otherwise.
//
// It was `127.0.0.1:4300` until 2026-08-26, which is scopyx's, so the two could
// not start side by side on a box that ran both. That box is the ordinary one:
// scopyx governs an agent's web egress and vouchryx issues the authority it
// acts under, and an operator wanting one usually wants the other.
//
// scopyx keeps 4300. It had it first, and stack-k8s and stack-up pin it there,
// so moving it would be a change to two deployment repositories to spare a
// service that shipped this morning.
const DefaultAddr = "127.0.0.1:4310"

// FromEnv builds a config or explains what is missing.
//
// It returns an error rather than falling back, and never starts a partly
// configured service: a token service that came up trusting nothing would issue
// nothing and look healthy, and one that came up trusting a default would issue
// everything.
func FromEnv() (Config, error) {
	c := Config{
		Addr:            env("VOUCHRYX_ADDR", DefaultAddr),
		Issuer:          os.Getenv("VOUCHRYX_ISSUER"),
		EventsPath:      os.Getenv("VOUCHRYX_EVENTS_PATH"),
		TTL:             DefaultTTL,
		RevocationsPath: os.Getenv("VOUCHRYX_REVOCATIONS_PATH"),
	}
	auditPath, err := readAuditPath()
	if err != nil {
		return c, err
	}
	c.AuditPath = auditPath
	keys, err := revokeKeys(os.Getenv("VOUCHRYX_REVOKE_KEYS"))
	if err != nil {
		return c, fmt.Errorf("VOUCHRYX_REVOKE_KEYS: %w", err)
	}
	c.RevokeKeys = keys
	if c.Issuer == "" {
		return c, errors.New("VOUCHRYX_ISSUER is required: it is the `iss` this service puts on every token it mints")
	}
	if err := validIssuerURL(c.Issuer); err != nil {
		return c, fmt.Errorf("VOUCHRYX_ISSUER is %q: %w", c.Issuer, err)
	}
	if raw := os.Getenv("VOUCHRYX_TTL_SECONDS"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			return c, fmt.Errorf("VOUCHRYX_TTL_SECONDS is %q; it must be a positive number of seconds", raw)
		}
		// Compared BEFORE the multiplication, not after: n * time.Second
		// overflows time.Duration (an int64 count of nanoseconds) for any n
		// past roughly 9.2e9, and it overflows silently, wrapping negative.
		// A cap check that ran after the multiplication (found by the
		// 2026-09-17 review) compared a wrapped-negative duration against
		// MaxTTL and let it through: VOUCHRYX_TTL_SECONDS=9223372037 started
		// a service with an effective TTL of about -2562047h, every token
		// already expired the instant it was issued.
		if n > int(MaxTTL/time.Second) {
			return c, fmt.Errorf(
				"VOUCHRYX_TTL_SECONDS is %d, longer than the %v cap: a long-lived "+
					"delegation token is what this service exists to avoid", n, MaxTTL)
		}
		c.TTL = time.Duration(n) * time.Second
	}

	signerName, keyryxCfg, err := signerFromEnv()
	if err != nil {
		return c, err
	}
	c.Signer, c.Keyryx = signerName, keyryxCfg
	// The file key is the signer in file mode, so it is required there. In keyryx
	// mode it is optional: when set, its public half is published beside Keyryx's
	// key during the migration, and it never signs (invariant 27).
	path := os.Getenv("VOUCHRYX_SIGNING_KEY")
	if path == "" && c.Signer == "file" {
		return c, errors.New("VOUCHRYX_SIGNING_KEY is required: the path to a PEM EC private key")
	}
	if path != "" {
		key, err := loadKey(path)
		if err != nil {
			return c, err
		}
		c.SigningKey = key
		c.KeyID, err = delegation.Thumbprint(delegation.FromPublic(&key.PublicKey, ""))
		if err != nil {
			return c, err
		}
	}

	if c.published, err = publishedFromEnv(c.Signer, c.Issuer); err != nil {
		return c, err
	}

	// The workload issuers before the agents, because an agent bound to one is
	// checked against them; the agents before the trusted issuers, because
	// whether VOUCHRYX_TRUSTED_ISSUERS is required depends on them (invariant 23).
	workloads, err := loadTrusted("VOUCHRYX_WORKLOAD_ISSUERS", os.Getenv("VOUCHRYX_WORKLOAD_ISSUERS"))
	if err != nil {
		return c, err
	}
	if err := checkPeers(c.Issuer, workloads); err != nil {
		return c, err
	}
	c.Workloads = workloads
	if c.PeerRevocations, err = parsePeerRevocations(os.Getenv(PeerRevocationsVar), workloads); err != nil {
		return c, err
	}
	rawReload, setReload := os.LookupEnv(PeerRevocationsReloadVar)
	read := 0
	for _, p := range c.PeerRevocations {
		if !p.Unread {
			read++
		}
	}
	if setReload && read == 0 {
		return c, fmt.Errorf("%s is set and no peer site's list is read here; a setting nothing reads is refused "+
			"rather than ignored", PeerRevocationsReloadVar)
	}
	if c.PeerListReload, err = peerListReloadFromEnv(rawReload, setReload); err != nil {
		return c, err
	}
	spec, file := os.Getenv("VOUCHRYX_AGENTS"), os.Getenv(AgentsFileVar)
	switch {
	case spec != "" && file != "":
		// Two sources for one list: whichever won, the operator who edited the
		// other would believe an agent is enrolled that is not (invariant 33).
		return c, fmt.Errorf("VOUCHRYX_AGENTS and %s are both set; the registry comes from one of them", AgentsFileVar)
	case spec != "":
		if c.Agents, err = c.parseAgents("VOUCHRYX_AGENTS", spec); err != nil {
			return c, err
		}
	case file != "":
		raw, err := readAgentsFile(file)
		if err != nil {
			return c, err
		}
		if c.Agents, err = c.parseAgents(AgentsFileVar, string(raw)); err != nil {
			return c, err
		}
		c.agentsFile = &agentsFile{path: file, raw: raw}
	}

	trusted, err := loadTrusted("VOUCHRYX_TRUSTED_ISSUERS", os.Getenv("VOUCHRYX_TRUSTED_ISSUERS"))
	if err != nil {
		return c, err
	}
	// A peer is not also a trusted issuer (invariant 34): there its agent token
	// would be an exchange's actor token, asked none of the peer rules and
	// bound to no agent this registry names.
	for _, w := range workloads {
		for _, tr := range trusted {
			if w.Peer && w.Iss == tr.Iss {
				return c, fmt.Errorf("VOUCHRYX_WORKLOAD_ISSUERS marks %s a peer and VOUCHRYX_TRUSTED_ISSUERS trusts it too; "+
					"a peer's tokens come in only through the peer rules", w.Iss)
			}
		}
	}
	// Required unless this service issues agents their own credential. A
	// deployment of agents with no human identity provider has nobody to trust
	// for the exchange grant; making it invent an issuer would make it
	// configure a trust it does not want. Without agents the rule is the one
	// it always was: a service trusting nobody would issue nothing and look
	// healthy (invariant 8). An agents file of no agents still counts: it is
	// the quarantine state of a service for agents alone (invariant 35), and a
	// restart that refused it would crash-loop until somebody enrolled an agent
	// back, which is the opposite of what the operator asked for.
	if len(trusted) == 0 && c.Agents == nil {
		return c, errors.New(
			"VOUCHRYX_TRUSTED_ISSUERS is required (unless VOUCHRYX_AGENTS enrols at least one agent or VOUCHRYX_AGENTS_FILE is set): " +
				"without one this service would exchange tokens it has no way to verify")
	}
	c.Trusted = trusted
	raw, set := os.LookupEnv("VOUCHRYX_JWKS_RELOAD_SECONDS")
	if c.KeyReload, err = keyReloadFromEnv(raw, set); err != nil {
		return c, err
	}
	raw, set = os.LookupEnv("VOUCHRYX_AGENTS_RELOAD_SECONDS")
	if c.AgentsReload, err = agentsReloadFromEnv(raw, set); err != nil {
		return c, err
	}

	// A malformed but non-empty VOUCHRYX_XAA_REQUIRE_DPOP is refused
	// unconditionally, the same "malformed is not well-formed" discipline
	// invariant 16 already holds for VOUCHRYX_TTL_SECONDS: an operator who
	// typed "yes" or "1" meaning true must be told, rather than silently get
	// the false this switch's default would otherwise give them.
	switch raw := os.Getenv("VOUCHRYX_XAA_REQUIRE_DPOP"); raw {
	case "", "false":
		c.XAARequireDPoP = false
	case "true":
		c.XAARequireDPoP = true
	default:
		return c, fmt.Errorf(
			"VOUCHRYX_XAA_REQUIRE_DPOP is %q; it must be exactly \"true\" or \"false\"", raw)
	}

	if spec := os.Getenv("VOUCHRYX_CLIENTS"); spec != "" {
		clients, err := xaa.ParseClients(spec)
		if err != nil {
			return c, fmt.Errorf("VOUCHRYX_CLIENTS: %w", err)
		}
		c.XAAClients = clients
	}
	if spec := os.Getenv("VOUCHRYX_RESOURCES"); spec != "" {
		resources, err := xaa.ParseResources(spec)
		if err != nil {
			return c, fmt.Errorf("VOUCHRYX_RESOURCES: %w", err)
		}
		c.XAAResources = resources
	}
	// VOUCHRYX_RESOURCES is required exactly when VOUCHRYX_CLIENTS names at
	// least one client: without a resource, the jwt-bearer grant would
	// verify an assertion and then have nothing to name as `aud`. It stays
	// optional otherwise, because requiring it unconditionally would stop
	// every bring-up that does not use Cross App Access at all.
	if c.XAAClients != nil && len(c.XAAResources) == 0 {
		return c, errors.New(
			"VOUCHRYX_RESOURCES is required when VOUCHRYX_CLIENTS is set: without one " +
				"the jwt-bearer grant would have no audience to issue an access token for")
	}
	// VOUCHRYX_ALLOWED_AUDIENCES is the list of audiences a token exchange may
	// issue a token for (F-013). Unset, the issuer is the only one, which is
	// what a request with no `audience` already got (AllowsAudience below). It
	// reads with the grammar and the matcher of VOUCHRYX_RESOURCES: the same
	// kind of list, and a second parser would be a second place for one rule
	// to drift.
	if spec := os.Getenv("VOUCHRYX_ALLOWED_AUDIENCES"); spec != "" {
		audiences, err := xaa.ParseResources(spec)
		if err != nil {
			return c, fmt.Errorf("VOUCHRYX_ALLOWED_AUDIENCES: %w", err)
		}
		c.AllowedAudiences = audiences
	}

	return c, nil
}

// AllowsAudience reports whether a token exchange may issue a token for aud.
//
// With VOUCHRYX_ALLOWED_AUDIENCES unset the answer is yes for the issuer and no
// for everything else. With the list set, the list is the whole set: the issuer
// is not added to it, so an operator who lists only a resource gets tokens for
// that resource and no other. The matcher is xaa.Configured, exact equality,
// the one the jwt-bearer grant uses for its own resources.
func (c Config) AllowsAudience(aud string) bool {
	if len(c.AllowedAudiences) == 0 {
		return aud != "" && aud == c.Issuer
	}
	return xaa.Configured(aud, c.AllowedAudiences)
}

// IssuesUnbound reports whether the operator marked this trusted issuer as one
// whose subject tokens carry no `cnf.jkt` (invariant 26). The answer comes from
// configuration alone: a token that says it is unbound changes nothing.
func (c Config) IssuesUnbound(iss string) bool {
	i, ok := c.FindIssuer(iss)
	return ok && i.Unbound
}

// TrustedCount and WorkloadCount say how many issuers are configured, for the
// startup line. Code outside this package never holds the lists themselves: a
// copy of an Issuer is the key set as it was when the copy was taken, and only
// FindIssuer and FindWorkloadIssuer return the set as it stands (invariant 29).
func (c Config) TrustedCount() int { return len(c.Trusted) }

// WorkloadCount is TrustedCount for VOUCHRYX_WORKLOAD_ISSUERS.
func (c Config) WorkloadCount() int { return len(c.Workloads) }

// FindIssuer returns the trusted issuer with this `iss`.
func (c Config) FindIssuer(iss string) (Issuer, bool) {
	for _, i := range c.Trusted {
		if i.Iss == iss {
			return i.current(), true
		}
	}
	return Issuer{}, false
}

// PublicSet is the file key's public half alone. `/.well-known/jwks.json`
// serves the signer's set, which in file mode adds the published keys
// (invariant 32) and in keyryx mode is Keyryx's.
func (c Config) PublicSet() delegation.Set {
	return delegation.Set{Keys: []delegation.JWK{delegation.FromPublic(&c.SigningKey.PublicKey, c.KeyID)}}
}

func loadKey(path string) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(path) // #nosec G304 G703 -- operator-supplied path from the environment, read once at startup
	if err != nil {
		return nil, fmt.Errorf("reading VOUCHRYX_SIGNING_KEY at %s: %w", path, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("the file at %s is not PEM", path)
	}
	var key *ecdsa.PrivateKey
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		key = k
	} else {
		any, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("the key at %s is not an EC private key", path)
		}
		k, ok := any.(*ecdsa.PrivateKey)
		if !ok {
			// RSA would work for signing and is refused anyway: this service issues
			// ES256 only, and a config that silently accepted an RSA key would
			// produce a service that could not sign with the key it was given.
			return nil, fmt.Errorf("the key at %s is not an EC key; this service issues ES256", path)
		}
		key = k
	}
	if key.Curve != elliptic.P256() {
		// This service issues ES256, which is P-256: loadKey accepted any EC
		// curve, so a P-384 or P-521 signing key started a service that says
		// ES256 while its published JWKS carries crv=P-384 or crv=P-521
		// (found by the 2026-09-17 review). SignES256 refusing a mismatched
		// key is agent-stack-go's own fix, in the library; this repository
		// refuses at STARTUP under invariant 8 regardless of which library
		// version it pins.
		return nil, fmt.Errorf("the key at %s is a %s key; this service issues ES256, which is P-256",
			path, key.Curve.Params().Name)
	}
	return key, nil
}

// validIssuerURL requires VOUCHRYX_ISSUER to be an absolute http or https URL
// with a host and no query or fragment.
//
// It is the `iss` this service puts on every token AND, since the
// 2026-09-17 review, the base every DPoP `htu` is checked against
// (api.expectedHTU): behind a TLS terminator or any reverse proxy this is
// the public URL the client actually called, not the socket this process
// happens to be listening on, so it must be well-formed enough to build a
// `htu` from.
func validIssuerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("not a URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("it must be an absolute http or https URL")
	}
	if u.Host == "" {
		return errors.New("it must be an absolute http or https URL")
	}
	if u.User != nil {
		// url.Parse keeps userinfo rather than refusing it, and expectedHTU
		// would then embed it in the base every DPoP htu is checked against:
		// no proof any real client mints would ever carry it, so every
		// exchange would refuse at runtime instead of at startup.
		return errors.New("it must carry no userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("it must carry no query or fragment")
	}
	return nil
}

// loadTrusted parses `iss|aud|<jwks-file>[|marker]` entries, one per line, for
// the variable named `name` (VOUCHRYX_TRUSTED_ISSUERS or VOUCHRYX_WORKLOAD_ISSUERS:
// one grammar, one parser, and every refusal names the variable it read).
//
// The optional fourth field is a marker, one per variable: `unbound` on a
// trusted issuer says its subject tokens carry no cnf.jkt (invariant 26), and
// `peer` on a workload issuer says it is another site's vouchryx (invariant
// 34). A three-field line parses exactly as it did before either marker
// existed. Anything else in the fourth field, including the other variable's
// marker, refuses the start rather than being read as part of the JWKS path,
// so a typo cannot silently leave an issuer unmarked or marked.
func loadTrusted(name, spec string) ([]Issuer, error) {
	if spec == "" {
		return nil, nil
	}
	var out []Issuer
	for _, line := range splitLines(spec) {
		parts := strings.SplitN(line, "|", 4)
		if len(parts) < 3 {
			return nil, fmt.Errorf(
				"%s entry %q is not `iss|aud|jwks-path`", name, line)
		}
		unbound, peer := false, false
		if len(parts) == 4 {
			switch {
			case name == "VOUCHRYX_WORKLOAD_ISSUERS" && parts[3] == "peer":
				peer = true
			case name == "VOUCHRYX_WORKLOAD_ISSUERS" && parts[3] == "unbound":
				return nil, fmt.Errorf(
					"%s takes no fourth field but `peer`: the unbound marker is for VOUCHRYX_TRUSTED_ISSUERS only", name)
			case name == "VOUCHRYX_WORKLOAD_ISSUERS":
				return nil, fmt.Errorf(
					"%s entry for %s has a fourth field %q; the only fourth field it takes is `peer`, "+
						"which marks the issuer as another site's vouchryx", name, parts[0], parts[3])
			case parts[3] != "unbound":
				return nil, fmt.Errorf(
					"%s entry for %s has a fourth field %q; the only fourth field it takes is `unbound`, "+
						"which marks the issuer as one whose subject tokens carry no key", name, parts[0], parts[3])
			default:
				unbound = true
			}
		}
		if parts[1] == "" {
			// The audience check in internal/api matches a token's aud
			// against this value, so an empty one would accept a token
			// minted for ANY audience. Refused here, with the issuer named,
			// so the operator knows which line to fix (CLAUDE.md invariant 22).
			return nil, fmt.Errorf(
				"%s entry for %s has an empty audience; an empty "+
					"audience accepts a token minted for any audience", name, parts[0])
		}
		raw, set, err := readKeySet(name, parts[0], parts[2])
		if err != nil {
			return nil, err
		}
		out = append(out, Issuer{Iss: parts[0], Audience: parts[1], Keys: set, Unbound: unbound, Peer: peer,
			src: newKeySource(name, parts[0], parts[2], raw, set)})
	}
	return out, nil
}

// checkPeers refuses a peer line (invariant 34) that could not mean what it
// says. A peer is ANOTHER site: one naming this service's own issuer would make
// every agent token this service mints, which by default it mints for its own
// issuer, a credential for whichever agent the line binds. A peer mints for
// THIS service: an audience that is anything else is a token the peer issued
// for another door, its gateway say, which would become spendable here. And a
// peer has one line: FindWorkloadIssuer takes the first line for an issuer, so
// an ordinary line beside a peer line for the same issuer would answer first
// and ask none of the peer rules, or the reverse.
func checkPeers(issuer string, workloads []Issuer) error {
	const name = "VOUCHRYX_WORKLOAD_ISSUERS"
	lines := map[string]int{}
	for _, w := range workloads {
		lines[w.Iss]++
	}
	for _, w := range workloads {
		if !w.Peer {
			continue
		}
		if w.Iss == issuer {
			return fmt.Errorf("%s entry for %s is marked peer and names this service's own issuer; "+
				"a peer is another site's vouchryx", name, w.Iss)
		}
		if w.Audience != issuer {
			return fmt.Errorf("%s entry for %s is marked peer with audience %q; a peer's assertion is minted for "+
				"this service, so its audience is VOUCHRYX_ISSUER (%s) exactly", name, w.Iss, w.Audience, issuer)
		}
		if lines[w.Iss] > 1 {
			return fmt.Errorf("%s names %s on %d lines and one is marked peer; the first line found would decide "+
				"whether the peer rules are asked, so a peer has one line", name, w.Iss, lines[w.Iss])
		}
	}
	return nil
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// RevokeRight is one thing a revoke key may do: revoke (end the tokens issued
// so far), ban (revoke and refuse every later issuance), lift (end a ban).
type RevokeRight uint8

const (
	RevokeRightRevoke RevokeRight = 1 << iota
	RevokeRightBan
	RevokeRightLift
)

var revokeRightNames = []struct {
	name  string
	right RevokeRight
}{{"revoke", RevokeRightRevoke}, {"ban", RevokeRightBan}, {"lift", RevokeRightLift}}

func (r RevokeRight) String() string {
	for _, n := range revokeRightNames {
		if n.right == r {
			return n.name
		}
	}
	return "unknown"
}

// RevokeKey is one VOUCHRYX_REVOKE_KEYS entry (invariant 30). A bare key may
// do everything: revoke by jti or by subject, ban and lift, for any party. A
// scoped entry, `key|rights|prefix`, may do only the rights it names, and
// only for a subject that begins with its prefix; it never revokes by jti,
// because a jti names no party the prefix could be checked against.
type RevokeKey struct {
	Key    string
	Scoped bool
	Rights RevokeRight // the rights a scoped key holds; ignored when not Scoped
	Prefix string      // a scoped key's subjects begin with this; ignored when not Scoped
}

// Refusal says why this key may not do what a request asks, or "" when it
// may. right is what the request does, subject the party it names (empty for
// a jti revocation), byJTI whether it names a token.
func (k RevokeKey) Refusal(right RevokeRight, subject string, byJTI bool) string {
	if !k.Scoped {
		return ""
	}
	if byJTI {
		return "revoke_key_scoped_to_subjects"
	}
	if k.Rights&right == 0 {
		return "revoke_key_lacks_" + right.String()
	}
	if !strings.HasPrefix(subject, k.Prefix) {
		return "subject_outside_revoke_key_scope"
	}
	return ""
}

// revokeKeys parses VOUCHRYX_REVOKE_KEYS: comma-separated entries, whitespace
// trimmed, empty entries dropped. An entry is a bare key, or `key|rights|prefix`
// where rights is one or more of revoke, ban, lift joined by "+" and prefix is
// a URI prefix such as `user://acme.example/` (it must contain "://" and end
// with "/", so `user://acme.example/` can never also cover
// `user://acme.example.evil/`). An entry with a "|" that is not exactly that
// shape refuses the start: a scope misread would hand a key more than it was
// given. An error names the entry's position, never its key. An empty result
// (including an unset variable) is what leaves both routes refusing every call.
func revokeKeys(spec string) ([]RevokeKey, error) {
	if spec == "" {
		return nil, nil
	}
	var out []RevokeKey
	for i, part := range strings.Split(spec, ",") {
		t := strings.TrimSpace(part)
		if t == "" {
			continue
		}
		if !strings.Contains(t, "|") {
			out = append(out, RevokeKey{Key: t})
			continue
		}
		fields := strings.Split(t, "|")
		if len(fields) != 3 {
			return nil, fmt.Errorf("entry %d has %d fields; a scoped key is key|rights|prefix", i+1, len(fields))
		}
		key, rights, prefix := strings.TrimSpace(fields[0]), strings.TrimSpace(fields[1]), strings.TrimSpace(fields[2])
		if key == "" {
			return nil, fmt.Errorf("entry %d names no key", i+1)
		}
		var have RevokeRight
		for _, name := range strings.Split(rights, "+") {
			var r RevokeRight
			for _, n := range revokeRightNames {
				if n.name == name {
					r = n.right
				}
			}
			if r == 0 {
				return nil, fmt.Errorf("entry %d names the right %q; the rights are revoke, ban and lift", i+1, name)
			}
			if have&r != 0 {
				return nil, fmt.Errorf("entry %d names the right %q twice", i+1, name)
			}
			have |= r
		}
		scheme, rest, ok := strings.Cut(prefix, "://")
		if !ok || scheme == "" || rest == "" || !strings.HasSuffix(prefix, "/") || strings.ContainsAny(prefix, " \t") {
			return nil, fmt.Errorf("entry %d has the prefix %q; it must be scheme://host/ (ending in /)", i+1, prefix)
		}
		out = append(out, RevokeKey{Key: key, Scoped: true, Rights: have, Prefix: prefix})
	}
	return out, nil
}

func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// FindWorkloadIssuer returns the workload issuer with this `iss`, exactly.
func (c Config) FindWorkloadIssuer(iss string) (Issuer, bool) {
	for _, i := range c.Workloads {
		if i.Iss == iss {
			return i.current(), true
		}
	}
	return Issuer{}, false
}
