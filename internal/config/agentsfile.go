package config

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/TAIPANBOX/vouchryx/internal/agents"
)

// AgentsFileVar names the file the agent registry is read from, and read again
// while the service runs (invariant 33).
const AgentsFileVar = "VOUCHRYX_AGENTS_FILE"

// AgentsVar names the variable the agent registry is read from at start, the
// other source of the same table.
const AgentsVar = "VOUCHRYX_AGENTS"

// AgentsSource names the configuration the agents come from: the file when
// one is set, the variable otherwise.
func (c Config) AgentsSource() string {
	if c.AgentsPath() != "" {
		return AgentsFileVar
	}
	return AgentsVar
}

// maxAgentsFile caps the agents file. A line is about two hundred bytes, so a
// mebibyte is thousands of agents; past it the file is somebody else's.
const maxAgentsFile = 1 << 20

// agentsFile is the agent registry's file, and what the last good read of it
// held. The registry in Config.Agents answers from that read; a file that cannot
// be used never replaces it.
type agentsFile struct {
	path string

	mu      sync.Mutex
	raw     []byte
	failure string
}

// AgentReload says what one pass over the agents file did, for the log. A pass
// that changed nothing and failed at nothing says nothing.
type AgentReload struct {
	// Path is the file.
	Path string
	// Changed is true when the enrolled list was replaced; Agents is how many it
	// now holds. Neither the identities nor any digest are carried: the count is
	// what an operator needs to see that the edit landed.
	Changed bool
	Agents  int
	// Err is why the file could not be used. Set on the first pass a failure is
	// seen and not again while the same failure lasts.
	Err error
	// Recovered is true on the first good pass after a failure.
	Recovered bool
	// Removed names, sorted, the agents the replaced list enrolled and the new
	// one does not: the server revokes every token they still hold (invariant
	// 35). Empty unless Changed. Agent identities are not secret, and the
	// revocation they lead to names them on the record anyway.
	Removed []string
}

// readAgentsFile reads and checks the agents file: a regular file, at most
// maxAgentsFile bytes, that neither its group nor others can write, because
// whoever can write it enrols an agent. The mode is read from the open file, so
// what is checked is what is read. It returns the raw bytes and their text.
func readAgentsFile(path string) ([]byte, error) {
	// Asked before the open as well: opening a FIFO blocks until a writer comes.
	if fi, err := os.Stat(path); err == nil && !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %s is not a regular file", AgentsFileVar, path)
	}
	f, err := os.Open(path) // #nosec G304 -- operator-supplied path from the environment, read at startup and again by RereadAgents
	if err != nil {
		return nil, fmt.Errorf("%s: reading %s: %w", AgentsFileVar, path, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%s: reading %s: %w", AgentsFileVar, path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %s is not a regular file", AgentsFileVar, path)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s: %s is writable by its group or by others (mode %o); "+
			"whoever can write it enrols an agent", AgentsFileVar, path, fi.Mode().Perm())
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxAgentsFile+1))
	if err != nil {
		return nil, fmt.Errorf("%s: reading %s: %w", AgentsFileVar, path, err)
	}
	if len(raw) > maxAgentsFile {
		return nil, fmt.Errorf("%s: %s is larger than %d bytes", AgentsFileVar, path, maxAgentsFile)
	}
	return raw, nil
}

// parseAgents is the one reading of an agent table, shared by VOUCHRYX_AGENTS,
// the agents file at start and the agents file on reload, so the three cannot
// disagree about what a usable list is. name says where the table came from.
func (c Config) parseAgents(name, spec string) (*agents.Registry, error) {
	reg, err := agents.ParseRegistry(spec)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	// A list of no agents is the agents file's own state, "no agent may get a
	// token" (invariant 35): the file is the live list, and emptying it is how
	// every agent is stopped at once. The variable is not a live list; leaving
	// it unset is what closes its grant, so a value that names nobody is a
	// mistake and refuses the start.
	if reg.Len() == 0 && name != AgentsFileVar {
		return nil, fmt.Errorf("%s names no agent; leave it unset to close the client_credentials grant", name)
	}
	// An agent bound to a cluster nobody configured could never prove itself,
	// and an operator who wrote that line believes it can: refused, naming the
	// issuer, the way an empty trusted audience is (invariant 22).
	for _, iss := range reg.WorkloadIssuers() {
		if _, ok := c.FindWorkloadIssuer(iss); !ok {
			return nil, fmt.Errorf(
				"%s binds an agent to the workload issuer %s, which VOUCHRYX_WORKLOAD_ISSUERS "+
					"does not configure, so that agent could never prove itself", name, iss)
		}
	}
	return reg, nil
}

// AgentsPath is the agents file, or "" when the registry came from
// VOUCHRYX_AGENTS or nothing.
func (c Config) AgentsPath() string {
	if c.agentsFile == nil {
		return ""
	}
	return c.agentsFile.path
}

// RereadAgents reads the agents file again and, when it is usable and differs
// from what is held, replaces the enrolled list in every copy of this Config,
// and names the agents it removed. A usable file of no agents enrols nobody;
// a file that cannot be used removes nobody (invariant 35). Revoking what the
// removed agents hold is the server's half: call it through
// api.Server.RereadAgents, never alone (scripts/agents-have-one-reading.sh).
// The second result is false when there is nothing to say. Safe to call while
// requests are served: the registry swaps one whole table.
func (c Config) RereadAgents() (AgentReload, bool) {
	s := c.agentsFile
	if s == nil {
		return AgentReload{}, false
	}
	r := AgentReload{Path: s.path}
	raw, err := readAgentsFile(s.path)
	var reg *agents.Registry
	if err == nil {
		reg, err = c.parseAgents(AgentsFileVar, string(raw))
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		if msg := err.Error(); msg != s.failure {
			s.failure = msg
			r.Err = err
			return r, true
		}
		return r, false
	}
	recovered := s.failure != ""
	s.failure = ""
	r.Recovered = recovered
	if bytes.Equal(raw, s.raw) {
		r.Agents = c.Agents.Len()
		return r, recovered
	}
	r.Removed = c.Agents.Removed(reg)
	c.Agents.Replace(reg)
	s.raw = raw
	r.Changed, r.Agents = true, reg.Len()
	return r, true
}
