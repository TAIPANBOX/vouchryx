package config

import (
	"strings"
	"testing"
	"time"
)

// VOUCHRYX_AGENTS_RELOAD_SECONDS (invariants 33 and 35): five seconds unset, 0
// by SIGHUP only, a whole number of seconds up to a day, and independent of the
// key set interval.
func TestTheAgentsReloadIntervalIsReadAndAMalformedOneRefusesToStart(t *testing.T) {
	path := keyFile(t, "old")
	for raw, want := range map[string]time.Duration{
		"":      DefaultAgentsReload,
		"1":     time.Second,
		"5":     5 * time.Second,
		"0":     0,
		"86400": 24 * time.Hour,
	} {
		env := rotEnv(t, path)
		env["VOUCHRYX_AGENTS_RELOAD_SECONDS"] = raw
		withEnv(t, env, func() {
			c, err := FromEnv()
			if err != nil {
				t.Fatalf("VOUCHRYX_AGENTS_RELOAD_SECONDS=%q was refused: %v", raw, err)
			}
			if c.AgentsReload != want {
				t.Fatalf("VOUCHRYX_AGENTS_RELOAD_SECONDS=%q gave %v, want %v", raw, c.AgentsReload, want)
			}
		})
	}
	// 9223372037 wraps negative once multiplied into a Duration (invariant 16):
	// the cap must be compared before the multiplication.
	for _, raw := range []string{"abc", "-1", "1.5", "86401", "9223372037", "9223372036854775807", " 5"} {
		env := rotEnv(t, path)
		env["VOUCHRYX_AGENTS_RELOAD_SECONDS"] = raw
		withEnv(t, env, func() {
			_, err := FromEnv()
			if err == nil {
				t.Fatalf("VOUCHRYX_AGENTS_RELOAD_SECONDS=%q was accepted", raw)
			}
			if !strings.Contains(err.Error(), "VOUCHRYX_AGENTS_RELOAD_SECONDS") {
				t.Fatalf("the refusal does not name the variable: %v", err)
			}
		})
	}
}

func TestTheTwoReloadIntervalsAreIndependent(t *testing.T) {
	path := keyFile(t, "old")
	env := rotEnv(t, path)
	env["VOUCHRYX_JWKS_RELOAD_SECONDS"] = "0"
	env["VOUCHRYX_AGENTS_RELOAD_SECONDS"] = "7"
	withEnv(t, env, func() {
		c, err := FromEnv()
		if err != nil {
			t.Fatal(err)
		}
		if c.KeyReload != 0 || c.AgentsReload != 7*time.Second {
			t.Fatalf("key %v, agents %v; want 0 and 7s", c.KeyReload, c.AgentsReload)
		}
	})
	env = rotEnv(t, path)
	env["VOUCHRYX_JWKS_RELOAD_SECONDS"] = "40"
	env["VOUCHRYX_AGENTS_RELOAD_SECONDS"] = ""
	withEnv(t, env, func() {
		c, err := FromEnv()
		if err != nil {
			t.Fatal(err)
		}
		if c.KeyReload != 40*time.Second || c.AgentsReload != DefaultAgentsReload {
			t.Fatalf("key %v, agents %v; want 40s and the default", c.KeyReload, c.AgentsReload)
		}
	})
}
