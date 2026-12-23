package utils

import (
	"strings"
	"testing"
)

func TestAPlonkFlagIsNeverSilentlyIgnored(t *testing.T) {
	given := func(names ...string) map[string]bool {
		set := map[string]bool{}
		for _, name := range names {
			set[name] = true
		}
		return set
	}
	for _, c := range []struct {
		system, cmd string
		flags       []string
		want        string // empty: accepted
	}{
		// Groth16 as it always was, whatever other flags are set.
		{SystemGroth16, "setup", []string{"pk", "vk", "ccs", "sol", "manifest"}, ""},
		{SystemGroth16, "prove", nil, ""},
		{SystemGroth16, "verify", []string{"inputs"}, ""},
		{SystemGroth16, "exportSolidity", []string{"sol"}, ""},
		// The dangerous one: a setup the user believes is from the SRS, and is sampled here.
		{SystemGroth16, "setup", []string{"srs"}, "without -system plonk this command runs Groth16"},
		{SystemGroth16, "setupAndProve", []string{"srs"}, "without -system plonk"},
		{SystemGroth16, "verify", []string{"allow-test-srs"}, "without -system plonk"},
		{SystemGroth16, "prove", []string{"srs-log2"}, "without -system plonk"},
		// PLONK: each flag where it means something, and nowhere else.
		{SystemPlonk, "setup", []string{"srs", "manifest"}, ""},
		{SystemPlonk, "setupAndProve", []string{"srs"}, ""},
		{SystemPlonk, "prove", []string{"manifest"}, ""},
		{SystemPlonk, "verify", []string{"allow-test-srs", "inputs"}, ""},
		{SystemPlonk, "verify", nil, ""},
		{SystemPlonk, "prove", []string{"srs"}, "-srs has no meaning for -cmd prove"},
		{SystemPlonk, "verify", []string{"srs"}, "no meaning"},
		{SystemPlonk, "prove", []string{"allow-test-srs"}, "no meaning"},
		{SystemPlonk, "setup", []string{"srs", "srs-log2"}, "no meaning"},
		{SystemPlonk, "setup", []string{"srs", "sol"}, "no Solidity export"},
		// The SRS commands, under either system.
		{SystemGroth16, "srsIgnition", []string{"srs"}, ""},
		{SystemPlonk, "srsUnsafeTest", []string{"srs", "srs-log2"}, ""},
		{SystemGroth16, "srsIgnition", []string{"srs", "srs-log2"}, "no meaning"},
		{SystemPlonk, "srsUnsafeTest", []string{"srs", "allow-test-srs"}, "no meaning"},
		// The capability report runs neither system and takes none of the flags.
		{SystemGroth16, "capabilities", nil, ""},
		{SystemPlonk, "capabilities", nil, ""},
		{SystemGroth16, "capabilities", []string{"srs"}, "-srs has no meaning for -cmd capabilities"},
		{SystemPlonk, "capabilities", []string{"allow-test-srs"}, "no meaning for -cmd capabilities"},
		{"fflonk", "prove", nil, "unknown proof system"},
		{"", "srsIgnition", []string{"srs"}, "unknown proof system"},
	} {
		err := CheckFlags(c.system, c.cmd, given(c.flags...))
		switch {
		case c.want == "" && err != nil:
			t.Errorf("-system %s -cmd %s %v: refused: %v", c.system, c.cmd, c.flags, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("-system %s -cmd %s %v: %v, expected a refusal naming %q", c.system, c.cmd, c.flags, err, c.want)
		}
	}
}
