package utils

import (
	"errors"
	"fmt"
)

// CheckFlags refuses a command line whose PLONK flags do not belong to its command and proof
// system. given holds the names of the flags that were set.
//
// A flag that would be ignored is refused instead. The case that matters is `-cmd setup -srs
// DIR` without `-system plonk`: it would run a Groth16 setup, which samples its own keys, and
// leave the user believing that the keys came from the SRS.
func CheckFlags(system, cmd string, given map[string]bool) error {
	if system != SystemGroth16 && system != SystemPlonk {
		return fmt.Errorf("unknown proof system %q: groth16 or plonk", system)
	}
	srsCmd := cmd == "srsIgnition" || cmd == "srsUnsafeTest"
	// The commands that run neither proof system, whatever -system says.
	neither := srsCmd || cmd == "capabilities"
	plonk := system == SystemPlonk && !neither
	// Where each PLONK flag means something.
	meaningful := map[string]bool{
		"srs":            srsCmd || plonk && (cmd == "setup" || cmd == "setupAndProve"),
		"srs-log2":       cmd == "srsUnsafeTest",
		"allow-test-srs": plonk && cmd == "verify",
	}
	for _, name := range []string{"srs", "srs-log2", "allow-test-srs"} {
		if !given[name] || meaningful[name] {
			continue
		}
		if !plonk && !neither {
			return fmt.Errorf("-%s is a PLONK flag, and without -system plonk this command runs Groth16: "+
				"add -system plonk, or drop -%s", name, name)
		}
		return fmt.Errorf("-%s has no meaning for -cmd %s", name, cmd)
	}
	if plonk && given["sol"] {
		return errors.New("-sol has no meaning with -system plonk: there is no Solidity export for PLONK")
	}
	return nil
}
