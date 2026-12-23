package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"

	"github.com/brevis-network/pico/gnark/plonkwrap"
	"github.com/brevis-network/pico/gnark/sdk"
	"github.com/brevis-network/pico/gnark/srs"
	"github.com/brevis-network/pico/gnark/utils"
)

var (
	cmd             = flag.String("cmd", "prove", "cmd to choose: prove(default)/setup/solve/verify/setupAndProve/exportSolidity; srsIgnition/srsUnsafeTest to make a PLONK SRS directory; capabilities to print what this build's PLONK prover does")
	pkPath          = flag.String("pk", "./data/vm_pk", "path of proving key")
	ccsPath         = flag.String("ccs", "./data/vm_ccs", "path of ccs")
	vkPath          = flag.String("vk", "./data/vm_vk", "path of verifying key")
	witnessFile     = flag.String("witness", "./data/groth16_witness.json", "path of witness json file")
	field           = flag.String("field", "kb", "field for proving; only kb is supported")
	constraintsFile = flag.String("constraints", "./data/constraints.json", "path of constraint json file")
	proofPath       = flag.String("proof", "./data/proof.data", "path of proof file")
	solidifyPath    = flag.String("sol", "./data/Groth16Verifier.sol", "path of solidify file")
	manifestPath    = flag.String("manifest", "./data/manifest.json", "path of the setup manifest: setup writes it, prove checks -constraints against it")
	inputsPath      = flag.String("inputs", "", "verify: path of the inputs.json naming the program vkey and the public values; the public inputs are computed from it")
	system          = flag.String("system", "groth16", "proof system for setup/prove/verify/setupAndProve: groth16 (default) or plonk")
	srsDir          = flag.String("srs", "", "plonk setup, srsIgnition and srsUnsafeTest: the SRS directory")
	srsLog2         = flag.Int("srs-log2", srs.IgnitionDomainLog2, "srsUnsafeTest: log2 of the domain the test SRS is for")
	allowTestSRS    = flag.Bool("allow-test-srs", false, "plonk verify: accept a verifying key made from the unsafe test SRS. Tests only: anyone can forge proofs for such a key")
)

// The `-groth16` switch is deliberately absent. It selected koalabear.go's `api.ToBinary`
// range-check branch, and the MLE circuit's canonical-witness reduction is only sound on the
// log-derivative branch -- the compensating shifted check exists nowhere else. It also defaulted
// to true, so the shipped CLI compiled the branch the deployed verifier did not expect and
// produced a proof that could not verify, from a command that exited 0.
func main() {
	flag.Parse()
	err := os.Setenv("PK_PATH", *pkPath)
	if err != nil {
		fmt.Printf("failed to set pk env var: %v\n", err)
		return
	}

	err = os.Setenv("CCS_PATH", *ccsPath)
	if err != nil {
		fmt.Printf("failed to set ccs env var: %v\n", err)
		return
	}

	err = os.Setenv("VK_PATH", *vkPath)
	if err != nil {
		fmt.Printf("failed to set vk env var: %v\n", err)
		return
	}

	err = os.Setenv("WITNESS_JSON", *witnessFile)
	if err != nil {
		fmt.Printf("failed to set witness env var: %v\n", err)
		return
	}

	err = os.Setenv("CONSTRAINTS_JSON", *constraintsFile)
	if err != nil {
		fmt.Printf("failed to set constrains env var: %v\n", err)
		return
	}

	err = os.Setenv("PROOF_PATH", *proofPath)
	if err != nil {
		fmt.Printf("failed to set proof path env var: %v\n", err)
		return
	}

	err = os.Setenv("SOLIDITY_PATH", *solidifyPath)
	if err != nil {
		fmt.Printf("failed to set solidify path env var: %v\n", err)
		return
	}

	err = os.Setenv("MANIFEST_PATH", *manifestPath)
	if err != nil {
		fmt.Printf("failed to set manifest path env var: %v\n", err)
		return
	}

	err = os.Setenv("INPUTS_PATH", *inputsPath)
	if err != nil {
		fmt.Printf("failed to set inputs path env var: %v\n", err)
		return
	}

	// The PLONK settings travel as the other paths do.
	settings := map[string]string{"SRS_DIR": *srsDir, "SRS_LOG2": strconv.Itoa(*srsLog2), "ALLOW_TEST_SRS": ""}
	if *allowTestSRS {
		settings["ALLOW_TEST_SRS"] = "1"
	}
	for name, value := range settings {
		if err = os.Setenv(name, value); err != nil {
			fmt.Printf("failed to set %s env var: %v\n", name, err)
			return
		}
	}

	if *field != "kb" {
		fmt.Printf("field %s not supported\n", *field)
		os.Exit(1)
	}
	// A PLONK flag is never silently ignored: see utils.CheckFlags.
	given := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { given[f.Name] = true })
	err = utils.CheckFlags(*system, *cmd, given)
	switch {
	case err != nil:
	case *cmd == "capabilities":
		// One per line, for a caller that checks the backend before it proves.
		for _, capability := range plonkwrap.Capabilities() {
			fmt.Println("capability: " + capability)
		}
	case *cmd == "srsIgnition" || *cmd == "srsUnsafeTest":
		err = sdk.SRSCmd(*cmd)
	case *system == utils.SystemGroth16:
		err = sdk.KoalaBearCmd(*cmd)
	default:
		err = sdk.PlonkCmd(*cmd)
	}
	if err != nil {
		fmt.Printf("failed to koalabear: %v\n", err)
		os.Exit(1)
	}

}
