package sdk

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"github.com/brevis-network/pico/gnark/plonkwrap"
	"github.com/brevis-network/pico/gnark/srs"
	"github.com/brevis-network/pico/gnark/utils"
	"github.com/consensys/gnark-crypto/ecc"
	bn254_fr "github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
)

// PlonkCmd runs one command with PLONK as the proof system (`-system plonk`). The commands,
// their files and the rule about unpinned constraints are Groth16's (KoalaBearCmd), with three
// differences: the setup takes its SRS from a directory (SRS_DIR) instead of sampling one, it
// makes no trial proof, and there is no Solidity export.
func PlonkCmd(cmd string) (err error) {
	var inputs utils.WitnessInput
	switch cmd {
	case "prove":
		if err = PlonkProve(nil); err != nil {
			return fmt.Errorf("fail to prove: %v", err)
		}
	case "setup", "setupAndProve":
		// The proof is written last: a place it cannot go is found before the setup, not after.
		if cmd == "setupAndProve" {
			if err = checkOutputDir("-proof", os.Getenv("PROOF_PATH")); err != nil {
				return fmt.Errorf("fail to setup: %v", err)
			}
		}
		if inputs, err = readWitnessInput(os.Getenv("WITNESS_JSON")); err != nil {
			return fmt.Errorf("fail to setup: %v", err)
		}
		if err = PlonkSetup(inputs); err != nil {
			return fmt.Errorf("fail to setup: %v", err)
		}
		// From the files the setup wrote, which also checks them.
		if cmd == "setupAndProve" {
			if err = PlonkProve(&inputs); err != nil {
				return fmt.Errorf("fail to prove: %v", err)
			}
		}
	case "verify":
		if err = PlonkVerify(); err != nil {
			return fmt.Errorf("fail to verify: %v", err)
		}
	case "solve":
		// The test engine does not depend on the proof system.
		return KoalaBearCmd(cmd)
	case "exportSolidity":
		return errors.New("there is no Solidity export for PLONK: its proofs are verified with -cmd verify")
	default:
		return fmt.Errorf("unknown command: %s", cmd)
	}
	return
}

// SRSCmd makes an SRS directory (SRS_DIR): `srsIgnition` from the AZTEC Ignition ceremony,
// `srsUnsafeTest` the test SRS, for a domain of 2^SRS_LOG2 points.
func SRSCmd(cmd string) error {
	dir := os.Getenv("SRS_DIR")
	if dir == "" {
		return errors.New("name the SRS directory with -srs")
	}
	var info *srs.Info
	var err error
	switch cmd {
	case "srsIgnition":
		info, err = srs.BuildIgnition(dir, func(format string, args ...any) { fmt.Printf(format+"\n", args...) })
	case "srsUnsafeTest":
		var log2 int
		if log2, err = strconv.Atoi(os.Getenv("SRS_LOG2")); err != nil {
			return fmt.Errorf("-srs-log2: %v", err)
		}
		fmt.Println("WARNING: this SRS is for tests only. Its secret is public: anyone can forge proofs for keys made from it.")
		info, err = srs.BuildUnsafeTest(dir, log2)
	default:
		return fmt.Errorf("unknown command: %s", cmd)
	}
	if err != nil {
		return err
	}
	fmt.Printf("SRS directory %s: %s, domain 2^%d, [tau]_2 %v\n", dir, info.Kind, info.DomainLog2, info.TauG2)
	return nil
}

func plonkKeyPaths() plonkwrap.KeyPaths {
	return plonkwrap.KeyPaths{Pk: os.Getenv("PK_PATH"), Vk: os.Getenv("VK_PATH"), Ccs: os.Getenv("CCS_PATH")}
}

// PlonkSetup compiles the circuit for PLONK, makes its keys from the SRS directory, and writes
// pk, vk, ccs and the manifest.
//
// Unlike a Groth16 setup it samples nothing: the keys are a function of the circuit and the
// SRS, and are as trustworthy as that SRS. Keys from the unsafe test SRS are marked test_only
// in the manifest. For the same reason it makes no trial proof, as the Groth16 setup does:
// recomputing a verifying key to compare it should not cost a proof, which at full size needs
// twice the memory of the setup. The witness is still solved in the test engine first, and
// `prove` checks every proof it makes.
//
// The rule about the whitelist root is Groth16's: constraints that pin none are refused unless
// PICO_GNARK_ALLOW_UNPINNED_SETUP=1.
func PlonkSetup(inputs utils.WitnessInput) error {
	srsDir, manifestPath := os.Getenv("SRS_DIR"), os.Getenv("MANIFEST_PATH")
	if err := checkSetupTargets(srsDir, manifestPath); err != nil {
		return err
	}
	var vkRoot []uint32
	if inputs.Backend == "mle" {
		var err error
		allowUnpinned := os.Getenv(utils.AllowUnpinnedSetupEnv) == "1"
		if vkRoot, err = utils.SetupVkRoot(utils.ConstraintsPath(), allowUnpinned); err != nil {
			return err
		}
	}
	circuit, assigment, err := DoKoalaBearSolve(inputs)
	if err != nil {
		return fmt.Errorf("fail to solve: %v\n", err)
	}
	fullWitness, err := frontend.NewWitness(assigment, ecc.BN254.ScalarField())
	if err != nil {
		return fmt.Errorf("fail to gen full witness: %v", err)
	}
	pubWitness, err := fullWitness.Public()
	if err != nil {
		return fmt.Errorf("fail to gen public witness: %v", err)
	}

	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, circuit)
	if err != nil {
		return fmt.Errorf("fail to compile frontend: %v", err)
	}
	_, domain := plonk.SRSSize(ccs)
	fmt.Printf("ccs: %d (%.1f%% of a domain of %d)\n", ccs.GetNbConstraints(),
		100*float64(ccs.GetNbConstraints()+ccs.GetNbPublicVariables())/float64(domain), domain)

	pk, vk, srsID, err := plonkwrap.Setup(ccs, srsDir)
	if err != nil {
		return fmt.Errorf("fail to setup plonk: %v", err)
	}

	files, err := plonkwrap.WriteKeys(plonkKeyPaths(), ccs, pk, vk)
	if err != nil {
		return err
	}
	path := manifestPath
	manifest := plonkwrap.NewManifest(ccs, srsID, files)
	if manifest.CircuitSha256, err = utils.Sha256File(utils.ConstraintsPath()); err != nil {
		return fmt.Errorf("fail to hash the constraints file: %v", err)
	}
	manifest.NbPublicInputs = len(pubWitness.Vector().(bn254_fr.Vector))
	manifest.VkRoot = vkRoot
	if err := utils.WriteManifest(path, manifest); err != nil {
		return fmt.Errorf("fail to write the manifest: %v", err)
	}
	fmt.Printf("manifest: %s\n", path)
	if manifest.TestOnly {
		fmt.Println("WARNING: these keys were made from the unsafe test SRS. Anyone can forge proofs for them.")
	}
	return nil
}

// checkSetupTargets refuses, before the minutes of solving and compiling, a setup that could
// not finish or would destroy something: no SRS directory or one that is not what its srs.json
// says, no manifest path, a manifest path that holds the manifest of another system's keys
// (the default paths are shared, and a Groth16 key, being sampled, cannot be made again), and
// a key or manifest path whose directory is not there or cannot be written.
func checkSetupTargets(srsDir, manifestPath string) error {
	if srsDir == "" {
		return errors.New("a PLONK setup makes its keys from an SRS directory: name it with -srs")
	}
	if manifestPath == "" {
		return errors.New("PLONK keys need a manifest: name it with -manifest")
	}
	info, err := srs.ReadInfo(srsDir)
	if err != nil {
		return err
	}
	if err := srs.CheckClaim(info.SRSIdentity); err != nil {
		return fmt.Errorf("%s: srs.json: %v", srsDir, err)
	}
	if existing, err := utils.ReadManifest(manifestPath); err == nil {
		if err := existing.CheckSystem(utils.SystemPlonk); err != nil {
			return fmt.Errorf("%s is the manifest of keys set up for %s, which a PLONK setup with these paths would replace: "+
				"give -pk, -vk, -ccs and -manifest other paths", manifestPath, existing.System())
		}
	}
	keys := plonkKeyPaths()
	for _, out := range [][2]string{{"-pk", keys.Pk}, {"-vk", keys.Vk}, {"-ccs", keys.Ccs}, {"-manifest", manifestPath}} {
		if err := checkOutputDir(out[0], out[1]); err != nil {
			return err
		}
	}
	return nil
}

// checkOutputDir refuses an output path whose directory does not exist or cannot be written.
// The files are written when the work is done, minutes later at full size, so this is asked
// first. Nothing is left behind: the directory is not created, and the probe is removed.
func checkOutputDir(flag, path string) error {
	if path == "" {
		return fmt.Errorf("%s names no file", flag)
	}
	dir := filepath.Dir(path)
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return fmt.Errorf("%s %s: the directory %s does not exist: create it first", flag, path, dir)
	}
	probe, err := os.CreateTemp(dir, ".pico-gnark-*")
	if err != nil {
		return fmt.Errorf("%s %s: the directory %s cannot be written: %v", flag, path, dir, err)
	}
	probe.Close()
	return os.Remove(probe.Name())
}

// PlonkProve proves a witness with the keys a PLONK setup wrote: inputs when given, else the
// WITNESS_JSON file, read while the keys load. The proof is zero-knowledge (plonkwrap.Prove)
// and is verified before it is written to PROOF_PATH.
//
// The manifest is required. The keys are used only if it says they are PLONK keys for the
// constraints file the witness came with, and only if the files are the ones it hashes.
func PlonkProve(inputs *utils.WitnessInput) error {
	path := os.Getenv("MANIFEST_PATH")
	manifest, err := utils.ReadManifest(path)
	if err != nil {
		return fmt.Errorf("PLONK keys are used only with their manifest (-manifest): %v", err)
	}
	if err := manifest.CheckSystem(utils.SystemPlonk); err != nil {
		return err
	}
	if err := manifest.CheckCircuit(utils.ConstraintsPath()); err != nil {
		return err
	}
	if err := checkOutputDir("-proof", os.Getenv("PROOF_PATH")); err != nil {
		return err
	}

	var fullWitness witness.Witness
	var witnessErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if inputs != nil {
			fullWitness, _, witnessErr = newWitness(*inputs)
		} else {
			fullWitness, _, witnessErr = readWitness(os.Getenv("WITNESS_JSON"))
		}
	}()
	ccs, pk, vk, err := plonkwrap.LoadKeys(plonkKeyPaths(), manifest)
	wg.Wait()
	if err != nil {
		return fmt.Errorf("failed to read the keys: %v", err)
	}
	if witnessErr != nil {
		return fmt.Errorf("failed to read the witness: %v", witnessErr)
	}
	if manifest.TestOnly {
		fmt.Println("WARNING: proving with keys made from the unsafe test SRS. Anyone can forge proofs for them.")
	}

	proof, err := plonkwrap.Prove(ccs, pk, vk, fullWitness)
	if err != nil {
		return err
	}
	if err := os.WriteFile(os.Getenv("PROOF_PATH"), proof, 0644); err != nil {
		return fmt.Errorf("failed to write the proof: %v", err)
	}
	fmt.Println("proof written successfully")
	return nil
}

// PlonkVerify checks a PLONK proof file against a verifying key, as KoalaBearVerify does for
// Groth16: the two public inputs are computed from INPUTS_PATH, never read from the proof. A
// verifying key made from the unsafe test SRS is refused unless ALLOW_TEST_SRS=1
// (`-allow-test-srs`).
func PlonkVerify() error {
	inputsPath := os.Getenv("INPUTS_PATH")
	if inputsPath == "" {
		return fmt.Errorf("verify needs -inputs, the inputs.json that names the program vkey and " +
			"the public values: the public inputs are computed from them")
	}
	in, err := utils.ReadVerifyInputs(inputsPath)
	if err != nil {
		return err
	}
	inputs, err := utils.WrapPublicInputs(in)
	if err != nil {
		return err
	}
	kind, err := plonkwrap.Verify(os.Getenv("VK_PATH"), os.Getenv("PROOF_PATH"), inputs, os.Getenv("ALLOW_TEST_SRS") == "1")
	if err != nil {
		return err
	}
	if kind == srs.KindUnsafeTest {
		fmt.Println("WARNING: verified under a key made from the unsafe test SRS. Such a proof can be forged by anyone.")
	}
	fmt.Printf("SRS: %s\n", kind)
	fmt.Println("proof verified")
	return nil
}
