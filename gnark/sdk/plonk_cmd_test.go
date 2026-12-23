package sdk

import (
	"encoding/json"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/brevis-network/pico/gnark/koalabear_verifier"
	"github.com/brevis-network/pico/gnark/srs"
	"github.com/brevis-network/pico/gnark/utils"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
)

// The PLONK commands on a wrap circuit of thirteen ops: eight witness felts that an AssertVkRoot
// pins, and the two public inputs. It has what the commands turn on (a pinned whitelist root, a
// range-check commitment, two public inputs computed from an inputs.json) and takes under a
// second, so the rules below run in CI without wrap artifacts.

var tinyRoot = []uint32{1728898831, 861353444, 150357242, 1832012952, 466770237, 393984475, 847093963, 2130706432}

func mustRefuse(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted; expected a refusal naming %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("refused with %q, expected it to name %q", err, want)
	}
}

// tinyWrap writes the circuit's constraints, a witness that solves it and the inputs.json its
// public inputs come from into a new directory, makes a test SRS for its domain, and points the
// commands' environment at fresh key paths there.
func tinyWrap(t *testing.T, pinned bool) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}

	in := utils.VerifyInputs{RiscvVKey: "0x" + strings.Repeat("00", 30) + "abcd", PublicValues: "0x0102"}
	inputsJSON, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	public, err := utils.WrapPublicInputs(in)
	if err != nil {
		t.Fatal(err)
	}

	var ops, ids, felts []string
	for i, limb := range tinyRoot {
		ops = append(ops, fmt.Sprintf(`{"opcode":"WitnessF","args":[["f%d"],["%d"]]}`, i, i))
		ids = append(ids, fmt.Sprintf(`"f%d"`, i))
		felts = append(felts, fmt.Sprint(limb))
	}
	if pinned {
		ops = append(ops, fmt.Sprintf(`{"opcode":"%s","args":[[%s],["%s"]]}`,
			utils.AssertVkRootOpcode, strings.Join(ids, ","), strings.Join(felts, `","`)))
	}
	ops = append(ops,
		`{"opcode":"WitnessV","args":[["v0"],["0"]]}`,
		`{"opcode":"WitnessV","args":[["v1"],["1"]]}`,
		`{"opcode":"CommitVkeyHash","args":[["v0"]]}`,
		`{"opcode":"CommitCommitedValuesDigest","args":[["v1"]]}`)
	witness := utils.WitnessInput{
		Vars:                  []string{public[0].String(), public[1].String()},
		Felts:                 felts,
		Exts:                  [][]string{},
		VkeyHash:              public[0].String(),
		CommittedValuesDigest: public[1].String(),
		Backend:               "mle",
	}
	witnessJSON, err := json.Marshal(witness)
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("CONSTRAINTS_JSON", write("constraints.json", []byte("["+strings.Join(ops, ",")+"]")))
	t.Setenv("WITNESS_JSON", write("witness.json", witnessJSON))
	t.Setenv("INPUTS_PATH", write("inputs.json", inputsJSON))
	usePaths(t, dir, "keys")
	t.Setenv("ALLOW_TEST_SRS", "")
	t.Setenv(utils.AllowUnpinnedSetupEnv, "")

	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, koalabear_verifier.NewCircuit(witness))
	if err != nil {
		t.Fatal(err)
	}
	if len(ccs.GetCommitments().CommitmentIndexes()) != 1 {
		t.Fatal("the small wrap circuit has no commitment")
	}
	_, domain := plonk.SRSSize(ccs)
	srsDir := filepath.Join(dir, "srs")
	if _, err := srs.BuildUnsafeTest(srsDir, bits.TrailingZeros(uint(domain))); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SRS_DIR", srsDir)
	return dir
}

// usePaths points the key, manifest and proof paths at dir/name-*.
func usePaths(t *testing.T, dir, name string) {
	t.Helper()
	for env, file := range map[string]string{
		"PK_PATH": "pk", "VK_PATH": "vk", "CCS_PATH": "ccs", "MANIFEST_PATH": "manifest.json",
		"PROOF_PATH": "proof", "SOLIDITY_PATH": "verifier.sol",
	} {
		t.Setenv(env, filepath.Join(dir, name+"-"+file))
	}
}

func exists(env string) bool {
	_, err := os.Stat(os.Getenv(env))
	return err == nil
}

func TestThePlonkCommandsOnASmallWrapCircuit(t *testing.T) {
	dir := tinyWrap(t, true)

	// A setup writes the keys and their manifest, and makes no proof.
	if err := PlonkCmd("setup"); err != nil {
		t.Fatal(err)
	}
	manifest, err := utils.ReadManifest(os.Getenv("MANIFEST_PATH"))
	if err != nil {
		t.Fatal(err)
	}
	if manifest.System() != utils.SystemPlonk || !manifest.TestOnly || manifest.SRS == nil ||
		manifest.SRS.Kind != srs.KindUnsafeTest || manifest.NbPublicInputs != 2 || !reflect.DeepEqual(manifest.VkRoot, tinyRoot) {
		t.Fatalf("the manifest of a PLONK setup from the test SRS: %+v", manifest)
	}
	for _, role := range []string{"pk", "vk", "ccs"} {
		if manifest.Files[role] == "" {
			t.Fatalf("the manifest gives no hash for the %s", role)
		}
	}
	if exists("PROOF_PATH") || exists("SOLIDITY_PATH") {
		t.Fatal("a PLONK setup wrote a proof or a Solidity verifier")
	}

	if err := PlonkCmd("prove"); err != nil {
		t.Fatal(err)
	}
	// The keys are test keys: the verifier takes them only when told to.
	mustRefuse(t, PlonkCmd("verify"), "unsafe test SRS")
	t.Setenv("ALLOW_TEST_SRS", "1")
	if err := PlonkCmd("verify"); err != nil {
		t.Fatal(err)
	}

	// The public inputs are the verifier's: other public values, and the proof is refused.
	honest := os.Getenv("INPUTS_PATH")
	other := filepath.Join(dir, "other-inputs.json")
	if err := os.WriteFile(other, []byte(`{"riscvVKey":"0x`+strings.Repeat("00", 30)+`abcd","publicValues":"0x0103"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INPUTS_PATH", other)
	if err := PlonkCmd("verify"); err == nil {
		t.Fatal("verified against other public values")
	}
	t.Setenv("INPUTS_PATH", "")
	mustRefuse(t, PlonkCmd("verify"), "verify needs -inputs")
	t.Setenv("INPUTS_PATH", honest)

	// Setup and proof in one command, into other paths, give the same verifying key.
	first, err := os.ReadFile(os.Getenv("VK_PATH"))
	if err != nil {
		t.Fatal(err)
	}
	usePaths(t, dir, "again")
	if err := PlonkCmd("setupAndProve"); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(os.Getenv("VK_PATH"))
	if err != nil || string(first) != string(second) {
		t.Fatalf("two setups of one circuit from one SRS gave different verifying keys (%v)", err)
	}
	if err := PlonkCmd("verify"); err != nil {
		t.Fatal(err)
	}

	mustRefuse(t, PlonkCmd("exportSolidity"), "no Solidity export")
	mustRefuse(t, PlonkCmd("fold"), "unknown command")
}

func TestAPlonkSetupRefusesBeforeItStarts(t *testing.T) {
	dir := tinyWrap(t, true)
	srsDir, manifestPath := os.Getenv("SRS_DIR"), os.Getenv("MANIFEST_PATH")
	refused := func(want string) {
		t.Helper()
		mustRefuse(t, PlonkCmd("setup"), want)
		if exists("PK_PATH") || exists("VK_PATH") || exists("CCS_PATH") {
			t.Fatalf("a setup refused for %q wrote key files", want)
		}
	}

	t.Setenv("SRS_DIR", "")
	refused("name it with -srs")
	t.Setenv("SRS_DIR", t.TempDir())
	refused("not an SRS directory")
	// An srs.json that claims the ceremony's SRS without its pinned values.
	relabelled := t.TempDir()
	info, err := srs.BuildUnsafeTest(relabelled, 4)
	if err != nil {
		t.Fatal(err)
	}
	info.Kind = srs.KindIgnitionSealed
	data, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(relabelled, srs.InfoFile), data, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SRS_DIR", relabelled)
	refused("pinned")
	t.Setenv("SRS_DIR", srsDir)

	t.Setenv("MANIFEST_PATH", "")
	refused("name it with -manifest")
	t.Setenv("MANIFEST_PATH", manifestPath)

	// A key path whose directory is not there, or cannot be written: found now, not when the
	// keys are ready. The directory is not made, and nothing is left in the one that exists.
	pk := os.Getenv("PK_PATH")
	t.Setenv("PK_PATH", filepath.Join(dir, "no-such-directory", "pk"))
	refused("does not exist")
	if _, err := os.Stat(filepath.Join(dir, "no-such-directory")); err == nil {
		t.Fatal("the refused setup made the missing directory")
	}
	if os.Getuid() != 0 {
		locked := filepath.Join(dir, "read-only")
		if err := os.Mkdir(locked, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PK_PATH", filepath.Join(locked, "pk"))
		refused("cannot be written")
	}
	t.Setenv("PK_PATH", pk)

	// The same for the proof of a setupAndProve, before the setup.
	proof := os.Getenv("PROOF_PATH")
	t.Setenv("PROOF_PATH", filepath.Join(dir, "no-such-directory", "proof"))
	mustRefuse(t, PlonkCmd("setupAndProve"), "does not exist")
	if exists("PK_PATH") || exists("MANIFEST_PATH") {
		t.Fatal("a setupAndProve refused for its proof path made keys first")
	}
	t.Setenv("PROOF_PATH", proof)

	// Where another system's keys are: the default paths are shared, and a Groth16 key cannot
	// be made again.
	groth16 := filepath.Join(dir, "groth16-manifest.json")
	if err := utils.WriteManifest(groth16, &utils.Manifest{CircuitSha256: "00", Files: map[string]string{}}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(groth16)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("MANIFEST_PATH", groth16)
	refused("set up for groth16")
	if after, err := os.ReadFile(groth16); err != nil || string(after) != string(before) {
		t.Fatalf("the refused setup changed the Groth16 manifest (%v)", err)
	}
	t.Setenv("MANIFEST_PATH", manifestPath)

	// The control: with everything restored, the setup runs, and the checks of the output
	// directories leave nothing in them.
	if err := PlonkCmd("setup"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"PK_PATH", "VK_PATH", "CCS_PATH", "MANIFEST_PATH"} {
		if left, _ := filepath.Glob(filepath.Join(filepath.Dir(os.Getenv(name)), ".pico-gnark-*")); len(left) != 0 {
			t.Fatalf("the checks left %v behind", left)
		}
	}
}

// The rule about the whitelist root is Groth16's: a circuit that pins none gets keys only with
// the override, and its manifest then names no root.
func TestAPlonkSetupRefusesConstraintsThatPinNoRoot(t *testing.T) {
	tinyWrap(t, false)
	err := PlonkCmd("setup")
	mustRefuse(t, err, "pin no whitelist root")
	if exists("PK_PATH") || exists("MANIFEST_PATH") {
		t.Fatal("the refused setup wrote keys")
	}
	t.Setenv(utils.AllowUnpinnedSetupEnv, "1")
	if err := PlonkCmd("setup"); err != nil {
		t.Fatal(err)
	}
	manifest, err := utils.ReadManifest(os.Getenv("MANIFEST_PATH"))
	if err != nil || manifest.VkRoot != nil {
		t.Fatalf("the manifest of an unpinned setup: %+v, %v", manifest, err)
	}
}

func TestProvingHoldsTheKeysToTheirManifestAndSystem(t *testing.T) {
	dir := tinyWrap(t, true)
	if err := PlonkCmd("setup"); err != nil {
		t.Fatal(err)
	}
	manifestPath := os.Getenv("MANIFEST_PATH")
	manifest, err := utils.ReadManifest(manifestPath)
	if err != nil {
		t.Fatal(err)
	}

	// Groth16's prove does not take PLONK keys.
	mustRefuse(t, KoalaBearCmd("prove"), "set up for plonk")

	// PLONK's prove needs the manifest, a PLONK one, for this constraints file.
	t.Setenv("MANIFEST_PATH", filepath.Join(dir, "no-manifest.json"))
	mustRefuse(t, PlonkCmd("prove"), "only with their manifest")
	asGroth16 := *manifest
	asGroth16.ProofSystem, asGroth16.SRS, asGroth16.TestOnly = "", nil, false
	other := filepath.Join(dir, "as-groth16.json")
	if err := utils.WriteManifest(other, &asGroth16); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MANIFEST_PATH", other)
	mustRefuse(t, PlonkCmd("prove"), "set up for groth16")
	t.Setenv("MANIFEST_PATH", manifestPath)

	constraints := os.Getenv("CONSTRAINTS_JSON")
	data, err := os.ReadFile(constraints)
	if err != nil {
		t.Fatal(err)
	}
	changed := filepath.Join(dir, "other-constraints.json")
	if err := os.WriteFile(changed, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONSTRAINTS_JSON", changed)
	mustRefuse(t, PlonkCmd("prove"), "needs a setup of its own")
	t.Setenv("CONSTRAINTS_JSON", constraints)

	// A proof path whose directory is not there: before the keys are read.
	proof := os.Getenv("PROOF_PATH")
	t.Setenv("PROOF_PATH", filepath.Join(dir, "no-such-directory", "proof"))
	mustRefuse(t, PlonkCmd("prove"), "does not exist")
	t.Setenv("PROOF_PATH", proof)

	if exists("PROOF_PATH") {
		t.Fatal("a refused prove wrote a proof")
	}
	if err := PlonkCmd("prove"); err != nil {
		t.Fatal(err)
	}
}

// The commands make no PLONK proof of their own: every one comes from plonkwrap.Prove, whose
// tests hold it to the statistical zero-knowledge option.
func TestTheCommandsProveOnlyThroughPlonkwrap(t *testing.T) {
	data, err := os.ReadFile("plonk_cmd.go")
	if err != nil {
		t.Fatal(err)
	}
	source := string(data)
	if strings.Contains(source, "plonk.Prove(") || !strings.Contains(source, "plonkwrap.Prove(") {
		t.Fatal("plonk_cmd.go calls gnark's PLONK prover itself, or no longer proves through plonkwrap.Prove")
	}
}
