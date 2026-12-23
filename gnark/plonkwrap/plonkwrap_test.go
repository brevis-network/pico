package plonkwrap

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math/big"
	"math/bits"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/brevis-network/pico/gnark/srs"
	"github.com/brevis-network/pico/gnark/utils"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/backend/groth16"
	groth16_bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/backend/plonk"
	plonk_bn254 "github.com/consensys/gnark/backend/plonk/bn254"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/std/rangecheck"
)

// A small circuit with the features of the wrap circuit that matter to these paths: two public
// inputs, and a range check, which makes gnark add a commitment to the proof.
type circuit struct {
	X frontend.Variable
	Y frontend.Variable `gnark:",public"`
	Z frontend.Variable `gnark:",public"`
}

func (c *circuit) Define(api frontend.API) error {
	rangecheck.New(api).Check(c.X, 8)
	api.AssertIsEqual(api.Mul(c.X, c.X), c.Y)
	api.AssertIsEqual(api.Add(c.X, 1), c.Z)
	return nil
}

func mustRefuse(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted; expected a refusal naming %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("refused with %q, expected it to name %q", err, want)
	}
}

// keySet is a setup from the test SRS, written to disk with its manifest, and one proof.
type keySet struct {
	dir      string
	srsDir   string
	paths    KeyPaths
	manifest *utils.Manifest
	ccs      constraint.ConstraintSystem
	proof    string // the proof file
	inputs   fr.Vector
}

func compile(t *testing.T) (constraint.ConstraintSystem, int) {
	t.Helper()
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &circuit{})
	if err != nil {
		t.Fatal(err)
	}
	if len(ccs.GetCommitments().CommitmentIndexes()) != 1 {
		t.Fatal("the test circuit has no commitment")
	}
	_, domain := plonk.SRSSize(ccs)
	return ccs, bits.TrailingZeros(uint(domain))
}

func newKeySet(t *testing.T) *keySet {
	t.Helper()
	ccs, log2 := compile(t)
	k := &keySet{dir: t.TempDir(), srsDir: t.TempDir(), ccs: ccs}
	if _, err := srs.BuildUnsafeTest(k.srsDir, log2); err != nil {
		t.Fatal(err)
	}
	pk, vk, id, err := Setup(ccs, k.srsDir)
	if err != nil {
		t.Fatal(err)
	}
	k.paths = KeyPaths{Pk: filepath.Join(k.dir, "pk"), Vk: filepath.Join(k.dir, "vk"), Ccs: filepath.Join(k.dir, "ccs")}
	files, err := WriteKeys(k.paths, ccs, pk, vk)
	if err != nil {
		t.Fatal(err)
	}
	k.manifest = NewManifest(ccs, id, files)
	k.manifest.CircuitSha256 = "the test circuit"

	full, err := frontend.NewWitness(&circuit{X: 5, Y: 25, Z: 6}, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	public, err := full.Public()
	if err != nil {
		t.Fatal(err)
	}
	k.inputs = public.Vector().(fr.Vector)

	// Prove with the keys as a prover finds them: read back under the manifest.
	loaded, loadedPk, loadedVk, err := LoadKeys(k.paths, k.manifest)
	if err != nil {
		t.Fatal(err)
	}
	data, err := Prove(loaded, loadedPk, loadedVk, full)
	if err != nil {
		t.Fatal(err)
	}
	k.proof = filepath.Join(k.dir, "proof.plonk")
	if err := os.WriteFile(k.proof, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return k
}

func (k *keySet) proofBytes(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(k.proof)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// verifyBytes verifies data as the proof file, accepting test keys.
func (k *keySet) verifyBytes(t *testing.T, data []byte) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "proof")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Verify(k.paths.Vk, path, k.inputs, true)
	return err
}

func TestAProofVerifiesAndTestKeysNeedAnAcknowledgement(t *testing.T) {
	k := newKeySet(t)
	if !k.manifest.TestOnly || k.manifest.System() != utils.SystemPlonk || k.manifest.SRS.Kind != srs.KindUnsafeTest {
		t.Fatalf("the manifest of keys from the test SRS does not say so: %+v", k.manifest)
	}
	kind, err := Verify(k.paths.Vk, k.proof, k.inputs, true)
	if err != nil || kind != srs.KindUnsafeTest {
		t.Fatalf("verified as %q, %v", kind, err)
	}
	// The same proof and key, without the acknowledgement.
	_, err = Verify(k.paths.Vk, k.proof, k.inputs, false)
	mustRefuse(t, err, "unsafe test SRS")
	if !IsKeyError(err) {
		t.Fatalf("a refused test key is not reported as a key error: %v", err)
	}
}

// What tells "this key cannot be used" from "this proof is wrong" is how the error starts, and
// callers read it: every refusal of a key is a key error, and no rejection of a proof is.
func TestKeyErrorsAreToldFromProofErrors(t *testing.T) {
	k := newKeySet(t)
	missing := filepath.Join(t.TempDir(), "no-such-vk")
	_, unreadable := Verify(missing, k.proof, k.inputs, true)
	_, testKey := Verify(k.paths.Vk, k.proof, k.inputs, false)
	_, otherCircuit := Verify(k.paths.Vk, k.proof, k.inputs[:1], true)

	// A key over an SRS this build does not know: the same key with another [tau]_2.
	vk := new(plonk_bn254.VerifyingKey)
	if err := readHashed(k.paths.Vk, vkMagic, "", vk.ReadFrom); err != nil {
		t.Fatal(err)
	}
	vk.Kzg.G2[1].Double(&vk.Kzg.G2[1])
	vk.Kzg.Lines[1] = bn254.PrecomputeLines(vk.Kzg.G2[1])
	unknown := filepath.Join(t.TempDir(), "vk")
	if _, err := writeHashed(unknown, vkMagic, vk.WriteTo); err != nil {
		t.Fatal(err)
	}
	_, unknownSRS := Verify(unknown, k.proof, k.inputs, true)

	for name, c := range map[string]struct {
		err    error
		prefix string
	}{
		// Written out, not taken from the constants: a caller in another program has its own
		// copy of these words, and a rewording here has to fail this test.
		"a key file that cannot be read":         {unreadable, "failed to read the verifying key"},
		"a test key without the acknowledgement": {testKey, "the verifying key "},
		"a key for other public inputs":          {otherCircuit, "the verifying key "},
		"a key over an unknown SRS":              {unknownSRS, "the verifying key "},
	} {
		if c.err == nil || !strings.HasPrefix(c.err.Error(), c.prefix) || !IsKeyError(c.err) {
			t.Errorf("%s: %v, expected an error starting with %q", name, c.err, c.prefix)
		}
	}

	other := append(fr.Vector(nil), k.inputs...)
	other[0].SetUint64(7)
	_, wrongInputs := Verify(k.paths.Vk, k.proof, other, true)
	changed := k.proofBytes(t)
	changed[len(changed)-1] ^= 1
	for name, err := range map[string]error{
		"other public inputs":     wrongInputs,
		"a changed proof":         k.verifyBytes(t, changed),
		"a file that is no proof": k.verifyBytes(t, []byte("0x00")),
		"no proof file":           func() error { _, err := Verify(k.paths.Vk, missing, k.inputs, true); return err }(),
	} {
		if err == nil || IsKeyError(err) {
			t.Errorf("%s: %v, expected an error that is not about the key", name, err)
		}
	}
	if IsKeyError(nil) {
		t.Error("no error is a key error")
	}
}

// constant stands in for the system's random source: every value drawn from it is the same, so
// a proof becomes a function of the prover's options alone, whatever order its goroutines draw
// in. (gnark draws its blinding from crypto/rand.Reader, by rejection sampling: this value is
// below the group's order, so each draw takes it at once.)
type constant byte

func (c constant) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(c)
	}
	return len(p), nil
}

// The statistical zero-knowledge option is what hides the three parts of the quotient, and a
// proof made without it has the same size and verifies as well, so nothing downstream would
// notice its loss. Three things hold the prover to it: the options, which are also what the
// capability report is read from; that Prove, which makes every proof, returns with the random
// source held constant the proof gnark makes with the option and not the one it makes without;
// and that gnark's prover is called nowhere else (the next test).
func TestEveryProofIsMadeWithTheStatisticalZeroKnowledgeOption(t *testing.T) {
	config, err := backend.NewProverConfig(proverOptions()...)
	if err != nil {
		t.Fatal(err)
	}
	if !config.StatisticalZK {
		t.Fatal("the prover's options do not ask for statistical zero knowledge")
	}
	if config.HashToFieldFn != nil {
		t.Fatal("the prover's options set a hash-to-field function")
	}
	if got := Capabilities(); len(got) != 2 || got[0] != CapabilityPlonk || got[1] != CapabilityStatisticalZK {
		t.Fatalf("the build reports the capabilities %v", got)
	}
	// The report follows the options: a prover without the option does not claim it.
	if got := capabilitiesOf(nil); len(got) != 1 || got[0] != CapabilityPlonk {
		t.Fatalf("a prover without the option reports the capabilities %v", got)
	}

	k := newKeySet(t)
	ccs, pk, vk, err := LoadKeys(k.paths, k.manifest)
	if err != nil {
		t.Fatal(err)
	}
	system := rand.Reader
	rand.Reader = constant(1)
	defer func() { rand.Reader = system }()
	witnessOf := func() witness.Witness {
		t.Helper()
		full, err := frontend.NewWitness(&circuit{X: 5, Y: 25, Z: 6}, ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		return full
	}
	// What this package releases: the bytes of the exported Prove.
	released := func() []byte {
		t.Helper()
		data, err := Prove(ccs, pk, vk, witnessOf())
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	// What gnark makes when called with opts.
	gnark := func(opts ...backend.ProverOption) []byte {
		t.Helper()
		full := witnessOf()
		proof, err := plonk.Prove(ccs, pk, full, opts...)
		if err != nil {
			t.Fatal(err)
		}
		public, err := full.Public()
		if err != nil {
			t.Fatal(err)
		}
		if err := plonk.Verify(proof, vk, public); err != nil {
			t.Fatal(err)
		}
		data, err := EncodeProof(proof)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	ours, again := released(), released()
	with, without := gnark(backend.WithStatisticalZeroKnowledge()), gnark()
	if !bytes.Equal(ours, again) {
		t.Fatal("with the random source held constant, two proofs still differ: this test cannot compare them")
	}
	if bytes.Equal(with, without) {
		t.Fatal("gnark makes the same proof with and without the option: this test no longer tells them apart")
	}
	if !bytes.Equal(ours, with) {
		t.Fatal("Prove does not release the proof gnark makes with the statistical zero-knowledge option")
	}
	// The option adds randomness to the parts of the quotient and to nothing before them: the
	// commitments to the wires and to the permutation are the same, and H1, H2 and H3 differ.
	const point = bn254.SizeOfG1AffineCompressed
	body := len(proofMagic)
	at := func(proof []byte, i int) []byte { return proof[body+i*point : body+(i+1)*point] }
	for i := 0; i < 7; i++ {
		same, quotient := bytes.Equal(at(with, i), at(without, i)), i >= 4
		if same == quotient {
			t.Fatalf("commitment %d of the proof: equal with and without the option is %v", i, same)
		}
	}
}

// gnarkPlonk is the import path of gnark's PLONK backend. Its per-curve packages, which have a
// Prove of their own, are below it.
const gnarkPlonk = "github.com/consensys/gnark/backend/plonk"

// gnark's prover is used in one place in this module, Prove, and there with proverOptions,
// which the capability report is read from too: what a build reports and how it proves cannot
// part. A second use anywhere, under whatever name a file imports the package, or other
// options in this one, would escape the test above.
func TestGnarksProverIsCalledInOnePlace(t *testing.T) {
	uses := proverUses(t, "..")
	want := "plonkwrap/plonkwrap.go, Prove: " + gnarkPlonk + ".Prove(..., proverOptions()...)"
	if len(uses) != 1 || uses[0] != want {
		t.Fatalf("gnark's PLONK prover is used as %q, not once, as %q", uses, want)
	}
}

// The search behind that test: it follows a file's imports, so a use is found under any name,
// in any directory, called or only kept, and a Prove of another package is not taken for it.
func TestTheSearchForProverUsesFollowsImports(t *testing.T) {
	dir := t.TempDir()
	write := func(name, source string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.go", `package x

import (
	other "example.com/backend/plonk"
	"example.com/prover"
	"github.com/consensys/gnark/backend/plonk"
	gp "github.com/consensys/gnark/backend/plonk"
	curve "github.com/consensys/gnark/backend/plonk/bls12-381"
)

var kept = gp.Prove

func right() { plonk.Prove(ccs, pk, full, proverOptions()...) }
func alias() { gp.Prove(ccs, pk, full) }
func perCurve() { curve.Prove(spr, pk, full, proverOptions()...) }
func others() { other.Prove(); prover.Prove(); plonk.Verify(proof, vk, public); x.Prove() }
`)
	// A per-curve package imported under its own name, which is plonk.
	write("b.go", `package x

import "github.com/consensys/gnark/backend/plonk/bn254"

func direct() { plonk.Prove(spr, pk, full) }
`)
	write("c.go", `package x

import . "github.com/consensys/gnark/backend/plonk"

func dot() { Prove(ccs, pk, full) }
`)
	write("sub/d.go", `package y

import zk "github.com/consensys/gnark/backend/plonk"

func deep() { zk.Prove(ccs, pk, full, opts...) }
`)
	// Tests make proofs of their own.
	write("a_test.go", `package x

import "github.com/consensys/gnark/backend/plonk"

func inATest() { plonk.Prove(ccs, pk, full) }
`)
	want := []string{
		"a.go, package level: " + gnarkPlonk + ".Prove (not called here)",
		"a.go, right: " + gnarkPlonk + ".Prove(..., proverOptions()...)",
		"a.go, alias: " + gnarkPlonk + ".Prove(other arguments)",
		"a.go, perCurve: " + gnarkPlonk + "/bls12-381.Prove(..., proverOptions()...)",
		"b.go, direct: " + gnarkPlonk + "/bn254.Prove(other arguments)",
		"c.go, import: . " + gnarkPlonk,
		"sub/d.go, deep: " + gnarkPlonk + ".Prove(other arguments)",
	}
	got := proverUses(t, dir)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("found\n%s\nexpected\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// proverUses lists every place where a Go file under root, test files aside, refers to the
// Prove of one of gnark's PLONK packages: the file, the function, the package's import path,
// and whether it is the call with proverOptions()... as its options.
func proverUses(t *testing.T, root string) []string {
	t.Helper()
	var uses []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		found, err := proverUsesIn(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		for _, use := range found {
			uses = append(uses, filepath.ToSlash(rel)+", "+use)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return uses
}

func proverUsesIn(path string) ([]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		return nil, err
	}
	// The names this file knows gnark's PLONK packages by, with their import paths.
	names := map[string]string{}
	var uses []string
	for _, spec := range file.Imports {
		imported, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, err
		}
		if imported != gnarkPlonk && !strings.HasPrefix(imported, gnarkPlonk+"/") {
			continue
		}
		switch {
		case spec.Name == nil:
			// Every one of these packages is named plonk, whatever its directory.
			names["plonk"] = imported
		case spec.Name.Name == ".":
			// Its Prove would be called without a package name, which is not followed here.
			uses = append(uses, "import: . "+imported)
		case spec.Name.Name != "_":
			names[spec.Name.Name] = imported
		}
	}
	calls := map[*ast.SelectorExpr]*ast.CallExpr{}
	visit := func(where string, root ast.Node) {
		// A call is visited before the selector it calls.
		ast.Inspect(root, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				if sel, ok := n.Fun.(*ast.SelectorExpr); ok {
					calls[sel] = n
				}
			case *ast.SelectorExpr:
				pkg, ok := n.X.(*ast.Ident)
				if !ok || n.Sel.Name != "Prove" || names[pkg.Name] == "" {
					return true
				}
				how := " (not called here)"
				if call := calls[n]; call != nil {
					how = "(other arguments)"
					if len(call.Args) == 4 && call.Ellipsis.IsValid() {
						if last, ok := call.Args[3].(*ast.CallExpr); ok && len(last.Args) == 0 {
							if id, ok := last.Fun.(*ast.Ident); ok && id.Name == "proverOptions" {
								how = "(..., proverOptions()...)"
							}
						}
					}
				}
				uses = append(uses, where+": "+names[pkg.Name]+".Prove"+how)
			}
			return true
		})
	}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			visit(fn.Name.Name, fn)
		} else {
			visit("package level", decl)
		}
	}
	return uses, nil
}

func TestVerifyRefusesOtherPublicInputs(t *testing.T) {
	k := newKeySet(t)
	for i := range k.inputs {
		other := append(fr.Vector(nil), k.inputs...)
		other[i].SetUint64(7)
		if _, err := Verify(k.paths.Vk, k.proof, other, true); err == nil {
			t.Fatalf("verified with public input %d changed", i)
		}
	}
	_, err := Verify(k.paths.Vk, k.proof, k.inputs[:1], true)
	mustRefuse(t, err, "public inputs")
}

func TestVerifyRefusesAProofFileThatIsNotExactlyOne(t *testing.T) {
	k := newKeySet(t)
	good := k.proofBytes(t)
	if err := k.verifyBytes(t, good); err != nil {
		t.Fatal(err)
	}
	body := len(proofMagic)

	// Every byte matters: a change anywhere is refused, by the decoder or by the verifier.
	for i := 0; i < len(good); i += 7 {
		changed := append([]byte(nil), good...)
		changed[i] ^= 0x01
		if err := k.verifyBytes(t, changed); err == nil {
			t.Fatalf("verified with byte %d changed", i)
		}
	}
	mustRefuse(t, k.verifyBytes(t, append(append([]byte(nil), good...), 'x')), "shape")
	mustRefuse(t, k.verifyBytes(t, good[:len(good)-1]), "shape")
	mustRefuse(t, k.verifyBytes(t, good[body:]), "not a PLONK proof file")
	mustRefuse(t, k.verifyBytes(t, []byte("0x00,0x01")), "not a PLONK proof file")

	// A length field that asks the decoder for four billion elements never reaches it.
	for _, at := range []int{body + 8*bn254.SizeOfG1AffineCompressed, len(good) - 4 - bn254.SizeOfG1AffineCompressed} {
		huge := append([]byte(nil), good...)
		binary.BigEndian.PutUint32(huge[at:], 0xffffffff)
		mustRefuse(t, k.verifyBytes(t, huge), "shape")
	}
	if _, err := DecodeProof(good, 2); err == nil {
		t.Fatal("decoded as a proof of a circuit with two commitments")
	}

	// A scalar written as itself plus the group's order is the same scalar in another
	// spelling: one proof has one file.
	at := body + 8*bn254.SizeOfG1AffineCompressed + 4
	spelled := append([]byte(nil), good...)
	value := new(big.Int).SetBytes(spelled[at : at+fr.Bytes])
	value.Add(value, fr.Modulus()).FillBytes(spelled[at : at+fr.Bytes])
	if err := k.verifyBytes(t, spelled); err == nil {
		t.Fatal("verified a proof file with a scalar above the group's order")
	}

	// The same point with its uncompressed flag set is another encoding of the same proof.
	proof, err := DecodeProof(good, 1)
	if err != nil {
		t.Fatal(err)
	}
	var raw bytes.Buffer
	raw.WriteString(proofMagic)
	if _, err := proof.WriteRawTo(&raw); err != nil {
		t.Fatal(err)
	}
	if err := k.verifyBytes(t, raw.Bytes()); err == nil {
		t.Fatal("verified a proof file in the uncompressed encoding")
	}
}

func TestAProofDoesNotVerifyUnderAnotherCircuitsKey(t *testing.T) {
	k := newKeySet(t)
	// The same SRS and shape, another relation: y = x^3.
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &cubic{})
	if err != nil {
		t.Fatal(err)
	}
	_, domain := plonk.SRSSize(ccs)
	srsDir := t.TempDir()
	if _, err := srs.BuildUnsafeTest(srsDir, bits.TrailingZeros(uint(domain))); err != nil {
		t.Fatal(err)
	}
	pk, vk, _, err := Setup(ccs, srsDir)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	other := KeyPaths{Pk: filepath.Join(dir, "pk"), Vk: filepath.Join(dir, "vk"), Ccs: filepath.Join(dir, "ccs")}
	if _, err := WriteKeys(other, ccs, pk, vk); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(other.Vk, k.proof, k.inputs, true); err == nil {
		t.Fatal("a proof verified under the key of another circuit")
	}
}

type cubic struct {
	X frontend.Variable
	Y frontend.Variable `gnark:",public"`
	Z frontend.Variable `gnark:",public"`
}

func (c *cubic) Define(api frontend.API) error {
	rangecheck.New(api).Check(c.X, 8)
	api.AssertIsEqual(api.Mul(c.X, c.X, c.X), c.Y)
	api.AssertIsEqual(api.Add(c.X, 1), c.Z)
	return nil
}

func TestKeysAreUsedOnlyAsTheirManifestDescribesThem(t *testing.T) {
	k := newKeySet(t)
	load := func(edit func(m *utils.Manifest)) error {
		m := *k.manifest
		id := *k.manifest.SRS
		m.SRS = &id
		m.Files = map[string]string{}
		for role, sum := range k.manifest.Files {
			m.Files[role] = sum
		}
		edit(&m)
		_, _, _, err := LoadKeys(k.paths, &m)
		return err
	}
	if err := load(func(*utils.Manifest) {}); err != nil {
		t.Fatal(err)
	}
	// A Groth16 manifest names no proof system.
	mustRefuse(t, load(func(m *utils.Manifest) { m.ProofSystem = "" }), "set up for groth16")
	mustRefuse(t, load(func(m *utils.Manifest) { m.SRS = nil }), "names no SRS")
	for _, role := range []string{"pk", "vk", "ccs"} {
		mustRefuse(t, load(func(m *utils.Manifest) { m.Files[role] = strings.Repeat("0", 64) }), "SHA-256")
		mustRefuse(t, load(func(m *utils.Manifest) { delete(m.Files, role) }), "no SHA-256")
	}
	// An SRS identity that is not what this build knows of its kind.
	mustRefuse(t, load(func(m *utils.Manifest) { m.SRS.Kind = srs.KindIgnitionSealed }), "pinned")
	mustRefuse(t, load(func(m *utils.Manifest) { m.SRS.TauG2[1] = "0x00" }), "public test secret")
	mustRefuse(t, load(func(m *utils.Manifest) { m.SRS.Kind = "my-own-setup" }), "unknown SRS kind")
	// Keys from the test SRS under a manifest that says otherwise: the ceremony's identity in
	// full, then the test SRS's without the mark, then another domain.
	mustRefuse(t, load(func(m *utils.Manifest) {
		id := srs.IgnitionIdentity()
		m.SRS, m.TestOnly = &id, false
	}), "manifest says")
	mustRefuse(t, load(func(m *utils.Manifest) { m.TestOnly = false }), "manifest says")
	mustRefuse(t, load(func(m *utils.Manifest) { m.SRS.DomainLog2++ }), "domain")

	// The verifying key of another key set beside this proving key, with a manifest to match.
	otherKeys := newCubicKeys(t)
	mixed := k.paths
	mixed.Vk = otherKeys.Vk
	m := *k.manifest
	m.Files = map[string]string{"pk": k.manifest.Files["pk"], "ccs": k.manifest.Files["ccs"]}
	var err error
	if m.Files["vk"], err = utils.Sha256File(otherKeys.Vk); err != nil {
		t.Fatal(err)
	}
	_, _, _, err = LoadKeys(mixed, &m)
	mustRefuse(t, err, "does not carry the verifying key")
}

func newCubicKeys(t *testing.T) KeyPaths {
	t.Helper()
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &cubic{})
	if err != nil {
		t.Fatal(err)
	}
	_, domain := plonk.SRSSize(ccs)
	srsDir := t.TempDir()
	if _, err := srs.BuildUnsafeTest(srsDir, bits.TrailingZeros(uint(domain))); err != nil {
		t.Fatal(err)
	}
	pk, vk, _, err := Setup(ccs, srsDir)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	paths := KeyPaths{Pk: filepath.Join(dir, "pk"), Vk: filepath.Join(dir, "vk"), Ccs: filepath.Join(dir, "ccs")}
	if _, err := WriteKeys(paths, ccs, pk, vk); err != nil {
		t.Fatal(err)
	}
	return paths
}

func TestSetupRefusesAnSRSThatIsNotTheOneItsDirectoryNames(t *testing.T) {
	ccs, log2 := compile(t)

	// Built for another domain.
	small := t.TempDir()
	if _, err := srs.BuildUnsafeTest(small, log2-1); err != nil {
		t.Fatal(err)
	}
	_, _, _, err := Setup(ccs, small)
	mustRefuse(t, err, "its own domain")

	// A file changed after srs.json was written.
	dir := t.TempDir()
	info, err := srs.BuildUnsafeTest(dir, log2)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, info.CanonicalFile)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 1
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, _, err = Setup(ccs, dir)
	mustRefuse(t, err, "SHA-256")

	_, _, _, err = Setup(ccs, t.TempDir())
	mustRefuse(t, err, "not an SRS directory")
}

// The two systems' files are not taken for one another.
func TestGroth16FilesAreNotPlonkFilesAndBack(t *testing.T) {
	k := newKeySet(t)
	r1, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &circuit{})
	if err != nil {
		t.Fatal(err)
	}
	_, groth16Vk, err := groth16.Setup(r1)
	if err != nil {
		t.Fatal(err)
	}
	groth16VkPath := filepath.Join(t.TempDir(), "vk")
	f, err := os.Create(groth16VkPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := groth16Vk.WriteTo(f); err != nil {
		t.Fatal(err)
	}
	f.Close()

	// A Groth16 verifying key given to the PLONK verifier.
	_, err = Verify(groth16VkPath, k.proof, k.inputs, true)
	mustRefuse(t, err, "not a PLONK key file")

	// A PLONK verifying key read as a Groth16 one, as Groth16's verify command reads it.
	if err := utils.ReadVerifyingKey(k.paths.Vk, new(groth16_bn254.VerifyingKey)); err == nil {
		t.Fatal("a PLONK verifying key decoded as a Groth16 one")
	}
	// A PLONK proof file read as a Groth16 one.
	if _, _, err := utils.ParseAggOnChainProof(string(k.proofBytes(t))); err == nil {
		t.Fatal("a PLONK proof file parsed as a Groth16 one")
	}

	// And at the manifest: Groth16's prove holds a manifest to its own system.
	mustRefuse(t, k.manifest.CheckSystem(utils.SystemGroth16), "set up for plonk")
}
