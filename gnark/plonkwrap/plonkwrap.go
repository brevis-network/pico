// Package plonkwrap is PLONK over KZG (gnark, BN254) as a proof system for the wrap circuit,
// beside Groth16: keys from an SRS directory instead of a circuit-specific setup, and a
// zero-knowledge proof.
//
// Three rules hold on every path here:
//
//   - the prover always asks gnark for statistical zero knowledge. Without that option gnark
//     blinds the wire and permutation polynomials but commits to the three parts of the
//     quotient as they are;
//   - no hash-to-field option is passed. Groth16's path passes Keccak for its Solidity
//     verifier; PLONK's commitment challenge keeps gnark's default;
//   - keys are used only as the manifest describes them: for PLONK, with the files it hashes,
//     and with the SRS it names. A verifying key made from the unsafe test SRS is refused
//     unless the caller says it accepts test keys.
package plonkwrap

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/brevis-network/pico/gnark/srs"
	"github.com/brevis-network/pico/gnark/utils"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend"
	"github.com/consensys/gnark/backend/plonk"
	plonk_bn254 "github.com/consensys/gnark/backend/plonk/bn254"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
)

// The first bytes of a proof file and of a verifying key file. They keep a file of the other
// proof system, or of another kind, from being decoded as one of these.
const (
	proofMagic = "pico-plonk-proof-bn254-v1\n"
	vkMagic    = "pico-plonk-vk-bn254-v1\n"
)

// Every error of Verify that is about the verifying key, and not about the proof, starts with
// one of these. A caller tells by them a key it cannot use, which is no verdict on the proof,
// from a proof that is wrong, and may exit differently for the two.
const (
	KeyUnreadablePrefix = "failed to read the verifying key"
	KeyRefusedPrefix    = "the verifying key "
)

// IsKeyError reports whether an error of Verify is about the verifying key.
func IsKeyError(err error) bool {
	return err != nil && (strings.HasPrefix(err.Error(), KeyUnreadablePrefix) || strings.HasPrefix(err.Error(), KeyRefusedPrefix))
}

// KeyPaths are the three files of a key set. The manifest beside them is the caller's.
type KeyPaths struct{ Pk, Vk, Ccs string }

// Setup makes the PLONK keys of ccs from the SRS in srsDir, and returns with them the identity
// of that SRS for the manifest. It is deterministic: the same circuit and SRS give the same
// keys, so anyone can recompute a verifying key.
func Setup(ccs constraint.ConstraintSystem, srsDir string) (plonk.ProvingKey, plonk.VerifyingKey, utils.SRSIdentity, error) {
	_, domain := plonk.SRSSize(ccs)
	canonical, lagrange, id, err := srs.Load(srsDir, uint64(domain))
	if err != nil {
		return nil, nil, id, err
	}
	pk, vk, err := plonk.Setup(ccs, canonical, lagrange)
	return pk, vk, id, err
}

// NewManifest describes a key set that WriteKeys wrote: files is what it returned. The circuit
// fields are the caller's to fill in.
func NewManifest(ccs constraint.ConstraintSystem, id utils.SRSIdentity, files map[string]string) *utils.Manifest {
	return &utils.Manifest{
		NbConstraints: ccs.GetNbConstraints(),
		Gnark:         utils.GnarkVersion(),
		Files:         files,
		ProofSystem:   utils.SystemPlonk,
		SRS:           &id,
		TestOnly:      id.Kind == srs.KindUnsafeTest,
	}
}

// WriteKeys writes the constraint system, the proving key and the verifying key, and returns
// the SHA-256 of each file by role, as the manifest records them.
func WriteKeys(p KeyPaths, ccs constraint.ConstraintSystem, pk plonk.ProvingKey, vk plonk.VerifyingKey) (map[string]string, error) {
	files := map[string]string{}
	for _, f := range []struct {
		role, path, magic string
		write             func(io.Writer) (int64, error)
	}{
		{"ccs", p.Ccs, "", ccs.WriteTo},
		{"pk", p.Pk, "", pk.WriteTo},
		{"vk", p.Vk, vkMagic, vk.WriteTo},
	} {
		sum, err := writeHashed(f.path, f.magic, f.write)
		if err != nil {
			return nil, fmt.Errorf("write the %s: %v", f.role, err)
		}
		files[f.role] = sum
	}
	return files, nil
}

// LoadKeys reads the key set the manifest describes. It refuses a manifest for another proof
// system or without an SRS identity, an SRS identity that is not what this build knows of the
// kind it names, a file whose SHA-256 is not the manifest's, a proving key that carries another
// verifying key than the vk file, and keys whose SRS or domain is not the one the manifest
// names. (For the test SRS the manifest's two file hashes are not checked: nothing pins them.)
func LoadKeys(p KeyPaths, m *utils.Manifest) (constraint.ConstraintSystem, plonk.ProvingKey, plonk.VerifyingKey, error) {
	if err := m.CheckSystem(utils.SystemPlonk); err != nil {
		return nil, nil, nil, err
	}
	if m.SRS == nil {
		return nil, nil, nil, errors.New("the manifest of PLONK keys names no SRS")
	}
	if err := srs.CheckClaim(*m.SRS); err != nil {
		return nil, nil, nil, fmt.Errorf("the manifest's SRS: %v", err)
	}
	for _, role := range []string{"ccs", "pk", "vk"} {
		if m.Files[role] == "" {
			return nil, nil, nil, fmt.Errorf("the manifest gives no SHA-256 for the %s", role)
		}
	}
	ccs, pk := plonk.NewCS(ecc.BN254), plonk.NewProvingKey(ecc.BN254)
	vk := new(plonk_bn254.VerifyingKey)
	var wg sync.WaitGroup
	var errCcs, errPk error
	wg.Add(2)
	go func() {
		defer wg.Done()
		errCcs = readHashed(p.Ccs, "", m.Files["ccs"], ccs.ReadFrom)
	}()
	go func() {
		defer wg.Done()
		errPk = readHashed(p.Pk, "", m.Files["pk"], pk.ReadFrom)
	}()
	errVk := readHashed(p.Vk, vkMagic, m.Files["vk"], vk.ReadFrom)
	wg.Wait()
	if err := errors.Join(errCcs, errPk, errVk); err != nil {
		return nil, nil, nil, err
	}

	var fromPk, fromFile bytes.Buffer
	if _, err := pk.VerifyingKey().(*plonk_bn254.VerifyingKey).WriteTo(&fromPk); err != nil {
		return nil, nil, nil, err
	}
	if _, err := vk.WriteTo(&fromFile); err != nil {
		return nil, nil, nil, err
	}
	if !bytes.Equal(fromPk.Bytes(), fromFile.Bytes()) {
		return nil, nil, nil, errors.New("the proving key does not carry the verifying key of the vk file")
	}
	kind, err := srs.Classify(&vk.Kzg)
	if err != nil {
		return nil, nil, nil, err
	}
	if kind != m.SRS.Kind || srs.TauHex(vk.Kzg.G2[1]) != m.SRS.TauG2 || m.TestOnly != (kind == srs.KindUnsafeTest) {
		return nil, nil, nil, fmt.Errorf("the keys were made from the %s SRS, and the manifest says %s (test_only %v)",
			kind, m.SRS.Kind, m.TestOnly)
	}
	if m.SRS.DomainLog2 < 1 || m.SRS.DomainLog2 > 28 || vk.Size != uint64(1)<<m.SRS.DomainLog2 {
		return nil, nil, nil, fmt.Errorf("the keys are for a domain of %d points, and the manifest says 2^%d", vk.Size, m.SRS.DomainLog2)
	}
	return ccs, pk, vk, nil
}

// proverOptions is how every PLONK proof here is made: with gnark's statistical zero-knowledge
// option and with no hash-to-field option. It is the one place that says so: Prove, the only
// caller of gnark's prover, passes these options, and Capabilities reads its report from them.
// The tests hold both to it, since the option changes neither a proof's size nor whether it
// verifies, and nothing else would notice its loss.
func proverOptions() []backend.ProverOption {
	return []backend.ProverOption{backend.WithStatisticalZeroKnowledge()}
}

// The capabilities a build reports (`pico-gnark -cmd capabilities`), for a caller that has to
// know what a backend does before it spends a proof on it.
const (
	// CapabilityPlonk: the build has the PLONK commands.
	CapabilityPlonk = "plonk"
	// CapabilityStatisticalZK: every PLONK proof is made with gnark's statistical
	// zero-knowledge option.
	CapabilityStatisticalZK = "plonk-statistical-zk"
)

// Capabilities is what this build's PLONK prover does. The zero-knowledge one is read from the
// prover's options, not written down, so a build that lost the option does not claim it.
func Capabilities() []string {
	return capabilitiesOf(proverOptions())
}

// capabilitiesOf is what a PLONK prover that proves with opts does.
func capabilitiesOf(opts []backend.ProverOption) []string {
	out := []string{CapabilityPlonk}
	if config, err := backend.NewProverConfig(opts...); err == nil && config.StatisticalZK {
		out = append(out, CapabilityStatisticalZK)
	}
	return out
}

// Prove makes a zero-knowledge proof, checks it against vk and the witness's public part, and
// returns it as a proof file's bytes. It is the one call of gnark's PLONK prover.
func Prove(ccs constraint.ConstraintSystem, pk plonk.ProvingKey, vk plonk.VerifyingKey, full witness.Witness) ([]byte, error) {
	proof, err := plonk.Prove(ccs, pk, full, proverOptions()...)
	if err != nil {
		return nil, fmt.Errorf("failed to prove: %v", err)
	}
	public, err := full.Public()
	if err != nil {
		return nil, err
	}
	if err := plonk.Verify(proof, vk, public); err != nil {
		return nil, fmt.Errorf("the fresh proof does not verify: %v", err)
	}
	return EncodeProof(proof)
}

// Verify checks the proof file at proofPath against the verifying key file at vkPath and the
// public inputs, and returns the kind of SRS the key was made from. A key from the unsafe
// test SRS is refused unless allowTestSRS is set: anyone can forge proofs for it.
//
// It says nothing about which circuit the key is for: a key over the Ignition SRS can be made
// for any circuit. The key has to come from a source the caller trusts, or be recomputed.
//
// An error about the key satisfies IsKeyError.
func Verify(vkPath, proofPath string, inputs fr.Vector, allowTestSRS bool) (string, error) {
	vk := new(plonk_bn254.VerifyingKey)
	if err := readHashed(vkPath, vkMagic, "", vk.ReadFrom); err != nil {
		return "", fmt.Errorf(KeyUnreadablePrefix+": %v", err)
	}
	kind, err := srs.Classify(&vk.Kzg)
	if err != nil {
		return "", fmt.Errorf(KeyRefusedPrefix+"is not acceptable: %v", err)
	}
	if kind == srs.KindUnsafeTest && !allowTestSRS {
		return kind, errors.New(KeyRefusedPrefix + "was made from the unsafe test SRS, for which anyone can forge proofs: " +
			"refused unless test keys are explicitly accepted")
	}
	if len(inputs) != int(vk.NbPublicVariables) {
		return kind, fmt.Errorf(KeyRefusedPrefix+"is for a circuit with %d public inputs, and %d were given", vk.NbPublicVariables, len(inputs))
	}
	data, err := os.ReadFile(proofPath)
	if err != nil {
		return kind, fmt.Errorf("failed to read the proof: %v", err)
	}
	proof, err := DecodeProof(data, len(vk.Qcp))
	if err != nil {
		return kind, err
	}
	return kind, plonk_bn254.Verify(proof, vk, inputs)
}

// EncodeProof is a proof file: the magic line, then gnark's encoding with compressed points.
func EncodeProof(proof plonk.Proof) ([]byte, error) {
	out := bytes.NewBufferString(proofMagic)
	if _, err := proof.WriteTo(out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// DecodeProof reads a proof file for a circuit with nbCommitments commitments (a verifying
// key's Qcp count). The file has to be exactly what EncodeProof writes for such a proof: its
// length and its two slice lengths are checked before gnark's decoder sees it, because that
// decoder allocates whatever a length field says; and it must encode back to the same bytes.
func DecodeProof(data []byte, nbCommitments int) (*plonk_bn254.Proof, error) {
	body, ok := bytes.CutPrefix(data, []byte(proofMagic))
	if !ok {
		return nil, errors.New("not a PLONK proof file")
	}
	// Eight commitments, the claimed values (linearized polynomial, l, r, o, s1, s2, one per
	// commitment gate), the opening at the shifted point and its value, the gate commitments.
	const point, scalar, length = bn254.SizeOfG1AffineCompressed, fr.Bytes, 4
	claimed := 6 + nbCommitments
	claimedAt := 8 * point
	commitmentsAt := claimedAt + length + claimed*scalar + point + scalar
	if len(body) != commitmentsAt+length+nbCommitments*point ||
		binary.BigEndian.Uint32(body[claimedAt:]) != uint32(claimed) ||
		binary.BigEndian.Uint32(body[commitmentsAt:]) != uint32(nbCommitments) {
		return nil, errors.New("the proof file does not have the shape of a proof for this verifying key")
	}
	proof := new(plonk_bn254.Proof)
	if _, err := proof.ReadFrom(bytes.NewReader(body)); err != nil {
		return nil, fmt.Errorf("the proof file does not decode: %v", err)
	}
	var again bytes.Buffer
	if _, err := proof.WriteTo(&again); err != nil {
		return nil, err
	}
	if !bytes.Equal(again.Bytes(), body) {
		return nil, errors.New("the proof file is not in canonical encoding")
	}
	return proof, nil
}

// writeHashed writes magic and then what write produces, and returns the file's SHA-256.
func writeHashed(path, magic string, write func(io.Writer) (int64, error)) (string, error) {
	f, err := os.Create(path)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	w := bufio.NewWriterSize(io.MultiWriter(f, h), 1<<22)
	if _, err = w.WriteString(magic); err == nil {
		if _, err = write(w); err == nil {
			err = w.Flush()
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// readHashed decodes a file that starts with magic. The whole file has to decode, and when
// want is not empty its SHA-256 has to be want.
func readHashed(path, magic, want string, read func(io.Reader) (int64, error)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	r := bufio.NewReaderSize(io.TeeReader(f, h), 1<<22)
	head := make([]byte, len(magic))
	if _, err := io.ReadFull(r, head); err != nil || string(head) != magic {
		return fmt.Errorf("%s is not a PLONK key file of the kind expected here", path)
	}
	if _, err := read(r); err != nil {
		return fmt.Errorf("read %s: %v", path, err)
	}
	if n, _ := io.Copy(io.Discard, r); n != 0 {
		return fmt.Errorf("%s has %d bytes after its content", path, n)
	}
	if got := hex.EncodeToString(h.Sum(nil)); want != "" && got != want {
		return fmt.Errorf("%s has SHA-256 %s, and the manifest says %s", path, got, want)
	}
	return nil
}
