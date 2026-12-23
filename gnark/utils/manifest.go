package utils

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime/debug"
)

// The proof systems a key set can be for. A manifest that names none is a Groth16 one: every
// manifest written before PLONK was added is.
const (
	SystemGroth16 = "groth16"
	SystemPlonk   = "plonk"
)

// Manifest records what a setup was made from and what it wrote. `prove` reads it to
// refuse a witness for another circuit before it loads gigabytes of keys, and a published key
// set is checked against it: the same wrap_constraints.json gives the same circuit_sha256, the
// file hashes say which pk, vk and verifier contract that setup produced, and vk_root says which
// whitelist they accept. A PLONK key set also names its proof system and the SRS it was made
// from, so keys are never used under another system or with another SRS.
type Manifest struct {
	// SHA-256 of the wrap_constraints.json the circuit was compiled from.
	CircuitSha256 string `json:"circuit_sha256"`
	// Constraints: R1CS for Groth16, where a key for more than 2^23 needs the 2^24 FFT domain;
	// sparse R1CS for PLONK, whose domain is the next power of two above constraints plus public
	// inputs.
	NbConstraints int `json:"nb_constraints"`
	// Public inputs, not counting the constant wire: vkey_hash and committed_values_digest.
	NbPublicInputs int `json:"nb_public_inputs"`
	// The gnark module the setup ran with, as the build recorded it.
	Gnark string `json:"gnark"`
	// SHA-256 of each file the setup wrote, by role: pk, vk, ccs and, for Groth16, solidity.
	Files map[string]string `json:"files"`
	// The whitelist root the circuit pins, as the eight canonical KoalaBear limbs of its
	// AssertVkRoot op: the root a deployment of these keys accepts. Absent for a circuit that
	// pins none, which only a setup with the unpinned override, or of a FRI circuit, writes.
	VkRoot []uint32 `json:"vk_root,omitempty"`
	// The proof system the keys are for; absent means Groth16.
	ProofSystem string `json:"proof_system,omitempty"`
	// The KZG SRS a PLONK key set was made from.
	SRS *SRSIdentity `json:"srs,omitempty"`
	// Set on keys anyone can forge proofs for: those made from the unsafe test SRS.
	TestOnly bool `json:"test_only,omitempty"`
}

// SRSIdentity says which KZG SRS a PLONK key set was made from: where it comes from, the G2
// image of its secret, which is what a verifying key carries of it, and the two files.
type SRSIdentity struct {
	// "ignition-sealed" or "unsafe-test" (package srs).
	Kind string `json:"kind"`
	// The Lagrange form has 2^DomainLog2 points and the canonical form three more.
	DomainLog2 int `json:"domain_log2"`
	// [tau]_2 as x.c0, x.c1, y.c0, y.c1, each 32 bytes of 0x-prefixed hex.
	TauG2 [4]string `json:"tau_g2"`
	// SHA-256 of the canonical and of the Lagrange SRS file.
	CanonicalSha256 string `json:"canonical_sha256"`
	LagrangeSha256  string `json:"lagrange_sha256"`
}

// System is the proof system the manifest's keys are for.
func (m *Manifest) System() string {
	if m.ProofSystem == "" {
		return SystemGroth16
	}
	return m.ProofSystem
}

// CheckSystem refuses keys set up for another proof system than the one asked for.
func (m *Manifest) CheckSystem(want string) error {
	if got := m.System(); got != want {
		return fmt.Errorf("the keys were set up for %s and cannot be used for %s", got, want)
	}
	return nil
}

// Sha256File hashes a file without reading it into memory: a proving key is gigabytes.
func Sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash %s: %v", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// GnarkVersion is the gnark module version this binary was built with, "unknown" when the build
// carries no module information.
func GnarkVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	for _, dep := range info.Deps {
		if dep.Path == "github.com/consensys/gnark" {
			return dep.Version
		}
	}
	return "unknown"
}

func WriteManifest(path string, m *Manifest) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func ReadManifest(path string) (*Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parse %s: %v", path, err)
	}
	if m.CircuitSha256 == "" {
		return nil, fmt.Errorf("%s names no circuit_sha256", path)
	}
	return &m, nil
}

// CheckCircuit refuses a constraints file other than the one the keys were set up for. A key
// set is bound to one circuit, and the wrap circuit bakes in the whitelist root, so a witness
// from a prover with another whitelist is exactly what this catches.
func (m *Manifest) CheckCircuit(constraintsPath string) error {
	got, err := Sha256File(constraintsPath)
	if err != nil {
		return err
	}
	if got != m.CircuitSha256 {
		return fmt.Errorf("the keys were set up for circuit %s, and %s is circuit %s: it needs a setup of its own",
			m.CircuitSha256, constraintsPath, got)
	}
	return nil
}
