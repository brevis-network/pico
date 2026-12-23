// Package srs holds the KZG structured reference strings PLONK keys are made from: the one
// built from the AZTEC Ignition ceremony, and an unsafe one for tests.
//
// An SRS lives in a directory: the canonical form (the generator and the powers of a secret
// tau times it), the Lagrange form over the circuit's domain, and srs.json, which says which
// SRS the two files are. A setup reads the directory with Load, which refuses files that are
// not what srs.json says and an srs.json that claims an identity the files do not have.
//
// A verifying key carries [tau]_2, and Classify reads from it which SRS the key was made from.
// That is what lets a verifier refuse test keys: for the unsafe SRS, tau is public.
package srs

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/brevis-network/pico/gnark/utils"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	"github.com/consensys/gnark-crypto/ecc/bn254/kzg"
)

const (
	// KindIgnitionSealed is the SRS of the AZTEC Ignition ceremony: the first points of its
	// sealed transcript. See ignition.go for what is checked of it.
	KindIgnitionSealed = "ignition-sealed"
	// KindUnsafeTest is an SRS whose secret is public (unsafe.go). Anyone can forge proofs for
	// keys made from it.
	KindUnsafeTest = "unsafe-test"

	// InfoFile names the file of an SRS directory that identifies the other two.
	InfoFile = "srs.json"
)

// Info is srs.json.
type Info struct {
	utils.SRSIdentity
	CanonicalFile string `json:"canonical_file"`
	LagrangeFile  string `json:"lagrange_file"`
}

// Classify says which SRS a KZG verifying key belongs to, from the [tau]_2 it carries. A key
// over other generators, or whose precomputed pairing lines are not those of its G2 points, is
// refused: the pairing check runs on the lines, so they are what has to match.
func Classify(vk *kzg.VerifyingKey) (string, error) {
	_, _, g1, g2 := bn254.Generators()
	if !vk.G1.Equal(&g1) || !vk.G2[0].Equal(&g2) {
		return "", errors.New("the key's KZG part is not over the BN254 generators")
	}
	if vk.Lines[0] != bn254.PrecomputeLines(vk.G2[0]) || vk.Lines[1] != bn254.PrecomputeLines(vk.G2[1]) {
		return "", errors.New("the key's precomputed pairing lines are not those of its G2 points")
	}
	switch TauHex(vk.G2[1]) {
	case ignitionSealed.tauG2:
		return KindIgnitionSealed, nil
	case TauHex(unsafeTauG2()):
		return KindUnsafeTest, nil
	}
	return "", fmt.Errorf("the key was made from an SRS this build does not know ([tau]_2 = %v)", TauHex(vk.G2[1]))
}

// Load reads the SRS directory dir for a circuit whose domain has domainSize points, and returns
// the two forms with the identity a key set made from them records.
//
// It refuses: a kind it does not know; files whose SHA-256 is not the one srs.json gives; an
// srs.json that says Ignition without the pinned hashes and [tau]_2, or says unsafe-test for
// another secret than the public one; files whose content is not the SRS of that [tau]_2 and
// size (the generator, then the consecutive powers of tau times it, and their Lagrange form);
// an SRS whose tau is a root of unity of the domain's order; and a domain other than the
// circuit's.
func Load(dir string, domainSize uint64) (canonical, lagrange *kzg.SRS, id utils.SRSIdentity, err error) {
	info, err := ReadInfo(dir)
	if err != nil {
		return nil, nil, id, err
	}
	id = info.SRSIdentity
	if id.DomainLog2 < 1 || id.DomainLog2 > 28 {
		return nil, nil, id, fmt.Errorf("%s: domain_log2 %d is out of range", dir, id.DomainLog2)
	}
	if n := uint64(1) << id.DomainLog2; n != domainSize {
		return nil, nil, id, fmt.Errorf("the SRS in %s is for a domain of 2^%d and the circuit's is %d points: "+
			"it needs an SRS built for its own domain", dir, id.DomainLog2, domainSize)
	}
	if err := CheckClaim(id); err != nil {
		return nil, nil, id, fmt.Errorf("%s: srs.json: %v", dir, err)
	}

	canonical, lagrange = new(kzg.SRS), new(kzg.SRS)
	var wg sync.WaitGroup
	var errC, errL error
	wg.Add(2)
	go func() {
		defer wg.Done()
		errC = readHashed(filepath.Join(dir, info.CanonicalFile), id.CanonicalSha256, canonical)
	}()
	go func() {
		defer wg.Done()
		errL = readHashed(filepath.Join(dir, info.LagrangeFile), id.LagrangeSha256, lagrange)
	}()
	wg.Wait()
	if err := errors.Join(errC, errL); err != nil {
		return nil, nil, id, err
	}
	if err := checkPair(canonical, lagrange, id); err != nil {
		return nil, nil, id, fmt.Errorf("%s: %v", dir, err)
	}
	return canonical, lagrange, id, nil
}

// ReadInfo reads dir's srs.json.
func ReadInfo(dir string) (*Info, error) {
	path := filepath.Join(dir, InfoFile)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s is not an SRS directory: %v (make one with -cmd srsIgnition, or -cmd srsUnsafeTest for tests)", dir, err)
	}
	var info Info
	if err := json.Unmarshal(data, &info); err != nil {
		return nil, fmt.Errorf("parse %s: %v", path, err)
	}
	for _, name := range []string{info.CanonicalFile, info.LagrangeFile} {
		if name == "" || name != filepath.Base(name) {
			return nil, fmt.Errorf("%s names the file %q, which is not a plain file name", path, name)
		}
	}
	return &info, nil
}

// CheckClaim holds what an srs.json or a key set's manifest says of an SRS against what this
// build knows of the kind it names: for Ignition every pinned value, for the test SRS its
// public secret. It reads no file.
func CheckClaim(id utils.SRSIdentity) error {
	switch id.Kind {
	case KindIgnitionSealed:
		if id != IgnitionIdentity() {
			return fmt.Errorf("it says %s, but its hashes, [tau]_2 or domain are not the ones pinned for it", id.Kind)
		}
	case KindUnsafeTest:
		if id.TauG2 != TauHex(unsafeTauG2()) {
			return fmt.Errorf("it says %s, but its [tau]_2 is not that of the public test secret", id.Kind)
		}
	default:
		return fmt.Errorf("unknown SRS kind %q", id.Kind)
	}
	return nil
}

// checkPair holds the two decoded files against the identity: sizes, generators, [tau]_2, that
// the canonical points are the powers of that tau from the generator on, that tau is usable
// for the domain, and that the Lagrange form belongs to the canonical one.
func checkPair(canonical, lagrange *kzg.SRS, id utils.SRSIdentity) error {
	n := 1 << id.DomainLog2
	if len(canonical.Pk.G1) != n+3 || len(lagrange.Pk.G1) != n {
		return fmt.Errorf("the SRS files hold %d and %d points, not the %d and %d of a 2^%d domain",
			len(canonical.Pk.G1), len(lagrange.Pk.G1), n+3, n, id.DomainLog2)
	}
	kind, err := Classify(&canonical.Vk)
	if err != nil {
		return err
	}
	if kind != id.Kind || TauHex(canonical.Vk.G2[1]) != id.TauG2 {
		return fmt.Errorf("the canonical SRS file is a %s SRS, and srs.json says %s", kind, id.Kind)
	}
	if !canonical.Pk.G1[0].Equal(&canonical.Vk.G1) {
		return errors.New("the canonical SRS does not start at the generator")
	}
	// tau*G against [tau]_2: the file's points are tied to the secret the key will carry.
	if !sameRatio(canonical.Pk.G1[1], canonical.Pk.G1[0], canonical.Vk.G2[1]) {
		return errors.New("the canonical SRS's second point is not tau times the generator")
	}
	if !consecutivePowers(canonical.Pk.G1, canonical.Vk.G2[1]) {
		return errors.New("the canonical SRS's points are not the consecutive powers of tau times the generator")
	}
	if err := checkBlinding(canonical.Pk.G1, n); err != nil {
		return err
	}
	if lagrange.Vk.G1 != canonical.Vk.G1 || lagrange.Vk.G2 != canonical.Vk.G2 {
		return errors.New("the Lagrange SRS file carries another verifying key than the canonical one")
	}
	if !lagrangeMatches(canonical.Pk.G1[:n], lagrange.Pk.G1) {
		return errors.New("the Lagrange SRS file is not the Lagrange form of the canonical one")
	}
	return nil
}

// checkBlinding refuses an SRS whose tau satisfies tau^n = 1 for the domain size n. PLONK blinds
// its polynomials with multiples of X^n - 1, which vanish at such a tau, so every commitment
// would be the unblinded one. powers are the SRS's points from the generator on, already known
// to be consecutive powers, so the comparison of two of them decides it. For a tau chosen at
// random this has probability n over the group's order; the check removes that exception to
// "what a proof hides does not depend on the SRS".
func checkBlinding(powers []bn254.G1Affine, n int) error {
	if len(powers) <= n {
		return fmt.Errorf("the SRS has %d points, too few for a domain of %d", len(powers), n)
	}
	if powers[n].Equal(&powers[0]) {
		return fmt.Errorf("the SRS's tau is a root of unity of the domain's order %d: commitments under it would not be blinded", n)
	}
	return nil
}

// lagrangeMatches reports whether lagrange is the Lagrange form of canonical over the domain of
// their size: a random polynomial's coefficients under the one and its values under the other
// must commit to the same point.
func lagrangeMatches(canonical, lagrange []bn254.G1Affine) bool {
	n := len(canonical)
	p := randomPowers(n)
	want, err := kzg.Commit(p, kzg.ProvingKey{G1: canonical})
	if err != nil {
		return false
	}
	fft.NewDomain(uint64(n)).FFT(p, fft.DIF)
	fft.BitReverse(p)
	got, err := kzg.Commit(p, kzg.ProvingKey{G1: lagrange})
	return err == nil && got.Equal(&want)
}

// consecutivePowers reports whether g[i+1] = tau*g[i] for every i, tau being the secret whose
// G2 image is tauG2, by one random linear combination:
//
//	e(sum r_i g[i+1], g2) == e(sum r_i g[i], tauG2).
//
// The coefficients are drawn for this call and this length, and a failed sum is a failed
// check, so the answer never depends on what was checked before.
func consecutivePowers(g []bn254.G1Affine, tauG2 bn254.G2Affine) bool {
	if len(g) < 2 {
		return false
	}
	r := randomPowers(len(g) - 1)
	var lo, hi bn254.G1Affine
	var errLo error
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, errLo = lo.MultiExp(g[:len(g)-1], r, ecc.MultiExpConfig{})
	}()
	_, errHi := hi.MultiExp(g[1:], r, ecc.MultiExpConfig{})
	<-done
	if errLo != nil || errHi != nil || lo.IsInfinity() {
		return false
	}
	return sameRatio(hi, lo, tauG2)
}

// sameRatio reports whether a = t*b for the t whose G2 image is t2: e(a, g2) == e(b, t2).
func sameRatio(a, b bn254.G1Affine, t2 bn254.G2Affine) bool {
	_, _, _, g2 := bn254.Generators()
	var na bn254.G1Affine
	na.Neg(&a)
	ok, err := bn254.PairingCheck([]bn254.G1Affine{na, b}, []bn254.G2Affine{g2, t2})
	return err == nil && ok
}

// randomPowers is the first n powers of one random element. As the coefficients of a linear
// combination that is enough: a combination of n fixed terms that are not all zero vanishes at
// a random point with probability at most n over the field's size.
func randomPowers(n int) []fr.Element {
	v := make([]fr.Element, n)
	var a fr.Element
	if _, err := a.SetRandom(); err != nil {
		panic(fmt.Sprintf("the system's random source failed: %v", err))
	}
	v[0] = a
	for i := 1; i < n; i++ {
		v[i].Mul(&v[i-1], &a)
	}
	return v
}

// TauHex is a G2 point as x.c0, x.c1, y.c0, y.c1, the order the ceremony's manifest and
// srs.json give [tau]_2 in.
func TauHex(p bn254.G2Affine) (out [4]string) {
	for i, c := range []fp.Element{p.X.A0, p.X.A1, p.Y.A0, p.Y.A1} {
		b := c.Bytes()
		out[i] = "0x" + hex.EncodeToString(b[:])
	}
	return out
}

// write stores the two forms in dir under names that say what they are, and srs.json last, so
// that a directory with an srs.json is a finished one.
func write(dir, kind, suffix string, domainLog2 int, canonical, lagrange *kzg.SRS) (*Info, error) {
	n := 1 << domainLog2
	info := &Info{
		SRSIdentity: utils.SRSIdentity{
			Kind:       kind,
			DomainLog2: domainLog2,
			TauG2:      TauHex(canonical.Vk.G2[1]),
		},
		CanonicalFile: fmt.Sprintf("kzg_srs_canonical_%d_bn254_%s", n+3, suffix),
		LagrangeFile:  fmt.Sprintf("kzg_srs_lagrange_%d_bn254_%s", n, suffix),
	}
	var wg sync.WaitGroup
	var errC, errL error
	wg.Add(2)
	go func() {
		defer wg.Done()
		info.CanonicalSha256, errC = writeHashed(filepath.Join(dir, info.CanonicalFile), canonical)
	}()
	go func() {
		defer wg.Done()
		info.LagrangeSha256, errL = writeHashed(filepath.Join(dir, info.LagrangeFile), lagrange)
	}()
	wg.Wait()
	if err := errors.Join(errC, errL); err != nil {
		return nil, err
	}
	return info, nil
}

func writeInfo(dir string, info *Info) error {
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, InfoFile), append(data, '\n'), 0o644)
}

// writeHashed writes an SRS in gnark-crypto's encoding (compressed points, then the verifying
// key) and returns the SHA-256 of what it wrote.
func writeHashed(path string, s *kzg.SRS) (string, error) {
	f, err := os.Create(path)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	w := bufio.NewWriterSize(io.MultiWriter(f, h), 1<<22)
	if _, err = s.WriteTo(w); err == nil {
		err = w.Flush()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("write %s: %v", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// readHashed decodes an SRS file, with subgroup checks, and refuses one whose SHA-256 is not
// want. The hash is taken over the bytes as they are decoded, and the whole file must decode.
func readHashed(path, want string, s *kzg.SRS) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	r := bufio.NewReaderSize(io.TeeReader(f, h), 1<<22)
	if _, err := s.ReadFrom(r); err != nil {
		return fmt.Errorf("read %s: %v", path, err)
	}
	if n, _ := io.Copy(io.Discard, r); n != 0 {
		return fmt.Errorf("%s has %d bytes after the SRS", path, n)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("%s has SHA-256 %s, and srs.json says %s", path, got, want)
	}
	return nil
}

// parallel runs work over [0, n) in chunks, one per processor Go may use.
func parallel(n int, work func(start, end int)) {
	tasks := runtime.GOMAXPROCS(0)
	if tasks > n {
		tasks = n
	}
	if tasks <= 1 {
		work(0, n)
		return
	}
	var wg sync.WaitGroup
	for t := 0; t < tasks; t++ {
		start, end := t*n/tasks, (t+1)*n/tasks
		wg.Add(1)
		go func() {
			defer wg.Done()
			work(start, end)
		}()
	}
	wg.Wait()
}
