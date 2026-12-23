package srs

import (
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	"github.com/consensys/gnark-crypto/ecc/bn254/kzg"
)

const testLog2 = 4

func mustRefuse(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted; expected a refusal naming %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("refused with %q, expected it to name %q", err, want)
	}
}

func unsafeDir(t *testing.T) (string, *Info) {
	t.Helper()
	dir := t.TempDir()
	info, err := BuildUnsafeTest(dir, testLog2)
	if err != nil {
		t.Fatal(err)
	}
	return dir, info
}

func rewriteInfo(t *testing.T, dir string, edit func(*Info)) {
	t.Helper()
	info, err := ReadInfo(dir)
	if err != nil {
		t.Fatal(err)
	}
	edit(info)
	if err := writeInfo(dir, info); err != nil {
		t.Fatal(err)
	}
}

func TestTheUnsafeSRSLoadsAndIsRecognised(t *testing.T) {
	dir, info := unsafeDir(t)
	if info.Kind != KindUnsafeTest || !strings.Contains(info.CanonicalFile, "UNSAFE_TEST") || !strings.Contains(info.LagrangeFile, "UNSAFE_TEST") {
		t.Fatalf("the test SRS does not say what it is: %+v", info)
	}
	canonical, lagrange, id, err := Load(dir, 1<<testLog2)
	if err != nil {
		t.Fatal(err)
	}
	if len(canonical.Pk.G1) != 1<<testLog2+3 || len(lagrange.Pk.G1) != 1<<testLog2 || id != info.SRSIdentity {
		t.Fatalf("loaded %d and %d points with identity %+v", len(canonical.Pk.G1), len(lagrange.Pk.G1), id)
	}
	kind, err := Classify(&canonical.Vk)
	if err != nil || kind != KindUnsafeTest {
		t.Fatalf("classified as %q, %v", kind, err)
	}
	// Built twice, it is the same SRS: the secret is fixed.
	other, again := unsafeDir(t)
	if again.SRSIdentity != info.SRSIdentity {
		t.Fatalf("two builds differ: %s: %+v, %s: %+v", dir, info, other, again)
	}
}

func TestLoadRefusesWhatSrsJsonDoesNotDescribe(t *testing.T) {
	t.Run("another domain", func(t *testing.T) {
		dir, _ := unsafeDir(t)
		_, _, _, err := Load(dir, 1<<(testLog2+1))
		mustRefuse(t, err, "its own domain")
	})
	t.Run("a changed file", func(t *testing.T) {
		dir, info := unsafeDir(t)
		path := filepath.Join(dir, info.LagrangeFile)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		// The last bytes are the verifying key's lines, which still decode.
		data[len(data)-1] ^= 1
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		_, _, _, err = Load(dir, 1<<testLog2)
		mustRefuse(t, err, "SHA-256")
	})
	t.Run("a test SRS relabelled as the ceremony's", func(t *testing.T) {
		dir, _ := unsafeDir(t)
		rewriteInfo(t, dir, func(info *Info) { info.Kind = KindIgnitionSealed })
		_, _, _, err := Load(dir, 1<<testLog2)
		mustRefuse(t, err, "pinned")
	})
	t.Run("the ceremony's identity over other files", func(t *testing.T) {
		dir, _ := unsafeDir(t)
		rewriteInfo(t, dir, func(info *Info) {
			c := &ignitionSealed
			info.Kind, info.DomainLog2, info.TauG2 = c.kind, c.domainLog2, c.tauG2
			info.CanonicalSha256, info.LagrangeSha256 = c.canonicalSha256, c.lagrangeSha256
		})
		_, _, _, err := Load(dir, 1<<IgnitionDomainLog2)
		mustRefuse(t, err, "SHA-256")
	})
	t.Run("another secret labelled as the test one", func(t *testing.T) {
		dir, _ := unsafeDir(t)
		rewriteInfo(t, dir, func(info *Info) { info.TauG2[0] = "0x" + strings.Repeat("00", 31) + "07" })
		_, _, _, err := Load(dir, 1<<testLog2)
		mustRefuse(t, err, "public test secret")
	})
	t.Run("an unknown kind", func(t *testing.T) {
		dir, _ := unsafeDir(t)
		rewriteInfo(t, dir, func(info *Info) { info.Kind = "my-own-setup" })
		_, _, _, err := Load(dir, 1<<testLog2)
		mustRefuse(t, err, "unknown SRS kind")
	})
	t.Run("a Lagrange file of another SRS", func(t *testing.T) {
		dir, info := unsafeDir(t)
		// Two points exchanged: still an SRS file, with its own hash, but not this SRS's
		// Lagrange form.
		_, lagrange, err := UnsafeTest(testLog2)
		if err != nil {
			t.Fatal(err)
		}
		lagrange.Pk.G1[0], lagrange.Pk.G1[1] = lagrange.Pk.G1[1], lagrange.Pk.G1[0]
		sum, err := writeHashed(filepath.Join(dir, info.LagrangeFile), lagrange)
		if err != nil {
			t.Fatal(err)
		}
		rewriteInfo(t, dir, func(info *Info) { info.LagrangeSha256 = sum })
		_, _, _, err = Load(dir, 1<<testLog2)
		mustRefuse(t, err, "not the Lagrange form")
	})
	t.Run("a file name that leaves the directory", func(t *testing.T) {
		dir, _ := unsafeDir(t)
		rewriteInfo(t, dir, func(info *Info) { info.CanonicalFile = "../" + info.CanonicalFile })
		_, _, _, err := Load(dir, 1<<testLog2)
		mustRefuse(t, err, "plain file name")
	})
	t.Run("no srs.json", func(t *testing.T) {
		_, _, _, err := Load(t.TempDir(), 1<<testLog2)
		mustRefuse(t, err, "not an SRS directory")
	})

	// From here on srs.json gives the files' own hashes: only what they hold is wrong.
	const n = 1 << testLog2
	loadEdited := func(t *testing.T, edit func(canonical, lagrange *kzg.SRS)) error {
		t.Helper()
		dir, info := unsafeDir(t)
		canonical, lagrange, err := UnsafeTest(testLog2)
		if err != nil {
			t.Fatal(err)
		}
		edit(canonical, lagrange)
		sumC, err := writeHashed(filepath.Join(dir, info.CanonicalFile), canonical)
		if err != nil {
			t.Fatal(err)
		}
		sumL, err := writeHashed(filepath.Join(dir, info.LagrangeFile), lagrange)
		if err != nil {
			t.Fatal(err)
		}
		rewriteInfo(t, dir, func(info *Info) { info.CanonicalSha256, info.LagrangeSha256 = sumC, sumL })
		_, _, _, err = Load(dir, n)
		return err
	}
	t.Run("the control: unedited files load", func(t *testing.T) {
		if err := loadEdited(t, func(*kzg.SRS, *kzg.SRS) {}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a canonical file one point short", func(t *testing.T) {
		err := loadEdited(t, func(c, _ *kzg.SRS) { c.Pk.G1 = c.Pk.G1[:n+2] })
		mustRefuse(t, err, "points, not the")
	})
	t.Run("a Lagrange file one point short", func(t *testing.T) {
		err := loadEdited(t, func(_, l *kzg.SRS) { l.Pk.G1 = l.Pk.G1[:n-1] })
		mustRefuse(t, err, "points, not the")
	})
	t.Run("a canonical file that does not start at the generator", func(t *testing.T) {
		err := loadEdited(t, func(c, _ *kzg.SRS) { c.Pk.G1[0] = c.Pk.G1[2] })
		mustRefuse(t, err, "does not start at the generator")
	})
	t.Run("a second point that is not tau times the generator", func(t *testing.T) {
		err := loadEdited(t, func(c, _ *kzg.SRS) { c.Pk.G1[1] = c.Pk.G1[2] })
		mustRefuse(t, err, "second point")
	})
	// Past the points the Lagrange form is made from, so only the powers check can see it.
	t.Run("a last point that is not the next power", func(t *testing.T) {
		err := loadEdited(t, func(c, _ *kzg.SRS) { c.Pk.G1[n+2] = c.Pk.G1[3] })
		mustRefuse(t, err, "consecutive powers")
	})
	t.Run("a Lagrange file with another verifying key", func(t *testing.T) {
		err := loadEdited(t, func(_, l *kzg.SRS) { l.Vk.G2[1].Double(&l.Vk.G2[1]) })
		mustRefuse(t, err, "another verifying key")
	})
}

// PLONK's blinding is a multiple of X^n - 1, which is zero at a tau with tau^n = 1: such an SRS
// is refused, and the test secret is not one for any domain.
func TestAnSRSWhoseTauCancelsTheBlindingIsRefused(t *testing.T) {
	const n = 1 << testLog2
	omega := fft.NewDomain(n).Generator
	degenerate, err := kzg.NewSRS(n+3, omega.BigInt(new(big.Int)))
	if err != nil {
		t.Fatal(err)
	}
	if !consecutivePowers(degenerate.Pk.G1, degenerate.Vk.G2[1]) {
		t.Fatal("the degenerate SRS is not even an SRS")
	}
	mustRefuse(t, checkBlinding(degenerate.Pk.G1, n), "root of unity")

	good, _, err := UnsafeTest(testLog2)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkBlinding(good.Pk.G1, n); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, checkBlinding(good.Pk.G1[:n], n), "too few")

	// tau^(2^k) for every domain UnsafeTest accepts.
	var power fr.Element
	power.SetBigInt(unsafeTau())
	for log2 := 1; log2 <= 28; log2++ {
		power.Square(&power)
		if power.IsOne() {
			t.Fatalf("the test secret is a root of unity of order 2^%d", log2)
		}
	}
}

// A directory that holds one SRS is never relabelled as the other: a later setup from it would
// make keys of the wrong kind.
func TestAnSRSIsNotBuiltOverOneOfAnotherKind(t *testing.T) {
	dir, _ := unsafeDir(t)
	_, err := BuildIgnition(dir, func(string, ...any) {})
	mustRefuse(t, err, "holds the unsafe-test SRS")

	// What a finished Ignition directory looks like to the builder: its srs.json.
	ignition := t.TempDir()
	if err := writeInfo(ignition, &Info{SRSIdentity: IgnitionIdentity(), CanonicalFile: "c", LagrangeFile: "l"}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(ignition, InfoFile))
	if err != nil {
		t.Fatal(err)
	}
	_, err = BuildUnsafeTest(ignition, testLog2)
	mustRefuse(t, err, "holds the ignition-sealed SRS")
	after, err := os.ReadDir(ignition)
	if err != nil {
		t.Fatal(err)
	}
	now, err := os.ReadFile(filepath.Join(ignition, InfoFile))
	if err != nil || string(now) != string(before) || len(after) != 1 {
		t.Fatalf("the refused build changed the directory: %d entries, %v", len(after), err)
	}
}

// pinnedIgnitionTau is the ceremony's [tau]_2 as a point.
func pinnedIgnitionTau(t *testing.T) (p bn254.G2Affine) {
	t.Helper()
	for i, dst := range []*fp.Element{&p.X.A0, &p.X.A1, &p.Y.A0, &p.Y.A1} {
		v, ok := new(big.Int).SetString(ignitionSealed.tauG2[i], 0)
		if !ok {
			t.Fatalf("pinned coordinate %q", ignitionSealed.tauG2[i])
		}
		dst.SetBigInt(v)
	}
	return p
}

func TestThePinnedIgnitionTauIsAPointOfG2(t *testing.T) {
	p := pinnedIgnitionTau(t)
	if p.IsInfinity() || !p.IsInSubGroup() {
		t.Fatal("the pinned [tau]_2 is not in G2")
	}
	if TauHex(p) != ignitionSealed.tauG2 {
		t.Fatal("the pinned [tau]_2 is not in the spelling TauHex gives")
	}
}

func TestClassifyTellsTheSRSFromTheKey(t *testing.T) {
	vkFor := func(tau bn254.G2Affine) *kzg.VerifyingKey {
		_, _, g1, g2 := bn254.Generators()
		vk := &kzg.VerifyingKey{G1: g1, G2: [2]bn254.G2Affine{g2, tau}}
		vk.Lines[0], vk.Lines[1] = bn254.PrecomputeLines(vk.G2[0]), bn254.PrecomputeLines(vk.G2[1])
		return vk
	}
	if kind, err := Classify(vkFor(pinnedIgnitionTau(t))); err != nil || kind != KindIgnitionSealed {
		t.Fatalf("the ceremony's [tau]_2 classified as %q, %v", kind, err)
	}
	if kind, err := Classify(vkFor(unsafeTauG2())); err != nil || kind != KindUnsafeTest {
		t.Fatalf("the test [tau]_2 classified as %q, %v", kind, err)
	}

	// A secret of one's own: neither.
	other, err := kzg.NewSRS(8, big.NewInt(12345))
	if err != nil {
		t.Fatal(err)
	}
	_, err = Classify(&other.Vk)
	mustRefuse(t, err, "does not know")

	// The ceremony's G2 point over the lines of another secret: the lines are what verifies.
	mixed := vkFor(pinnedIgnitionTau(t))
	mixed.Lines[1] = other.Vk.Lines[1]
	_, err = Classify(mixed)
	mustRefuse(t, err, "pairing lines")

	// Another G1 base.
	shifted := vkFor(unsafeTauG2())
	shifted.G1.Double(&shifted.G1)
	_, err = Classify(shifted)
	mustRefuse(t, err, "generators")
}

// The powers check draws its coefficients for each call, so what it answers for one length
// does not depend on the lengths checked before. (A check that keeps one random vector for the
// first length it sees accepts every later vector of another length.)
func TestThePowersCheckIsTakenAfreshForEveryLength(t *testing.T) {
	powers := func(n int) ([]bn254.G1Affine, bn254.G2Affine) {
		s, err := kzg.NewSRS(uint64(n), big.NewInt(987654321))
		if err != nil {
			t.Fatal(err)
		}
		return s.Pk.G1, s.Vk.G2[1]
	}
	for _, n := range []int{9, 5, 17, 5} {
		g, tau := powers(n)
		if !consecutivePowers(g, tau) {
			t.Fatalf("%d powers of one secret are refused", n)
		}
		g[n/2], g[n/2+1] = g[n/2+1], g[n/2]
		if consecutivePowers(g, tau) {
			t.Fatalf("%d points with two exchanged are accepted", n)
		}
		g[n/2], g[n/2+1] = g[n/2+1], g[n/2]
		var two fr.Element
		two.SetUint64(2)
		var otherTau bn254.G2Affine
		otherTau.ScalarMultiplication(&tau, two.BigInt(new(big.Int)))
		if consecutivePowers(g, otherTau) {
			t.Fatalf("%d powers are accepted under another secret's G2 image", n)
		}
	}
	if consecutivePowers(nil, unsafeTauG2()) {
		t.Fatal("no points are accepted as powers")
	}
}

func TestSrsJsonIsWhatLoadReads(t *testing.T) {
	dir, info := unsafeDir(t)
	data, err := os.ReadFile(filepath.Join(dir, InfoFile))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"kind", "domain_log2", "tau_g2", "canonical_sha256", "lagrange_sha256", "canonical_file", "lagrange_file"} {
		if _, ok := fields[name]; !ok {
			t.Fatalf("srs.json has no %s: %s", name, data)
		}
	}
	if fields["kind"] != info.Kind {
		t.Fatalf("srs.json says %v", fields["kind"])
	}
}
