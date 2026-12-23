package srs

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"os"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	"github.com/consensys/gnark-crypto/ecc/bn254/kzg"
)

// unsafeSeed is hashed to the secret of the test SRS. It is public on purpose: a test SRS
// whose secret one party chose could be mistaken for a setup, and this one cannot. Because the
// secret is fixed, every key made from the test SRS carries the same [tau]_2, which is how
// Classify knows a test key when it sees one.
const unsafeSeed = "pico-gnark UNSAFE test SRS: its secret is public, anyone can forge proofs under it"

func unsafeTau() *big.Int {
	h := sha256.Sum256([]byte(unsafeSeed))
	return new(big.Int).Mod(new(big.Int).SetBytes(h[:]), fr.Modulus())
}

func unsafeTauG2() (p bn254.G2Affine) {
	_, _, _, g2 := bn254.Generators()
	p.ScalarMultiplication(&g2, unsafeTau())
	return p
}

// UnsafeTest returns the test SRS for a domain of 2^domainLog2 points, in both forms. FOR
// TESTS ONLY: its secret is public.
func UnsafeTest(domainLog2 int) (canonical, lagrange *kzg.SRS, err error) {
	if domainLog2 < 1 || domainLog2 > 28 {
		return nil, nil, fmt.Errorf("domain_log2 %d is out of range", domainLog2)
	}
	n := uint64(1) << domainLog2
	tau := unsafeTau()
	if canonical, err = kzg.NewSRS(n+3, tau); err != nil {
		return nil, nil, err
	}
	if err := checkBlinding(canonical.Pk.G1, int(n)); err != nil {
		return nil, nil, err
	}
	// The Lagrange form from the secret: L_i(tau) are the inverse transform of tau's powers.
	var t fr.Element
	t.SetBigInt(tau)
	powers := make([]fr.Element, n)
	powers[0].SetOne()
	for i := 1; i < len(powers); i++ {
		powers[i].Mul(&powers[i-1], &t)
	}
	fft.NewDomain(n).FFTInverse(powers, fft.DIF)
	fft.BitReverse(powers)
	_, _, g1, _ := bn254.Generators()
	lagrange = &kzg.SRS{Pk: kzg.ProvingKey{G1: bn254.BatchScalarMultiplicationG1(&g1, powers)}, Vk: canonical.Vk}
	return canonical, lagrange, nil
}

// BuildUnsafeTest writes the test SRS for a domain of 2^domainLog2 points into dir. FOR TESTS
// ONLY: keys made from it are marked test-only, and a verifier refuses them unless told to
// accept test keys.
func BuildUnsafeTest(dir string, domainLog2 int) (*Info, error) {
	// Never over another SRS: later setups from the directory would silently make test keys.
	if info, err := ReadInfo(dir); err == nil && info.Kind != KindUnsafeTest {
		return nil, fmt.Errorf("%s holds the %s SRS: make the test SRS in another directory", dir, info.Kind)
	}
	canonical, lagrange, err := UnsafeTest(domainLog2)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	info, err := write(dir, KindUnsafeTest, "UNSAFE_TEST", domainLog2, canonical, lagrange)
	if err != nil {
		return nil, err
	}
	return info, writeInfo(dir, info)
}
