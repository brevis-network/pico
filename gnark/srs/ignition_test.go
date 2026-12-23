package srs

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	"golang.org/x/crypto/blake2b"
)

// A small ceremony in the transcript format: three files of eight points for the test SRS's
// secret, so that what the reader builds from it must be the test SRS, byte for byte.
const (
	testPointsPerTranscript = 8
	testTranscripts         = 3
)

func encodeFp(z fp.Element) []byte {
	bigEndian := z.Bytes()
	out := make([]byte, fp.Bytes)
	for word := 0; word < 4; word++ {
		copy(out[word*8:], bigEndian[(3-word)*8:(3-word)*8+8])
	}
	return out
}

// transcript encodes file number index of a contribution whose points are g1, with g2 in the
// first file, and a correct checksum.
func transcript(index int, g1 []bn254.G1Affine, g2 []bn254.G2Affine) []byte {
	header := make([]byte, headerSize)
	numG2 := 0
	if index == 0 {
		numG2 = len(g2)
	}
	for i, v := range []int{index, testTranscripts, testTranscripts * testPointsPerTranscript, 1, testPointsPerTranscript, numG2, index * testPointsPerTranscript} {
		binary.BigEndian.PutUint32(header[4*i:], uint32(v))
	}
	data := header
	for _, p := range g1[index*testPointsPerTranscript : (index+1)*testPointsPerTranscript] {
		data = append(append(data, encodeFp(p.X)...), encodeFp(p.Y)...)
	}
	if index == 0 {
		for _, p := range g2 {
			for _, c := range []fp.Element{p.X.A0, p.X.A1, p.Y.A0, p.Y.A1} {
				data = append(data, encodeFp(c)...)
			}
		}
	}
	return seal(data)
}

// seal appends the checksum of data.
func seal(data []byte) []byte {
	sum := blake2b.Sum512(data)
	return append(data, sum[:]...)
}

// reseal recomputes the checksum of a transcript whose body was edited.
func reseal(file []byte) []byte {
	return seal(file[:len(file)-checksumSize])
}

// contribution is the points tau*G, tau^2*G, ... and [tau]_2 with a second G2 point.
func contribution(tau *big.Int) ([]bn254.G1Affine, []bn254.G2Affine) {
	_, _, g1, g2 := bn254.Generators()
	var t, power fr.Element
	t.SetBigInt(tau)
	power.SetOne()
	scalars := make([]fr.Element, testTranscripts*testPointsPerTranscript)
	for i := range scalars {
		power.Mul(&power, &t)
		scalars[i] = power
	}
	var tauG2, other bn254.G2Affine
	tauG2.ScalarMultiplication(&g2, tau)
	other.ScalarMultiplication(&g2, big.NewInt(99))
	return bn254.BatchScalarMultiplicationG1(&g1, scalars), []bn254.G2Affine{tauG2, other}
}

// served is a ceremony whose files a local server hands out, with the pins that match them.
type served struct {
	ceremony
	files    map[string][]byte
	requests atomic.Int64
}

// serve starts a server for the files of the test secret's contribution, after edit has had
// its way with them, and pins whatever is served.
func serve(t *testing.T, edit func(files map[string][]byte)) *served {
	t.Helper()
	g1, g2 := contribution(unsafeTau())
	s := &served{files: map[string][]byte{}}
	for i := 0; i < testTranscripts; i++ {
		s.files[fmt.Sprintf("transcript%02d.dat", i)] = transcript(i, g1, g2)
	}
	if edit != nil {
		edit(s.files)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.requests.Add(1)
		data, ok := s.files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(data)
	}))
	t.Cleanup(server.Close)
	s.ceremony = ceremony{
		kind:                KindUnsafeTest,
		baseURL:             server.URL + "/",
		pointsPerTranscript: testPointsPerTranscript,
		totalTranscripts:    testTranscripts,
		totalPoints:         testTranscripts * testPointsPerTranscript,
		domainLog2:          3, // ten points of the contribution: the first two files
		tauG2:               TauHex(unsafeTauG2()),
		suffix:              "UNSAFE_TEST",
	}
	for i := 0; i < 2; i++ {
		name := fmt.Sprintf("transcript%02d.dat", i)
		sum := sha256.Sum256(s.files[name])
		s.transcripts = append(s.transcripts, pinnedFile{name, hex.EncodeToString(sum[:])})
	}
	return s
}

func quiet(string, ...any) {}

func TestTheReaderBuildsTheSRSOfTheTranscripts(t *testing.T) {
	s := serve(t, nil)
	dir := t.TempDir()
	info, err := s.build(dir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.requests.Load(); got != 2 {
		t.Fatalf("%d requests for the two transcripts a 2^3 domain needs", got)
	}
	// Only whole, pinned files are kept: no partial file is left behind.
	kept, err := os.ReadDir(filepath.Join(dir, "transcripts"))
	if err != nil || len(kept) != 2 || kept[0].Name() != "transcript00.dat" || kept[1].Name() != "transcript01.dat" {
		t.Fatalf("kept transcripts: %v, %v", kept, err)
	}

	// The same SRS as the one made from the secret directly, down to the files' bytes.
	direct, err := BuildUnsafeTest(t.TempDir(), 3)
	if err != nil {
		t.Fatal(err)
	}
	if info.SRSIdentity != direct.SRSIdentity {
		t.Fatalf("from the transcripts: %+v\nfrom the secret:      %+v", info.SRSIdentity, direct.SRSIdentity)
	}
	if _, _, _, err := Load(dir, 8); err != nil {
		t.Fatal(err)
	}

	// A finished directory is checked and left alone; without its srs.json it is rebuilt from
	// the transcripts it kept.
	if _, err := s.build(dir, quiet); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, InfoFile)); err != nil {
		t.Fatal(err)
	}
	again, err := s.build(dir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.requests.Load(); got != 2 || again.SRSIdentity != info.SRSIdentity {
		t.Fatalf("%d requests after two more builds, identity %+v", got, again.SRSIdentity)
	}

	// A kept transcript that is not the pinned file is fetched again.
	if err := os.WriteFile(filepath.Join(dir, "transcripts", "transcript01.dat"), []byte("not it"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, InfoFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.build(dir, quiet); err != nil {
		t.Fatal(err)
	}
	if got := s.requests.Load(); got != 3 {
		t.Fatalf("%d requests after a kept transcript was replaced", got)
	}
}

func TestTheReaderRefuses(t *testing.T) {
	const first = "transcript00.dat"
	g1Offset := func(i int) int { return headerSize + i*g1PointSize }
	cases := []struct {
		name string
		// edit changes the served files before they are pinned; after changes the ceremony or
		// what is served once the pins are taken.
		edit  func(files map[string][]byte)
		after func(s *served)
		want  string
	}{
		{
			name: "a download that is not the pinned file",
			after: func(s *served) {
				changed := append([]byte(nil), s.files[first]...)
				changed[g1Offset(3)] ^= 1
				s.files[first] = reseal(changed)
			},
			want: "not the pinned",
		},
		{
			name: "a transcript whose checksum does not match",
			edit: func(files map[string][]byte) { files[first][len(files[first])-1] ^= 1 },
			want: "BLAKE2b",
		},
		{
			name: "two points exchanged",
			edit: func(files map[string][]byte) {
				f := files[first]
				a, b := append([]byte(nil), f[g1Offset(2):g1Offset(3)]...), append([]byte(nil), f[g1Offset(3):g1Offset(4)]...)
				copy(f[g1Offset(2):], b)
				copy(f[g1Offset(3):], a)
				files[first] = reseal(f)
			},
			want: "not the consecutive powers",
		},
		{
			name: "a contribution that does not start at tau times the generator",
			edit: func(files map[string][]byte) {
				// The same secret's powers from tau^2 on: consecutive, but not from the generator.
				g1, g2 := contribution(unsafeTau())
				shifted := append(g1[1:], g1[0])
				for i := 0; i < testTranscripts; i++ {
					files[fmt.Sprintf("transcript%02d.dat", i)] = transcript(i, shifted, g2)
				}
			},
			want: "not the consecutive powers",
		},
		{
			name: "another secret than the pinned one",
			edit: func(files map[string][]byte) {
				g1, g2 := contribution(big.NewInt(424242))
				for i := 0; i < testTranscripts; i++ {
					files[fmt.Sprintf("transcript%02d.dat", i)] = transcript(i, g1, g2)
				}
			},
			want: "not the pinned",
		},
		{
			name: "a point off the curve",
			edit: func(files map[string][]byte) {
				f := files[first]
				f[g1Offset(5)+fp.Bytes] ^= 1 // the least significant word of y
				files[first] = reseal(f)
			},
			want: "not a point of the curve",
		},
		{
			name: "the point at infinity among the G1 points",
			edit: func(files map[string][]byte) {
				f := files[first]
				for i := 0; i < g1PointSize; i++ {
					f[g1Offset(4)+i] = 0
				}
				files[first] = reseal(f)
			},
			want: "not a point of the curve",
		},
		{
			name: "a G2 point of the curve outside the subgroup",
			edit: func(files map[string][]byte) {
				// Mapped to the curve without clearing the cofactor. It takes the place of the
				// second G2 point, which nothing else reads.
				var u bn254.E2
				u.A0.SetUint64(5)
				stray := bn254.MapToCurve2(&u)
				if !stray.IsOnCurve() || stray.IsInSubGroup() {
					panic("the test's stray point is not what it should be")
				}
				g1, g2 := contribution(unsafeTau())
				files[first] = transcript(0, g1, []bn254.G2Affine{g2[0], stray})
			},
			want: "is not in G2",
		},
		{
			name: "a download longer than a transcript of this ceremony",
			after: func(s *served) {
				s.files[first] = append(append([]byte(nil), s.files[first]...), make([]byte, 1<<20)...)
			},
			want: "longer than",
		},
		{
			name: "a secret that is a root of unity of the domain's order",
			edit: func(files map[string][]byte) {
				omega := fft.NewDomain(8).Generator
				g1, g2 := contribution(omega.BigInt(new(big.Int)))
				for i := 0; i < testTranscripts; i++ {
					files[fmt.Sprintf("transcript%02d.dat", i)] = transcript(i, g1, g2)
				}
			},
			after: func(s *served) {
				omega := fft.NewDomain(8).Generator
				_, g2 := contribution(omega.BigInt(new(big.Int)))
				s.tauG2 = TauHex(g2[0])
			},
			want: "root of unity",
		},
		{
			name: "a coordinate at or above the field's modulus",
			edit: func(files map[string][]byte) {
				f := files[first]
				for i := 0; i < fp.Bytes; i++ {
					f[g1Offset(1)+i] = 0xff
				}
				files[first] = reseal(f)
			},
			want: "not a point of the curve",
		},
		{
			name: "the second transcript in the first one's place",
			edit: func(files map[string][]byte) { files[first] = files["transcript01.dat"] },
			want: "header",
		},
		{
			name: "a transcript cut short",
			edit: func(files map[string][]byte) { files[first] = files[first][:len(files[first])-g1PointSize] },
			want: "bytes long",
		},
		{
			name:  "a file the bucket does not have",
			after: func(s *served) { delete(s.files, "transcript01.dat") },
			want:  "404",
		},
		{
			name: "files written that are not the pinned ones",
			after: func(s *served) {
				s.canonicalSha256, s.lagrangeSha256 = strings.Repeat("0", 64), strings.Repeat("0", 64)
			},
			want: "cannot be used",
		},
		{
			name:  "a domain the pinned transcripts do not cover",
			after: func(s *served) { s.domainLog2 = 5 },
			want:  "transcripts",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := serve(t, c.edit)
			if c.after != nil {
				c.after(s)
			}
			dir := t.TempDir()
			_, err := s.build(dir, quiet)
			mustRefuse(t, err, c.want)
			if _, err := os.Stat(filepath.Join(dir, InfoFile)); err == nil {
				t.Fatal("a refused build left an srs.json")
			}
		})
	}
}

// The build does not take the Lagrange form on trust from the conversion that made it.
func TestTheBuildChecksTheLagrangeFormItMade(t *testing.T) {
	s := serve(t, nil)
	convert := toLagrangeG1
	t.Cleanup(func() { toLagrangeG1 = convert })
	toLagrangeG1 = func(powers []bn254.G1Affine) ([]bn254.G1Affine, error) {
		out, err := convert(powers)
		if err == nil {
			out[0], out[1] = out[1], out[0]
		}
		return out, err
	}
	dir := t.TempDir()
	_, err := s.build(dir, quiet)
	mustRefuse(t, err, "does not commit as the canonical form")
	if _, err := os.Stat(filepath.Join(dir, InfoFile)); err == nil {
		t.Fatal("a refused build left an srs.json")
	}
}

func TestThePinnedCeremonyIsWhatA25BitDomainNeeds(t *testing.T) {
	c := &ignitionSealed
	need := 1<<c.domainLog2 + 2
	if got := len(c.transcripts) * c.pointsPerTranscript; got < need || got-c.pointsPerTranscript >= need {
		t.Fatalf("%d pinned transcripts hold %d points; the domain needs %d", len(c.transcripts), got, need)
	}
	if c.domainLog2 != IgnitionDomainLog2 {
		t.Fatalf("domain 2^%d", c.domainLog2)
	}
	// The lengths the download is held to are the ceremony's: 322,560,348 bytes for the first
	// transcript and 322,560,092 for the others.
	if c.transcriptSize(0) != 322_560_348 || c.transcriptSize(1) != 322_560_092 {
		t.Fatalf("transcript sizes %d and %d", c.transcriptSize(0), c.transcriptSize(1))
	}
	for _, f := range c.transcripts {
		if b, err := hex.DecodeString(f.sha256); err != nil || len(b) != sha256.Size {
			t.Fatalf("%s is pinned to %q", f.name, f.sha256)
		}
	}
}
