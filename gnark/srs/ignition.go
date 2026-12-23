package srs

// The SRS of the AZTEC Ignition ceremony (BN254, 2019), read from the ceremony's public bucket.
//
// The transcript format is AZTEC's (Transcript_spec.md in AztecProtocol/ignition-verification).
// The checks follow Consensys' gnark-ignition-verifier (Apache-2.0), which validates whole
// contributions; this is a reader of its own for a prefix of one, written against the format.
//
// What BuildIgnition establishes, for the files it reads:
//
//   - each transcript is the pinned file (SHA-256) and is intact (its own BLAKE2b checksum);
//   - every point used is on the curve, and the G2 points are in their subgroup (of the last
//     transcript only the points the SRS takes are decoded; the rest are covered by its hash);
//   - the SRS's points are G, tau*G, tau^2*G, ... for one tau, from the generator on, where
//     [tau]_2 is the transcript's first G2 point (one random linear combination and a pairing);
//   - that [tau]_2 is the pinned one, which is also the ceremony manifest's crs.t2 and the
//     constant in AZTEC's verifier contracts. Since the powers of one tau from the generator on
//     are determined by [tau]_2, this fixes every point of the SRS;
//   - the two files written are the pinned ones (SHA-256).
//
// What it does not establish: that any of the ceremony's 176 contributors chose a random
// multiplier and destroyed it (the ceremony's assumption: one honest contributor is enough);
// who made each contribution (signatures are not checked); and anything about the
// contributions before the sealed one, which are not read.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/brevis-network/pico/gnark/utils"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/kzg"
	"golang.org/x/crypto/blake2b"
)

// A transcript file: a 28-byte header, its G1 points, two G2 points in the first file only,
// and a BLAKE2b-512 checksum of everything before it.
const (
	headerSize   = 28
	g1PointSize  = 2 * fp.Bytes
	g2PointSize  = 4 * fp.Bytes
	checksumSize = blake2b.Size
)

// ceremony names the transcripts an SRS is built from and pins what has to come out of them.
type ceremony struct {
	kind string
	// The directory the transcripts are fetched from, ending in a slash.
	baseURL string
	// The first transcripts of the contribution, in order, with their SHA-256.
	transcripts []pinnedFile
	// As every transcript's header states them.
	pointsPerTranscript, totalTranscripts, totalPoints int
	// The Lagrange form has 2^domainLog2 points; the SRS takes 2^domainLog2 + 2 points of the
	// contribution, behind the generator.
	domainLog2 int
	// [tau]_2, as TauHex gives it.
	tauG2 [4]string
	// SHA-256 of the two files written. Empty skips the comparison, for a ceremony made in a
	// test.
	canonicalSha256, lagrangeSha256 string
	// The end of the two files' names.
	suffix string
}

type pinnedFile struct{ name, sha256 string }

// ignitionSealed is the ceremony's sealed transcript: the contribution after the last
// participant's, and the one whose [tau]_2 the ceremony's manifest publishes as its CRS. It
// has 100,800,000 G1 points in 20 files; a 2^25 domain needs the first 33,554,434, which the
// first seven files hold.
var ignitionSealed = ceremony{
	kind:    KindIgnitionSealed,
	baseURL: "https://aztec-ignition.s3.amazonaws.com/MAIN%20IGNITION/sealed/",
	transcripts: []pinnedFile{
		{"transcript00.dat", "af247f77ebe9382c5ade03349737b651550a3548a78f49cddd27027f2b0df389"},
		{"transcript01.dat", "fe8919733b0ef279d31787f2c80e67a014dc50ad2790640157a7d411307784a3"},
		{"transcript02.dat", "0602f52fa0dd81a26cc5e1db5c068caf49118c30921238f41d8d16169041e15f"},
		{"transcript03.dat", "b02f5c2b6d6017f90f3389ba2796465a11f582b49bbc900e76583a64bc8b32a5"},
		{"transcript04.dat", "66c14ce89a64345f70ac06f11bd327ce9b7aa3a33a7f27c8f094ba8a54374032"},
		{"transcript05.dat", "587bda8a743a4c21ff39bfbf269ed6f670ad2001e2490f001dd4ac6244d717ad"},
		{"transcript06.dat", "08bddb87d7a0b063ff4e57e2a29d356398d2730fe33dddb54043c7e22015fe68"},
	},
	pointsPerTranscript: 5_040_000,
	totalTranscripts:    20,
	totalPoints:         100_800_000,
	domainLog2:          25,
	tauG2: [4]string{
		"0x0118c4d5b837bcc2bc89b5b398b5974e9f5944073b32078b7e231fec938883b0",
		"0x260e01b251f6f1c7e7ff4e580791dee8ea51d87a358e038b4efe30fac09383c1",
		"0x22febda3c0c0632a56475b4214e5615e11e6dd3f96e6cea2854a87d4dacc5e55",
		"0x04fc6369f7110fe3d25156c1bb9a72859cf2a04641f99ba4ee413c80da6a5fe4",
	},
	// As gnark-crypto v0.19.0 encodes the two forms.
	canonicalSha256: "d7987b0059fd0989ad12a96776aa41635d4100e310bf7f50cc472b6aa0cfdf55",
	lagrangeSha256:  "3146b40b60940a9fea9f545570ff6feb48b8695879a081032ac2324835ae35fd",
	suffix:          "ignition_sealed",
}

// IgnitionDomainLog2 is the one domain the Ignition SRS is built for: the wrap circuit's.
const IgnitionDomainLog2 = 25

// IgnitionIdentity is what an srs.json, and the manifest of keys made from it, say of the
// Ignition SRS: the pinned values.
func IgnitionIdentity() utils.SRSIdentity {
	c := &ignitionSealed
	return utils.SRSIdentity{
		Kind:            c.kind,
		DomainLog2:      c.domainLog2,
		TauG2:           c.tauG2,
		CanonicalSha256: c.canonicalSha256,
		LagrangeSha256:  c.lagrangeSha256,
	}
}

// toLagrangeG1 is the conversion the build checks the result of; a test replaces it.
var toLagrangeG1 = kzg.ToLagrangeG1

// transcriptSize is the length in bytes of transcript number index, as its header must give it.
func (c *ceremony) transcriptSize(index int) int {
	size := headerSize + c.pointsPerTranscript*g1PointSize + checksumSize
	if index == 0 {
		size += 2 * g2PointSize
	}
	return size
}

// BuildIgnition makes dir the Ignition SRS directory: it downloads the transcripts it needs
// into dir/transcripts (2.26 GB; a file already there with the pinned hash is not fetched
// again), checks them as the comment at the top of this file says, and writes the canonical
// and the Lagrange form with srs.json. A directory that already holds the SRS is checked and
// left as it is. logf receives progress lines.
func BuildIgnition(dir string, logf func(format string, args ...any)) (*Info, error) {
	return ignitionSealed.build(dir, logf)
}

func (c *ceremony) build(dir string, logf func(format string, args ...any)) (*Info, error) {
	n := 1 << c.domainLog2
	fromCeremony := n + 2
	files := (fromCeremony + c.pointsPerTranscript - 1) / c.pointsPerTranscript
	if files > len(c.transcripts) {
		return nil, fmt.Errorf("a 2^%d domain needs %d transcripts and %d are pinned", c.domainLog2, files, len(c.transcripts))
	}
	if info, err := ReadInfo(dir); err == nil {
		if info.Kind != c.kind {
			return nil, fmt.Errorf("%s holds the %s SRS: build the %s one in another directory", dir, info.Kind, c.kind)
		}
		if _, _, _, err := Load(dir, uint64(n)); err != nil {
			return nil, fmt.Errorf("%s holds an SRS that does not check; remove its srs.json to build it again: %v", dir, err)
		}
		logf("%s already holds the %s SRS", dir, c.kind)
		return info, nil
	}
	cache := filepath.Join(dir, "transcripts")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return nil, err
	}

	// The generator, then the contribution's points: the transcripts start at tau*G.
	_, _, g1, g2 := bn254.Generators()
	points := make([]bn254.G1Affine, fromCeremony+1)
	points[0] = g1
	var tau bn254.G2Affine
	for i, file := range c.transcripts[:files] {
		data, err := c.fetch(cache, file, c.transcriptSize(i), logf)
		if err != nil {
			return nil, err
		}
		g2Points, err := c.parse(i, data, points[1:])
		if err != nil {
			return nil, fmt.Errorf("%s: %v", file.name, err)
		}
		if i == 0 {
			tau = g2Points[0]
		}
	}
	if got := TauHex(tau); got != c.tauG2 {
		return nil, fmt.Errorf("the transcript's [tau]_2 is %v, not the pinned %v", got, c.tauG2)
	}
	start := time.Now()
	if !consecutivePowers(points, tau) {
		return nil, errors.New("the points read are not the consecutive powers of the transcript's tau from the generator on")
	}
	logf("%d points are the powers of one tau from the generator on (%.1f s)", len(points), time.Since(start).Seconds())
	if err := checkBlinding(points, n); err != nil {
		return nil, err
	}

	canonical := &kzg.SRS{Pk: kzg.ProvingKey{G1: points}}
	canonical.Vk.G1 = g1
	canonical.Vk.G2 = [2]bn254.G2Affine{g2, tau}
	canonical.Vk.Lines[0] = bn254.PrecomputeLines(canonical.Vk.G2[0])
	canonical.Vk.Lines[1] = bn254.PrecomputeLines(canonical.Vk.G2[1])

	start = time.Now()
	logf("converting %d points to the Lagrange form (minutes for a 2^25 domain)", n)
	lagrangePoints, err := toLagrangeG1(points[:n])
	if err != nil {
		return nil, err
	}
	if !lagrangeMatches(points[:n], lagrangePoints) {
		return nil, errors.New("the Lagrange form does not commit as the canonical form does")
	}
	logf("Lagrange form made and checked (%.1f s)", time.Since(start).Seconds())
	lagrange := &kzg.SRS{Pk: kzg.ProvingKey{G1: lagrangePoints}, Vk: canonical.Vk}

	info, err := write(dir, c.kind, c.suffix, c.domainLog2, canonical, lagrange)
	if err != nil {
		return nil, err
	}
	if c.canonicalSha256 != "" && (info.CanonicalSha256 != c.canonicalSha256 || info.LagrangeSha256 != c.lagrangeSha256) {
		return nil, fmt.Errorf("the SRS files written have SHA-256 %s and %s, not the pinned %s and %s; "+
			"they are left without an srs.json and cannot be used",
			info.CanonicalSha256, info.LagrangeSha256, c.canonicalSha256, c.lagrangeSha256)
	}
	if err := writeInfo(dir, info); err != nil {
		return nil, err
	}
	logf("wrote %s and %s in %s", info.CanonicalFile, info.LagrangeFile, dir)
	return info, nil
}

// fetch returns the pinned file's bytes: from cache when the file there has the pinned
// SHA-256, from the ceremony's bucket otherwise. Whatever is downloaded is refused unless it
// has that hash, and at most one byte past size, the transcript's known length, is read of it.
func (c *ceremony) fetch(cache string, file pinnedFile, size int, logf func(format string, args ...any)) ([]byte, error) {
	path := filepath.Join(cache, file.name)
	if data, err := os.ReadFile(path); err == nil {
		if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) == file.sha256 {
			logf("%s: in %s", file.name, cache)
			return data, nil
		}
		logf("%s: the copy in %s is not the pinned file, fetching it again", file.name, cache)
	}

	url := c.baseURL + file.name
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: %s", url, resp.Status)
	}
	// One byte past the known length, to tell a longer answer from the file.
	var data bytes.Buffer
	data.Grow(size + 1)
	if _, err := io.Copy(&data, io.LimitReader(resp.Body, int64(size)+1)); err != nil {
		return nil, fmt.Errorf("fetch %s: %v", url, err)
	}
	if data.Len() > size {
		return nil, fmt.Errorf("%s is longer than the %d bytes of this transcript: refused", url, size)
	}
	if sum := sha256.Sum256(data.Bytes()); hex.EncodeToString(sum[:]) != file.sha256 {
		return nil, fmt.Errorf("%s has SHA-256 %x, not the pinned %s: refused", url, sum, file.sha256)
	}
	// Kept only once it is known to be the pinned file, and moved into place whole, under a
	// name of its own until then: two builds in one directory do not share a partial file.
	part, err := os.CreateTemp(cache, file.name+".*.part")
	if err != nil {
		return nil, err
	}
	_, err = part.Write(data.Bytes())
	if err == nil {
		err = part.Chmod(0o644) // public data, like the SRS files
	}
	if cerr := part.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(part.Name(), path)
	}
	if err != nil {
		os.Remove(part.Name())
		return nil, err
	}
	logf("%s: fetched %d bytes in %.1f s", file.name, data.Len(), time.Since(start).Seconds())
	return data.Bytes(), nil
}

// parse checks transcript number index and decodes its G1 points into points, where
// points[i] is the contribution's point i; a transcript that reaches past points fills it to
// its end. It returns the transcript's G2 points, which only the first one has.
func (c *ceremony) parse(index int, data []byte, points []bn254.G1Affine) ([]bn254.G2Affine, error) {
	if len(data) < headerSize+checksumSize {
		return nil, errors.New("shorter than a transcript's header and checksum")
	}
	field := func(i int) int { return int(binary.BigEndian.Uint32(data[4*i:])) }
	number, total, totalG1, numG1, numG2, startFrom := field(0), field(1), field(2), field(4), field(5), field(6)
	wantG2 := 0
	if index == 0 {
		wantG2 = 2
	}
	if number != index || total != c.totalTranscripts || totalG1 != c.totalPoints ||
		numG1 != c.pointsPerTranscript || numG2 != wantG2 || startFrom != index*c.pointsPerTranscript {
		return nil, fmt.Errorf("its header (transcript %d of %d, %d points from %d, %d G2 points, %d points in all) "+
			"is not that of transcript %d of this ceremony", number, total, numG1, startFrom, numG2, totalG1, index)
	}
	body := headerSize + numG1*g1PointSize + numG2*g2PointSize
	if len(data) != body+checksumSize {
		return nil, fmt.Errorf("it is %d bytes long, and its header gives %d", len(data), body+checksumSize)
	}
	if sum := blake2b.Sum512(data[:body]); !bytes.Equal(sum[:], data[body:]) {
		return nil, errors.New("its BLAKE2b checksum does not match")
	}

	take := numG1
	if rest := len(points) - startFrom; rest < take {
		take = rest
	}
	if take <= 0 {
		return nil, errors.New("it starts past the points asked for")
	}
	g1Bytes := data[headerSize:]
	var bad atomic.Int64
	bad.Store(-1)
	parallel(take, func(start, end int) {
		for i := start; i < end; i++ {
			p := &points[startFrom+i]
			raw := g1Bytes[i*g1PointSize:]
			if decodeFp(&p.X, raw) != nil || decodeFp(&p.Y, raw[fp.Bytes:]) != nil || p.IsInfinity() || !p.IsOnCurve() {
				bad.Store(int64(i))
				return
			}
		}
	})
	if i := bad.Load(); i >= 0 {
		return nil, fmt.Errorf("its G1 point %d is not a point of the curve", i)
	}

	g2Points := make([]bn254.G2Affine, numG2)
	g2Bytes := data[headerSize+numG1*g1PointSize:]
	for i := range g2Points {
		p, raw := &g2Points[i], g2Bytes[i*g2PointSize:]
		for j, coordinate := range []*fp.Element{&p.X.A0, &p.X.A1, &p.Y.A0, &p.Y.A1} {
			if err := decodeFp(coordinate, raw[j*fp.Bytes:]); err != nil {
				return nil, fmt.Errorf("its G2 point %d: %v", i, err)
			}
		}
		if p.IsInfinity() || !p.IsInSubGroup() {
			return nil, fmt.Errorf("its G2 point %d is not in G2", i)
		}
	}
	return g2Points, nil
}

// decodeFp reads a base-field element as the transcripts write it: four 64-bit words, the
// least significant first, each word big-endian. A value at or above the modulus is refused.
func decodeFp(z *fp.Element, raw []byte) error {
	var bigEndian [fp.Bytes]byte
	for word := 0; word < 4; word++ {
		copy(bigEndian[(3-word)*8:], raw[word*8:word*8+8])
	}
	return z.SetBytesCanonical(bigEndian[:])
}
