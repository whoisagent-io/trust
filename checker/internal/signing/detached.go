package signing

import (
	"encoding/hex"
	"fmt"
	"slices"
)

// This file is what a caller needs to check a signature that is not a JWS: the proof of possession that comes
// with a public key an agent registers. It goes through the same code a record's signature does, so
// the two cannot disagree about a key's size, its encoding or the context an ML-DSA-65 signature is made with.

// Fingerprint returns the fingerprint of a public key as the key set writes it: `sha256:` and the lowercase
// hex of the SHA-256 of the key's bytes. An agent's signing key is named by it (its thumbprint).
func Fingerprint(publicKey []byte) string {
	return fingerprintOf(publicKey)
}

// DecodeBase64URL decodes text that is base64url without padding, as every encoded value of this package is. A
// line break, which the standard decoder would skip, and trailing bits that are not zero, which it would drop,
// are refused, so that one value has one spelling.
func DecodeBase64URL(text string) ([]byte, error) {
	return decodeSegment(text)
}

// EncodeBase64URL encodes bytes as DecodeBase64URL reads them.
func EncodeBase64URL(data []byte) string {
	return encodeSegment(data)
}

// ParsePublicKey decodes the public key of an algorithm from its base64url text and checks it: the algorithm
// must be one of version 1, the key must be exactly its length (32 bytes for Ed25519, 1952 for ML-DSA-65), an
// ML-DSA-65 key must also be a key of the scheme, and neither key may be one of the keys a signature can be made
// under without a private key (refuseWeakEd25519Key, refuseWeakMLDSA65Key). The error says what was wrong with the
// key, never the key.
func ParsePublicKey(algorithm Algorithm, encoded string) ([]byte, error) {
	entry, err := entryOf(algorithm, encoded)
	if err != nil {
		return nil, err
	}
	publicKey, err := entry.publicKeyBytes()
	if err != nil {
		return nil, err
	}
	switch algorithm {
	case AlgorithmEd25519:
		err = refuseWeakEd25519Key(publicKey)
	case AlgorithmMLDSA65:
		err = refuseWeakMLDSA65Key(publicKey)
	}
	if err != nil {
		return nil, err
	}
	return publicKey, nil
}

// VerifyDetached checks that signature is the signature of message under publicKey, for the algorithm. An
// Ed25519 signature is over the message as it is, and an ML-DSA-65 signature is over it with an empty context
// (RFC 9964, as in a record's signature). It returns ErrBadSignature when the signature does not verify, and
// ErrInvalidKeySet when the key is not one of the algorithm or is one ParsePublicKey refuses.
func VerifyDetached(algorithm Algorithm, publicKey, message, signature []byte) error {
	entry, err := entryOf(algorithm, encodeSegment(publicKey))
	if err != nil {
		return err
	}
	switch {
	case algorithm == AlgorithmEd25519 && len(publicKey) == ed25519PublicKeyLength:
		err = refuseWeakEd25519Key(publicKey)
	case algorithm == AlgorithmMLDSA65 && len(publicKey) == mldsa65PublicKeyLength:
		err = refuseWeakMLDSA65Key(publicKey)
	}
	if err != nil {
		return err
	}
	return entry.verifySignature(message, signature)
}

// ed25519SmallOrderY holds, in hex, the y coordinate of each of the eight points of small order of edwards25519,
// as the 32 bytes of a public key with the sign bit of x cleared: 0 (the two points of order 4), 1 (the
// identity), p-1 (the point of order 2), and the two values of y the four points of order 8 have between them.
var ed25519SmallOrderY = []string{
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0100000000000000000000000000000000000000000000000000000000000000",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
}

// refuseWeakEd25519Key refuses an Ed25519 public key that is not exactly its length, one that is a point of small
// order, in any spelling, and one whose y is written as a number at or above p. No private key makes a point of small order,
// and the standard library's check does not refuse one: under the identity as the key, R the identity and S
// zero verify for every message, and each of the other seven verifies a signature anyone can make for one
// message in eight or more. A y at or above p is the second spelling of a y below 19, which would give one key
// two thumbprints. A key made from a private key is neither.
func refuseWeakEd25519Key(publicKey []byte) error {
	if len(publicKey) != ed25519PublicKeyLength {
		return fmt.Errorf("%w: an %s public key is %d bytes, want %d", ErrInvalidKeySet, AlgorithmEd25519, len(publicKey), ed25519PublicKeyLength)
	}
	y := make([]byte, len(publicKey))
	copy(y, publicKey)
	y[len(y)-1] &= 0x7f
	// p = 2^255 - 19 is 0xed and then thirty 0xff and a 0x7f, little-endian: a y at or above p has all of
	// those top bytes and a first byte of at least 0xed.
	atOrAboveP := y[len(y)-1] == 0x7f && y[0] >= 0xed
	for _, b := range y[1 : len(y)-1] {
		atOrAboveP = atOrAboveP && b == 0xff
	}
	if atOrAboveP {
		return fmt.Errorf("%w: x is not written as its one spelling (y at or above p)", ErrInvalidKeySet)
	}
	if slices.Contains(ed25519SmallOrderY, hex.EncodeToString(y)) {
		return fmt.Errorf("%w: x is a point of small order, for which a signature can be made without a private key", ErrInvalidKeySet)
	}
	return nil
}

// The layout of an ML-DSA-65 public key (FIPS 204, Algorithm 22, pkEncode, section 7.2) and the rule on its t1.
const (
	// mldsa65RhoLength is the length of rho, the seed of the matrix A, which comes first.
	mldsa65RhoLength = 32
	// mldsa65T1Coefficients is the number of coefficients of t1: k = 6 polynomials of 256 (Table 1, section 4).
	mldsa65T1Coefficients = 6 * 256
	// mldsa65T1Bits is the width of a coefficient of t1: bitlen(q-1) - d = 23 - 13 (Algorithm 23, pkDecode).
	mldsa65T1Bits = 10
	// mldsa65SmallT1Bits is how many of the top bits of a coefficient of t1 are all 0, or all 1, when the
	// coefficient is small: t1 below 8 or at least 1016, so that t1 * 2^13 mod q has an absolute value of at most
	// 7 * 2^13 + 1, which is under 2^16.
	mldsa65SmallT1Bits = 7
	// mldsa65SmallT1Limit is the most small coefficients a key may have. A key made from a private key has 24 on
	// average, 1536 * 16 / 1024, and 129 or more with a probability under 2^-160.
	mldsa65SmallT1Limit = 128
)

// refuseWeakMLDSA65Key refuses an ML-DSA-65 public key that is not exactly its length, and one that has more than
// mldsa65SmallT1Limit small coefficients in t1, because a signature can be forged under such a key without any
// private key, or at a cost far under the scheme's.
//
// Verification (FIPS 204, Algorithm 8, section 6.3) computes w' = A z - c t1 2^d, takes its high bits w1' with
// UseHint (Algorithm 40), and accepts when c~ equals the hash of mu and w1Encode(w1') (Algorithm 28), where c is
// SampleInBall(c~) (Algorithm 29), a polynomial with 49 coefficients of 1 or -1. A forger has to choose c~ before
// it has c, and c comes from c~, so an honest key stops it: t1 2^d is uniform, c t1 2^d moves most of the 1536
// high bits of A z by amounts nobody can know beforehand, and the hash closes a circle nobody can close. The circle
// opens when c t1 2^d is small. The high bits are cells of 2 gamma2 = 523776 (Table 1), a coefficient of t1 2^d is
// 8192 times t1 (taken as a signed value mod q), and |c t1 2^d| is at most 49 times the largest of those, so for a
// t1 of 0 and 1023, whose values are 0 and -1, w1' does not depend on c except where A z is within 49 of the edge
// of a cell, and the forger takes z, hashes the high bits of A z alone, and finds that c moved none of them in
// about three trials out of four. No hint is needed. The same holds when t1 has a few coefficients of another
// value, and a hint can mend up to 55 high bits (omega, Table 1). A test of this package forges such signatures,
// which crypto/mldsa accepts, for an all-zero t1, an all-1023 t1, a mix of 0 and 1023 and a t1 with eight other
// coefficients; it is a working forger, so it is not published with this package. The tests of the rule itself, which need no
// forger (the count and its edges, the crafted keys it refuses, the keys it accepts), are published with it.
//
// So the rule counts, and does not test for a special case. A coefficient of t1 is small when its top seven bits
// are all 0 or all 1, which is what makes 8192 times it, as a signed value, at most 7 * 8192 + 1 in absolute value.
// A key may have 128 of its 1536 coefficients small. Each of the rest is at least 8 * 8192 = 65536 from 0 mod q.
// For the t1 that moves the fewest high bits of those I could build (all coefficients equal, which makes c t1 2^d
// the running sums of c, each odd because c has 49 coefficients of 1 or -1) and the c that moves the fewest
// (signs that alternate, one chance in 2^48), every coefficient of c t1 2^d is at least 65536, so the expected
// number of high bits that c moves is 1536 * 65536 / 523776 = 192, more than three times the 55 a hint can mend,
// and the chance that a z leaves 55 or fewer moved is under 2^-70 for even that c. The forger's own searches
// agree: over 60000 trials a key of all-8 coefficients never moved fewer than 238, a key of all-4 never fewer
// than 129 and a key of all-1 moved 55 or fewer in one trial in thirty. A key made from a private key passes with
// a very large margin. This is an argument and a measurement, not a proof: FIPS 204 does not say what to check in
// a public key that someone else chose, and promises nothing about one.
func refuseWeakMLDSA65Key(publicKey []byte) error {
	if len(publicKey) != mldsa65PublicKeyLength {
		return fmt.Errorf("%w: an %s public key is %d bytes, want %d", ErrInvalidKeySet, AlgorithmMLDSA65, len(publicKey), mldsa65PublicKeyLength)
	}
	t1 := publicKey[mldsa65RhoLength:]
	small := 0
	for index := range mldsa65T1Coefficients {
		bit := index * mldsa65T1Bits
		// The coefficients are 10 bits each, little-endian, so one starts at a bit of a byte that is even and ends
		// at most 8 bits further on: two bytes hold it.
		value := (uint(t1[bit/8]) | uint(t1[min(bit/8+1, len(t1)-1)])<<8) >> (bit % 8) & (1<<mldsa65T1Bits - 1)
		if top := value >> (mldsa65T1Bits - mldsa65SmallT1Bits); top == 0 || top == 1<<mldsa65SmallT1Bits-1 {
			small++
		}
	}
	if small > mldsa65SmallT1Limit {
		return fmt.Errorf("%w: t1 has %d coefficients fewer than 8 from 0 or from 1023, at most %d are allowed, and a signature can be made without a private key under a key that has more", ErrInvalidKeySet, small, mldsa65SmallT1Limit)
	}
	return nil
}

// entryOf makes the bare key set entry of a public key: the algorithm, the key type and the member that carries
// the key. It has no id, status or dates, so it is for the checks that read a key, and is never published.
func entryOf(algorithm Algorithm, encoded string) (Key, error) {
	entry := Key{Algorithm: algorithm}
	switch algorithm {
	case AlgorithmEd25519:
		entry.KeyType, entry.Curve, entry.X = KeyTypeOKP, CurveEd25519, encoded
	case AlgorithmMLDSA65:
		entry.KeyType, entry.Pub = KeyTypeAKP, encoded
	default:
		return Key{}, fmt.Errorf("%w: %w", ErrInvalidKeySet, ErrUnknownAlgorithm)
	}
	return entry, nil
}
