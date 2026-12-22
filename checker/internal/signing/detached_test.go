package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"
)

// TestDetachedSignaturesVerifyForBothAlgorithmsAndOnlyForTheirMessage checks that a signature made by a signer
// verifies through VerifyDetached for its key and its message, and fails for another message, another key and a
// damaged signature.
func TestDetachedSignaturesVerifyForBothAlgorithmsAndOnlyForTheirMessage(t *testing.T) {
	keys := newTestKeys(t)
	message := []byte("whoisagent/signing-key/v1\x00agt_1\x00sha256:00\x001766000000")
	for _, test := range []struct {
		name      string
		signer    publicSigner
		other     publicSigner
		algorithm Algorithm
	}{
		{"Ed25519", keys.ed, keys.edOther, AlgorithmEd25519},
		{"ML-DSA-65", keys.ml, keys.mlOther, AlgorithmMLDSA65},
	} {
		t.Run(test.name, func(t *testing.T) {
			signature, err := test.signer.Sign(message)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if err := VerifyDetached(test.algorithm, test.signer.PublicKey(), message, signature); err != nil {
				t.Fatalf("VerifyDetached of a good signature: %v", err)
			}
			if err := VerifyDetached(test.algorithm, test.signer.PublicKey(), append(bytes.Clone(message), 'x'), signature); !errors.Is(err, ErrBadSignature) {
				t.Errorf("another message: %v, want ErrBadSignature", err)
			}
			if err := VerifyDetached(test.algorithm, test.other.PublicKey(), message, signature); !errors.Is(err, ErrBadSignature) {
				t.Errorf("another key: %v, want ErrBadSignature", err)
			}
			damaged := bytes.Clone(signature)
			damaged[0] ^= 1
			if err := VerifyDetached(test.algorithm, test.signer.PublicKey(), message, damaged); !errors.Is(err, ErrBadSignature) {
				t.Errorf("a damaged signature: %v, want ErrBadSignature", err)
			}
			if err := VerifyDetached(test.algorithm, test.signer.PublicKey(), message, signature[:len(signature)-1]); !errors.Is(err, ErrBadSignature) {
				t.Errorf("a short signature: %v, want ErrBadSignature", err)
			}
			if err := VerifyDetached(test.algorithm, nil, message, signature); !errors.Is(err, ErrInvalidKeySet) {
				t.Errorf("no key: %v, want ErrInvalidKeySet", err)
			}
		})
	}
	if err := VerifyDetached("EdDSA", keys.ed.PublicKey(), message, nil); !errors.Is(err, ErrUnknownAlgorithm) {
		t.Errorf("EdDSA: %v, want ErrUnknownAlgorithm", err)
	}
}

// TestDetachedParsePublicKeyChecksTheSizeTheSpellingAndTheScheme checks what ParsePublicKey refuses.
func TestDetachedParsePublicKeyChecksTheSizeTheSpellingAndTheScheme(t *testing.T) {
	keys := newTestKeys(t)
	ed, ml := keys.ed.PublicKey(), keys.ml.PublicKey()
	for _, accepted := range []struct {
		algorithm Algorithm
		key       []byte
	}{{AlgorithmEd25519, ed}, {AlgorithmMLDSA65, ml}} {
		got, err := ParsePublicKey(accepted.algorithm, EncodeBase64URL(accepted.key))
		if err != nil || !bytes.Equal(got, accepted.key) {
			t.Errorf("ParsePublicKey(%s) = %d bytes, %v, want the key", accepted.algorithm, len(got), err)
		}
	}
	refused := []struct {
		name      string
		algorithm Algorithm
		encoded   string
	}{
		{"an Ed25519 key one byte short", AlgorithmEd25519, EncodeBase64URL(ed[:31])},
		{"an Ed25519 key one byte long", AlgorithmEd25519, EncodeBase64URL(append(bytes.Clone(ed), 0))},
		{"an Ed25519 key sent as ML-DSA-65", AlgorithmMLDSA65, EncodeBase64URL(ed)},
		{"an ML-DSA-65 key sent as Ed25519", AlgorithmEd25519, EncodeBase64URL(ml)},
		{"an ML-DSA-65 key one byte short", AlgorithmMLDSA65, EncodeBase64URL(ml[:len(ml)-1])},
		{"padding", AlgorithmEd25519, EncodeBase64URL(ed) + "="},
		{"a line break", AlgorithmEd25519, EncodeBase64URL(ed)[:10] + "\n" + EncodeBase64URL(ed)[10:]},
		{"the standard alphabet", AlgorithmEd25519, strings.NewReplacer("-", "+", "_", "/").Replace(EncodeBase64URL(bytes.Repeat([]byte{0xfb, 0xff}, 16)))},
		{"nothing", AlgorithmEd25519, ""},
		{"an unknown algorithm", "EdDSA", EncodeBase64URL(ed)},
	}
	for _, test := range refused {
		if _, err := ParsePublicKey(test.algorithm, test.encoded); err == nil {
			t.Errorf("ParsePublicKey accepted %s", test.name)
		}
	}
}

// TestDetachedRefusesAnEd25519KeyOfSmallOrderInEverySpelling checks that ParsePublicKey and VerifyDetached refuse
// each of the eight points of small order, worked out here from the curve's equation and not taken from
// ed25519SmallOrderY, with the sign bit of x either way, and a y written at or above p. Under such a key a
// signature can be made without any private key: the identity with R the identity and S zero is one, for every
// message.
func TestDetachedRefusesAnEd25519KeyOfSmallOrderInEverySpelling(t *testing.T) {
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	reduce := func(x *big.Int) *big.Int { return x.Mod(x, p) }
	encode := func(y *big.Int, signBit bool) []byte {
		bigEndian := y.FillBytes(make([]byte, 32))
		key := make([]byte, 32)
		for index := range bigEndian {
			key[index] = bigEndian[31-index]
		}
		if signBit {
			key[31] |= 0x80
		}
		return key
	}
	// The points of order 1, 2 and 4 have y 1, p-1 and 0. A point of order 8 doubles to one of order 4, whose y
	// is 0, so its x^2 is -y^2, and the equation -x^2 + y^2 = 1 + d x^2 y^2 gives d y^4 + 2 y^2 - 1 = 0.
	d := reduce(new(big.Int).Mul(big.NewInt(-121665), new(big.Int).ModInverse(big.NewInt(121666), p)))
	root := new(big.Int).ModSqrt(reduce(new(big.Int).Add(big.NewInt(1), d)), p)
	ys := []*big.Int{big.NewInt(0), big.NewInt(1), new(big.Int).Sub(p, big.NewInt(1))}
	for _, sign := range []*big.Int{root, reduce(new(big.Int).Neg(root))} {
		ySquared := reduce(new(big.Int).Mul(new(big.Int).Sub(sign, big.NewInt(1)), new(big.Int).ModInverse(d, p)))
		y := new(big.Int).ModSqrt(ySquared, p)
		if y == nil || new(big.Int).ModSqrt(reduce(new(big.Int).Neg(ySquared)), p) == nil {
			continue
		}
		ys = append(ys, y, reduce(new(big.Int).Neg(y)))
	}
	if len(ys) != 5 {
		t.Fatalf("worked out %d values of y, want 5: 0, 1, p-1 and two for the points of order 8", len(ys))
	}
	var refused [][]byte
	for _, y := range ys {
		refused = append(refused, encode(y, false), encode(y, true))
	}
	for _, y := range []*big.Int{p, new(big.Int).Add(p, big.NewInt(1)), new(big.Int).Add(p, big.NewInt(18))} {
		refused = append(refused, encode(y, false), encode(y, true))
	}
	for _, key := range refused {
		if _, err := ParsePublicKey(AlgorithmEd25519, EncodeBase64URL(key)); !errors.Is(err, ErrInvalidKeySet) {
			t.Errorf("ParsePublicKey(%x) = %v, want ErrInvalidKeySet", key, err)
		}
	}
	identity, forged := encode(big.NewInt(1), false), make([]byte, 64)
	forged[0] = 1
	if !ed25519.Verify(identity, []byte("any message"), forged) {
		t.Fatal("the standard library refused the signature anyone can make under the identity: the reason for the check is gone")
	}
	if err := VerifyDetached(AlgorithmEd25519, identity, []byte("any message"), forged); !errors.Is(err, ErrInvalidKeySet) {
		t.Errorf("VerifyDetached under the identity = %v, want ErrInvalidKeySet", err)
	}
	keys := newTestKeys(t)
	if _, err := ParsePublicKey(AlgorithmEd25519, EncodeBase64URL(keys.ed.PublicKey())); err != nil {
		t.Errorf("ParsePublicKey refused a key made from a private key: %v", err)
	}
}

// TestDetachedFingerprintIsTheNamedHashOfTheKey checks that Fingerprint is the fingerprint a key set entry
// carries, and that DecodeBase64URL refuses a second spelling of a value.
func TestDetachedFingerprintIsTheNamedHashOfTheKey(t *testing.T) {
	keys := newTestKeys(t)
	public := keys.ed.PublicKey()
	digest := sha256.Sum256(public)
	if got, want := Fingerprint(public), "sha256:"+hex.EncodeToString(digest[:]); got != want {
		t.Errorf("Fingerprint = %q, want %q", got, want)
	}
	entry := testKeyOf(t, keys.ed, StatusActive, testWindowStart, testWindowEnd)
	if Fingerprint(public) != entry.Fingerprint {
		t.Errorf("Fingerprint = %q, the key set entry says %q", Fingerprint(public), entry.Fingerprint)
	}
	// "AB" decodes to the byte of "AA" under a lenient decoder, which drops the trailing bits.
	if _, err := DecodeBase64URL("AB"); err == nil {
		t.Error("DecodeBase64URL accepted trailing bits that are not zero")
	}
	if _, err := DecodeBase64URL("AA\r\nAA"); err == nil {
		t.Error("DecodeBase64URL accepted a line break")
	}
}
