package signing

import (
	"crypto/mldsa"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math"
	"testing"
)

// These are the tests of the rule that refuses an ML-DSA-65 public key with too many small coefficients in t1 (see
// refuseWeakMLDSA65Key, which says why such a key lets a signature be forged without a private key). They build the keys
// they need from the layout of a public key, ten bits to a coefficient, and need nothing else: the forger that shows
// that a key of the kinds refused here is forgeable is a test of its own, which is not published with this package.

// testStream is a deterministic stream of pseudorandom numbers for the tests: the output of SHAKE256 of a label,
// so that a run is the same every time and no test draws from a generator that is not the library's.
type testStream struct{ output *sha3.SHAKE }

// newTestStream starts the stream of a label.
func newTestStream(label string) *testStream {
	output := sha3.NewSHAKE256()
	_, _ = output.Write([]byte(label))
	return &testStream{output: output}
}

// fill writes the next bytes of the stream into data.
func (stream *testStream) fill(data []byte) {
	_, _ = stream.output.Read(data)
}

// below returns the next number of the stream that is at least 0 and under limit, without a bias.
func (stream *testStream) below(limit uint32) uint32 {
	unbiased := math.MaxUint32 / limit * limit
	for {
		var word [4]byte
		stream.fill(word[:])
		if value := binary.LittleEndian.Uint32(word[:]); value < unbiased {
			return value % limit
		}
	}
}

// craftedMLDSA65Key makes a public key in the layout of FIPS 204's pkEncode: rho of 32 bytes, the first of them the byte
// given and the rest 0, and then the 1536 coefficients of t1, ten bits each, the first in the lowest bits. coefficient
// gives the coefficient at a place, counted over the six polynomials in order.
func craftedMLDSA65Key(rho byte, coefficient func(index int) int) []byte {
	key := make([]byte, mldsa65PublicKeyLength)
	key[0] = rho
	t1 := key[mldsa65RhoLength:]
	for index := range mldsa65T1Coefficients {
		value := coefficient(index)
		for bit := range mldsa65T1Bits {
			if value>>bit&1 == 1 {
				place := index*mldsa65T1Bits + bit
				t1[place/8] |= 1 << (place % 8)
			}
		}
	}
	return key
}

// smallT1Coefficients counts the coefficients of t1 of a public key that are small, which is a coefficient below 8 or from
// 1016 (the top seven of its ten bits all 0 or all 1), reading it bit by bit.
func smallT1Coefficients(publicKey []byte) int {
	t1 := publicKey[mldsa65RhoLength:]
	small := 0
	for index := range mldsa65T1Coefficients {
		value := 0
		for bit := range mldsa65T1Bits {
			place := index*mldsa65T1Bits + bit
			value |= int(t1[place/8]>>(place%8)&1) << bit
		}
		if value < 8 || value >= 1016 {
			small++
		}
	}
	return small
}

// requireLibraryAccepts fails the test when crypto/mldsa itself refuses a key: a key that the rule refuses is refused by the
// rule, not by the library's decoding.
func requireLibraryAccepts(t *testing.T, publicKey []byte) {
	t.Helper()
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), publicKey); err != nil {
		t.Fatalf("crypto/mldsa refused the key: %v", err)
	}
}

// TestDetachedMLDSA65RuleCountsTheSmallCoefficientsOfT1 checks the edges of the rule: a coefficient is small below
// 8 and from 1016, and a key may have 128 of them and not 129.
func TestDetachedMLDSA65RuleCountsTheSmallCoefficientsOfT1(t *testing.T) {
	// withSmall makes a key whose first count coefficients are the value and all the others are in the middle.
	withSmall := func(count, value int) []byte {
		return craftedMLDSA65Key(5, func(index int) int {
			if index < count {
				return value
			}
			return 100 + index%800
		})
	}
	for _, test := range []struct {
		name   string
		count  int
		value  int
		small  int
		refuse bool
	}{
		{"128 coefficients of 0", 128, 0, 128, false},
		{"129 coefficients of 0", 129, 0, 129, true},
		{"129 coefficients of 8", 129, 8, 0, false},
		{"1536 coefficients of 8", 1536, 8, 0, false},
		{"129 coefficients of 7", 129, 7, 129, true},
		{"128 coefficients of 7", 128, 7, 128, false},
		{"129 coefficients of 1015", 129, 1015, 0, false},
		{"1536 coefficients of 1015", 1536, 1015, 0, false},
		{"129 coefficients of 1016", 129, 1016, 129, true},
		{"129 coefficients of 1023", 129, 1023, 129, true},
		{"1536 coefficients of 1023", 1536, 1023, 1536, true},
		{"1536 coefficients of 0", 1536, 0, 1536, true},
	} {
		publicKey := withSmall(test.count, test.value)
		requireLibraryAccepts(t, publicKey)
		if got := smallT1Coefficients(publicKey); got != test.small {
			t.Errorf("%s: the key made has %d small coefficients, the test says %d", test.name, got, test.small)
		}
		_, err := ParsePublicKey(AlgorithmMLDSA65, EncodeBase64URL(publicKey))
		if refused := errors.Is(err, ErrInvalidKeySet); refused != test.refuse || (err != nil) != test.refuse {
			t.Errorf("%s: ParsePublicKey = %v (%d small), want refused %v", test.name, err, smallT1Coefficients(publicKey), test.refuse)
		}
		if err := VerifyDetached(AlgorithmMLDSA65, publicKey, []byte("m"), make([]byte, 3309)); test.refuse != errors.Is(err, ErrInvalidKeySet) {
			t.Errorf("%s: VerifyDetached = %v, want the key refused %v", test.name, err, test.refuse)
		}
	}
}

// TestDetachedMLDSA65RuleRefusesTheKeysWithAPatternInT1 checks the classes of keys that can be forged under: every
// coefficient 0, every coefficient 1023, a mix of the two, and a key with only a few coefficients that are neither. The
// library takes each of them as a key, and ParsePublicKey and VerifyDetached refuse each.
func TestDetachedMLDSA65RuleRefusesTheKeysWithAPatternInT1(t *testing.T) {
	stream := newTestStream("mix")
	keys := map[string][]byte{
		"every coefficient 0":    craftedMLDSA65Key(1, func(int) int { return 0 }),
		"every coefficient 1023": craftedMLDSA65Key(2, func(int) int { return 1023 }),
		"a mix of 0 and 1023": craftedMLDSA65Key(3, func(int) int {
			return int(stream.below(2)) * 1023
		}),
		"eight coefficients of 1 and the rest 0": craftedMLDSA65Key(4, func(index int) int {
			if index < 256 && index%32 == 0 {
				return 1
			}
			return 0
		}),
	}
	message := []byte("whoisagent/signing-key/v1\x00agt_forged\x00sha256:00\x001766000000")
	for name, publicKey := range keys {
		t.Run(name, func(t *testing.T) {
			requireLibraryAccepts(t, publicKey)
			if _, err := ParsePublicKey(AlgorithmMLDSA65, EncodeBase64URL(publicKey)); !errors.Is(err, ErrInvalidKeySet) {
				t.Errorf("ParsePublicKey = %v, want ErrInvalidKeySet", err)
			}
			if err := VerifyDetached(AlgorithmMLDSA65, publicKey, message, make([]byte, 3309)); !errors.Is(err, ErrInvalidKeySet) {
				t.Errorf("VerifyDetached = %v, want ErrInvalidKeySet", err)
			}
		})
	}
}

// TestDetachedMLDSA65RuleAcceptsAKeyWithNoSmallCoefficient checks a key whose every coefficient is 8 and one whose every
// coefficient is 1015, the nearest to either edge that are not small, and a key whose coefficients run through the middle of
// the range: none of the three has a small coefficient, and all three are accepted.
func TestDetachedMLDSA65RuleAcceptsAKeyWithNoSmallCoefficient(t *testing.T) {
	for name, publicKey := range map[string][]byte{
		"every coefficient 8":    craftedMLDSA65Key(6, func(int) int { return 8 }),
		"every coefficient 1015": craftedMLDSA65Key(7, func(int) int { return 1015 }),
		"a run through the middle": craftedMLDSA65Key(8, func(index int) int {
			return 8 + index%1008
		}),
	} {
		requireLibraryAccepts(t, publicKey)
		if got := smallT1Coefficients(publicKey); got != 0 {
			t.Errorf("%s: the key made has %d small coefficients, want none", name, got)
		}
		if _, err := ParsePublicKey(AlgorithmMLDSA65, EncodeBase64URL(publicKey)); err != nil {
			t.Errorf("%s: ParsePublicKey refused a key with no small coefficient: %v", name, err)
		}
	}
}

// TestDetachedMLDSA65RuleRefusesAKeyOfAnotherLength checks the other half of the rule: a key is exactly 1952 bytes. The
// rule is called directly too, since ParsePublicKey refuses such a key before the rule sees it, and the rule must not
// count on that.
func TestDetachedMLDSA65RuleRefusesAKeyOfAnotherLength(t *testing.T) {
	good := craftedMLDSA65Key(9, func(index int) int { return 8 + index%1008 })
	if len(good) != 1952 || mldsa65PublicKeyLength != 1952 {
		t.Fatalf("a public key is %d bytes, and the rule says %d, want 1952", len(good), mldsa65PublicKeyLength)
	}
	if err := refuseWeakMLDSA65Key(good); err != nil {
		t.Fatalf("the rule refused a key of the right length with no small coefficient: %v", err)
	}
	for name, publicKey := range map[string][]byte{
		"empty": nil, "one byte short": good[:len(good)-1], "one byte over": append(append([]byte(nil), good...), 0), "only rho": good[:mldsa65RhoLength],
	} {
		if err := refuseWeakMLDSA65Key(publicKey); !errors.Is(err, ErrInvalidKeySet) {
			t.Errorf("%s: the rule = %v, want ErrInvalidKeySet", name, err)
		}
		if _, err := ParsePublicKey(AlgorithmMLDSA65, EncodeBase64URL(publicKey)); !errors.Is(err, ErrInvalidKeySet) {
			t.Errorf("%s: ParsePublicKey = %v, want ErrInvalidKeySet", name, err)
		}
	}
}

// TestDetachedMLDSA65RuleAcceptsKeysMadeFromAPrivateKey checks that keys that signers made are accepted, with a
// wide margin: the rule allows 128 small coefficients and a key has 24 on average.
func TestDetachedMLDSA65RuleAcceptsKeysMadeFromAPrivateKey(t *testing.T) {
	stream := newTestStream("honest")
	most := 0
	for range 300 {
		seed := make([]byte, 32)
		stream.fill(seed)
		signer, err := NewMLDSA65Signer("honest", seed)
		if err != nil {
			t.Fatalf("NewMLDSA65Signer: %v", err)
		}
		if _, err := ParsePublicKey(AlgorithmMLDSA65, EncodeBase64URL(signer.PublicKey())); err != nil {
			t.Fatalf("ParsePublicKey refused a key a signer made: %v", err)
		}
		most = max(most, smallT1Coefficients(signer.PublicKey()))
	}
	if most > 64 {
		t.Errorf("a key made from a private key has %d small coefficients, want well under the limit of 128", most)
	}
	t.Logf("the most small coefficients in 300 keys made from private keys: %d (the limit is 128, the mean 24)", most)
}
