package signing

import (
	"bytes"
	"crypto/mldsa"
	"strings"
	"testing"
)

// testSeed is a fixed 32-byte seed for these tests only. It is not a secret and signs nothing real.
const testSeed = "0123456789abcdef0123456789abcdef"

// testContext is a context string these toolchain tests sign under. The real records sign with the
// empty context RFC 9964 requires (signer.go).
const testContext = "whoisagent-test"

// signedMessage is the text the tests sign.
const signedMessage = "a signed record's payload"

// newTestSigner loads the ML-DSA-65 private key of testSeed and fails the test if it cannot.
func newTestSigner(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	signer, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), []byte(testSeed))
	if err != nil {
		t.Fatalf("NewPrivateKey(MLDSA65, seed of %d bytes): %v", len(testSeed), err)
	}
	return signer
}

// TestMLDSA65SeedRoundTrip proves that the toolchain's public crypto/mldsa package does what the
// signed records need: a private key loads from a 32-byte seed and gives the seed back, a
// signature verifies with a public key loaded from its encoding, and the same seed gives the same
// public key every time, so a seed kept as a secret is all a signer has to store.
func TestMLDSA65SeedRoundTrip(t *testing.T) {
	if len(testSeed) != mldsa.PrivateKeySize {
		t.Fatalf("test seed is %d bytes, want %d", len(testSeed), mldsa.PrivateKeySize)
	}
	signer := newTestSigner(t)
	if !bytes.Equal(signer.Bytes(), []byte(testSeed)) {
		t.Fatal("PrivateKey.Bytes() is not the seed the key was loaded from")
	}

	publicKeyBytes := signer.PublicKey().Bytes()
	if len(publicKeyBytes) != mldsa.MLDSA65PublicKeySize {
		t.Fatalf("public key is %d bytes, want %d", len(publicKeyBytes), mldsa.MLDSA65PublicKeySize)
	}

	options := &mldsa.Options{Context: testContext}
	signature, err := signer.Sign(nil, []byte(signedMessage), options)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(signature) != mldsa.MLDSA65SignatureSize {
		t.Fatalf("signature is %d bytes, want %d", len(signature), mldsa.MLDSA65SignatureSize)
	}

	publicKey, err := mldsa.NewPublicKey(mldsa.MLDSA65(), publicKeyBytes)
	if err != nil {
		t.Fatalf("NewPublicKey from the encoding of %d bytes: %v", len(publicKeyBytes), err)
	}
	if err := mldsa.Verify(publicKey, []byte(signedMessage), signature, options); err != nil {
		t.Fatalf("Verify of a signature the same key made: %v", err)
	}

	t.Run("the same seed gives the same public key", func(t *testing.T) {
		again := newTestSigner(t)
		if !bytes.Equal(again.PublicKey().Bytes(), publicKeyBytes) {
			t.Fatal("two keys loaded from one seed have different public keys")
		}
	})

	t.Run("a deterministic signature repeats and verifies", func(t *testing.T) {
		first, err := signer.SignDeterministic([]byte(signedMessage), options)
		if err != nil {
			t.Fatalf("SignDeterministic: %v", err)
		}
		second, err := signer.SignDeterministic([]byte(signedMessage), options)
		if err != nil {
			t.Fatalf("SignDeterministic (second call): %v", err)
		}
		if !bytes.Equal(first, second) {
			t.Fatal("two deterministic signatures of one message differ")
		}
		if err := mldsa.Verify(publicKey, []byte(signedMessage), first, options); err != nil {
			t.Fatalf("Verify of a deterministic signature: %v", err)
		}
	})
}

// TestMLDSA65VerifyRefusesWhatWasNotSigned proves that a signature verifies for nothing but what
// was signed: another message, another context, a changed or truncated signature and another
// signer's public key are each refused.
func TestMLDSA65VerifyRefusesWhatWasNotSigned(t *testing.T) {
	signer := newTestSigner(t)
	options := &mldsa.Options{Context: testContext}
	signature, err := signer.Sign(nil, []byte(signedMessage), options)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	publicKey := signer.PublicKey()

	flipped := bytes.Clone(signature)
	flipped[0] ^= 0x01

	otherSigner, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), []byte(strings.ToUpper(testSeed)))
	if err != nil {
		t.Fatalf("NewPrivateKey with a second seed: %v", err)
	}

	cases := []struct {
		name      string
		publicKey *mldsa.PublicKey
		message   string
		signature []byte
		context   string
	}{
		{name: "another message", publicKey: publicKey, message: signedMessage + "!", signature: signature, context: testContext},
		{name: "another context", publicKey: publicKey, message: signedMessage, signature: signature, context: testContext + "-other"},
		{name: "a changed signature", publicKey: publicKey, message: signedMessage, signature: flipped, context: testContext},
		{name: "a truncated signature", publicKey: publicKey, message: signedMessage, signature: signature[:len(signature)-1], context: testContext},
		{name: "another signer's public key", publicKey: otherSigner.PublicKey(), message: signedMessage, signature: signature, context: testContext},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := mldsa.Verify(tc.publicKey, []byte(tc.message), tc.signature, &mldsa.Options{Context: tc.context})
			if err == nil {
				t.Fatalf("Verify accepted a signature for %s", tc.name)
			}
		})
	}
}

// TestMLDSA65RefusesMalformedKeyBytes proves that a seed or a public key encoding of the wrong
// length, or an ML-DSA-65 encoding read as an ML-DSA-44 key, is refused rather than loaded.
func TestMLDSA65RefusesMalformedKeyBytes(t *testing.T) {
	signer := newTestSigner(t)
	publicKeyBytes := signer.PublicKey().Bytes()

	for _, length := range []int{0, 1, mldsa.PrivateKeySize - 1, mldsa.PrivateKeySize + 1} {
		if _, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, length)); err == nil {
			t.Errorf("NewPrivateKey accepted a seed of %d bytes", length)
		}
	}
	for _, encoding := range [][]byte{nil, publicKeyBytes[:len(publicKeyBytes)-1], append(bytes.Clone(publicKeyBytes), 0)} {
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), encoding); err == nil {
			t.Errorf("NewPublicKey accepted an encoding of %d bytes", len(encoding))
		}
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA44(), publicKeyBytes); err == nil {
		t.Error("NewPublicKey accepted an ML-DSA-65 encoding as an ML-DSA-44 key")
	}
}
