package signing

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// Where the names in this package come from. They were checked on 2026-12-19 against the IANA JOSE
// registries, whose page was last updated on 2026-11-16:
//
//   - "JSON Web Signature and Encryption Algorithms" lists `ML-DSA-65` ("ML-DSA-65 as described in
//     US NIST FIPS 204", RFC 9964). It marks `EdDSA` as Deprecated (RFC 9864, section 2.2) and lists
//     the fully specified `Ed25519` (RFC 9864, section 2.2, Optional). So this package writes and
//     accepts `Ed25519` and never `EdDSA`.
//   - "JSON Web Key Types" lists `OKP` (RFC 8037; members `crv` and `x`, with `crv` `Ed25519` for
//     this key) and `AKP`, "Algorithm Key Pair" (RFC 9964; members `pub` and `priv`).
//   - The container is a JWS in the JSON serialization (RFC 7515, section 7.2.1) and a key is a JWK
//     (RFC 7517).
//
// Both algorithms sign the JWS signing input (RFC 7515, section 5.1) as the message. An ML-DSA-65
// signature is made over it with an empty context string, as RFC 9964 has it, and a private key is
// its 32-byte seed (RFC 9964, `priv`), as an Ed25519 private key is its 32-byte seed (RFC 8032).

// Algorithm is the JOSE `alg` name of a signature algorithm.
type Algorithm string

// The algorithms of version 1 of the format.
const (
	// AlgorithmEd25519 is Ed25519 as the fully specified JOSE algorithm of RFC 9864.
	AlgorithmEd25519 Algorithm = "Ed25519"
	// AlgorithmMLDSA65 is ML-DSA-65 of FIPS 204, as JOSE names it in RFC 9964.
	AlgorithmMLDSA65 Algorithm = "ML-DSA-65"
)

// seedLength is the length of a private key's seed, for both algorithms.
const seedLength = 32

// platformKeyIDPrefix starts the key id of every key of the platform's own key set.
const platformKeyIDPrefix = "whoisagent-"

// PlatformKeyID is the key id of the platform's key of an algorithm whose seed is version secretVersion of its
// secret: `whoisagent-ed25519-v1`, `whoisagent-ml-dsa-65-v2`. The id is the algorithm's JOSE name in
// lower case and the version, so it follows from the secret alone: the functions that sign and the operator
// tool that prints the key set's entries write the same id from the same seed, and a next key, which is the next
// version of the secret, has the next id. It is a valid key id for any version a secret can have.
func PlatformKeyID(algorithm Algorithm, secretVersion int64) string {
	return platformKeyIDPrefix + strings.ToLower(string(algorithm)) + "-v" + strconv.FormatInt(secretVersion, 10)
}

// Signer signs messages with one private key. A seed held in memory stands behind it today, and a key
// held in a key-management service can take its place under a new key id later, so a caller names no
// key material.
type Signer interface {
	// KeyID is the `kid` the signatures of this signer carry, the id of its entry in the key set.
	KeyID() string
	// Algorithm is the `alg` of its signatures.
	Algorithm() Algorithm
	// Sign signs message. Sign (the function) passes it the JWS signing input.
	Sign(message []byte) ([]byte, error)
}

// Ed25519Signer is a Signer for an Ed25519 key made from a seed.
type Ed25519Signer struct {
	keyID      string
	privateKey ed25519.PrivateKey
}

// NewEd25519Signer makes the signer of the key that the 32-byte seed names, under keyID.
func NewEd25519Signer(keyID string, seed []byte) (*Ed25519Signer, error) {
	if err := validateKeyID(keyID); err != nil {
		return nil, fmt.Errorf("new Ed25519 signer: %w", err)
	}
	if len(seed) != seedLength {
		return nil, fmt.Errorf("new Ed25519 signer: %w: want %d bytes, got %d", ErrInvalidSeed, seedLength, len(seed))
	}
	return &Ed25519Signer{keyID: keyID, privateKey: ed25519.NewKeyFromSeed(seed)}, nil
}

// KeyID returns the key id the signer was made with.
func (signer *Ed25519Signer) KeyID() string { return signer.keyID }

// Algorithm returns AlgorithmEd25519.
func (signer *Ed25519Signer) Algorithm() Algorithm { return AlgorithmEd25519 }

// Sign returns the Ed25519 signature of message.
func (signer *Ed25519Signer) Sign(message []byte) ([]byte, error) {
	return ed25519.Sign(signer.privateKey, message), nil
}

// PublicKey returns the 32-byte public key, for the key set entry of the signer.
func (signer *Ed25519Signer) PublicKey() []byte {
	return slices.Clone(signer.privateKey[ed25519.SeedSize:])
}

// String describes the signer by its key id only. String, GoString and Format keep the private
// key, whose first 32 bytes are the seed, out of fmt for every verb and out of slog's text
// handler; encoding/json writes no unexported field.
func (signer Ed25519Signer) String() string {
	return fmt.Sprintf("Ed25519Signer{kid %s, private key hidden}", signer.keyID)
}

// GoString hides the private key for the %#v verb.
func (signer Ed25519Signer) GoString() string {
	return signer.String()
}

// Format prints String for every fmt verb, so %d, %x and the others never show the private key.
func (signer Ed25519Signer) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, signer.String())
}

// MLDSA65Signer is a Signer for an ML-DSA-65 key made from a seed.
type MLDSA65Signer struct {
	keyID      string
	privateKey *mldsa.PrivateKey
}

// NewMLDSA65Signer makes the signer of the key that the 32-byte seed names, under keyID.
func NewMLDSA65Signer(keyID string, seed []byte) (*MLDSA65Signer, error) {
	if err := validateKeyID(keyID); err != nil {
		return nil, fmt.Errorf("new ML-DSA-65 signer: %w", err)
	}
	if len(seed) != seedLength {
		return nil, fmt.Errorf("new ML-DSA-65 signer: %w: want %d bytes, got %d", ErrInvalidSeed, seedLength, len(seed))
	}
	privateKey, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		// The error is the library's; it does not quote the seed.
		return nil, fmt.Errorf("new ML-DSA-65 signer: %w: %w", ErrInvalidSeed, err)
	}
	return &MLDSA65Signer{keyID: keyID, privateKey: privateKey}, nil
}

// KeyID returns the key id the signer was made with.
func (signer *MLDSA65Signer) KeyID() string { return signer.keyID }

// Algorithm returns AlgorithmMLDSA65.
func (signer *MLDSA65Signer) Algorithm() Algorithm { return AlgorithmMLDSA65 }

// Sign returns the ML-DSA-65 signature of message, made with an empty context string. The
// signature is hedged: two calls on one message give two different signatures that both verify.
func (signer *MLDSA65Signer) Sign(message []byte) ([]byte, error) {
	signature, err := signer.privateKey.Sign(nil, message, nil)
	if err != nil {
		return nil, fmt.Errorf("sign with ML-DSA-65 key %q: %w", signer.keyID, err)
	}
	return signature, nil
}

// PublicKey returns the 1952-byte public key, for the key set entry of the signer.
func (signer *MLDSA65Signer) PublicKey() []byte {
	return signer.privateKey.PublicKey().Bytes()
}

// String describes the signer by its key id only, as Ed25519Signer's does, so that the private key
// stays out of fmt and slog even if its field changes from a pointer to the key's bytes.
func (signer MLDSA65Signer) String() string {
	return fmt.Sprintf("MLDSA65Signer{kid %s, private key hidden}", signer.keyID)
}

// GoString hides the private key for the %#v verb.
func (signer MLDSA65Signer) GoString() string {
	return signer.String()
}

// Format prints String for every fmt verb.
func (signer MLDSA65Signer) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, signer.String())
}

// Errors of the signers, wrapped with what was being made.
var (
	// ErrInvalidKeyID means a key id is empty, too long, or has a character outside the set a
	// header and a file can carry without quoting.
	ErrInvalidKeyID = errors.New("invalid key id")
	// ErrInvalidSeed means a seed is not the 32 bytes both algorithms take.
	ErrInvalidSeed = errors.New("invalid seed")
)
