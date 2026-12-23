package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
)

// Status is where a key stands in its life.
type Status string

// The statuses of a key. A key is never removed from the set: a record signed while a
// key was valid stays checkable after the key stops signing.
const (
	// StatusActive is the key that signs now.
	StatusActive Status = "active"
	// StatusNext is a key that is published and does not sign yet, so that a reviewer can pin it
	// before its first signature (it is published at least 7 days before it signs, but for the key that is made the same day after a
	// theft that the key set itself marks).
	StatusNext Status = "next"
	// StatusRetired is a key that no longer signs and is not known to be compromised.
	StatusRetired Status = "retired"
	// StatusCompromised is a key whose seed may have been read by someone else. Only records whose
	// iat is before its CompromisedSince time count as signed by it. The iat is what the record
	// claims, and whoever holds the seeds can write any iat, so a record that passes Verify is
	// genuine only once the daily file of record hashes also lists it.
	StatusCompromised Status = "compromised"
)

// The JWK key types and the curve of a key set entry (RFC 8037 and RFC 9964; see signer.go).
const (
	// KeyTypeOKP is the octet key pair type of RFC 8037, the type of an Ed25519 key.
	KeyTypeOKP = "OKP"
	// KeyTypeAKP is the algorithm key pair type of RFC 9964, the type of an ML-DSA-65 key.
	KeyTypeAKP = "AKP"
	// CurveEd25519 is the `crv` of an Ed25519 key.
	CurveEd25519 = "Ed25519"
)

// Fingerprints are written with the name of their hash.
const fingerprintPrefix = "sha256:"

// Limits on what a key set and a key id may be.
const (
	// maxKeySetBytes bounds the file a checker parses. A key with an ML-DSA-65 public key takes about 3 KB.
	maxKeySetBytes = 1 << 20
	// maxKeyIDLength bounds a key id.
	maxKeyIDLength = 64
	// ed25519PublicKeyLength and mldsa65PublicKeyLength are the lengths of the two public keys.
	ed25519PublicKeyLength = ed25519.PublicKeySize
	mldsa65PublicKeyLength = mldsa.MLDSA65PublicKeySize
)

// Key is one entry of the key set: a public key, the algorithm it is for, and when it may be
// believed. The public key sits in the JWK member that its key type defines, `x` for OKP and `pub`
// for AKP, and the entry is a JWK with the lifecycle members added.
type Key struct {
	// KeyID is the `kid` that signatures name.
	KeyID string `json:"kid"`
	// Algorithm is the only `alg` a signature by this key may carry. The checker takes it from here, never from the header.
	Algorithm Algorithm `json:"alg"`
	// KeyType is `OKP` or `AKP`.
	KeyType string `json:"kty"`
	// Curve is `Ed25519` for an OKP key and absent for an AKP key.
	Curve string `json:"crv,omitempty"`
	// X is the public key of an OKP key, in base64url.
	X string `json:"x,omitempty"`
	// Pub is the public key of an AKP key, in base64url.
	Pub string `json:"pub,omitempty"`
	// Status is where the key stands. It is a label: what a record's issue time is judged against is the dates below.
	Status Status `json:"status"`
	// NotBefore is the first instant at which a record may be signed with the key.
	NotBefore time.Time `json:"not_before"`
	// NotAfter is the last instant at which a record may be signed with the key.
	NotAfter time.Time `json:"not_after"`
	// CompromisedSince is set with, and only with, StatusCompromised: a record issued at or after it is not believed.
	CompromisedSince time.Time `json:"compromised_since,omitzero"`
	// Fingerprint is `sha256:` and the lowercase hex of the SHA-256 of the public key's bytes.
	Fingerprint string `json:"fingerprint"`
}

// KeySet is the published list of public keys, the file served at /.well-known/whoisagent-keys.json.
type KeySet struct {
	// Keys lists every key that ever signed, in the order they were added.
	Keys []Key `json:"keys"`
}

// Errors of keys and key sets.
var (
	// ErrInvalidKeySet means a key set or one of its keys breaks a rule of the format.
	ErrInvalidKeySet = errors.New("invalid key set")
	// ErrUnknownAlgorithm means a key names an algorithm this version of the format does not have.
	ErrUnknownAlgorithm = errors.New("unknown algorithm")
	// ErrKeyNotValid means a key may not be believed for a record issued at the time asked about.
	ErrKeyNotValid = errors.New("key not valid at the time of issue")
)

// NewKey builds the key set entry of a public key: the key type, the member that carries the key,
// and the fingerprint follow from the algorithm. The entry is checked before it is returned. To
// mark a key compromised, set Status and CompromisedSince on the result and call Validate again.
func NewKey(keyID string, algorithm Algorithm, publicKey []byte, status Status, notBefore, notAfter time.Time) (Key, error) {
	key := Key{
		KeyID:       keyID,
		Algorithm:   algorithm,
		Status:      status,
		NotBefore:   notBefore.UTC(),
		NotAfter:    notAfter.UTC(),
		Fingerprint: fingerprintOf(publicKey),
	}
	encodedKey := encodeSegment(publicKey)
	switch algorithm {
	case AlgorithmEd25519:
		key.KeyType, key.Curve, key.X = KeyTypeOKP, CurveEd25519, encodedKey
	case AlgorithmMLDSA65:
		key.KeyType, key.Pub = KeyTypeAKP, encodedKey
	default:
		return Key{}, fmt.Errorf("new key: %w: %w", ErrInvalidKeySet, ErrUnknownAlgorithm)
	}
	if err := key.Validate(); err != nil {
		return Key{}, fmt.Errorf("new key: %w", err)
	}
	return key, nil
}

// fingerprintOf names the hash of a public key's bytes.
func fingerprintOf(publicKey []byte) string {
	return namedSHA256(publicKey)
}

// RecordHash is the hash of a signed record, the one definition of it: "sha256:" and the lowercase hex of
// the SHA-256 of the record's exact bytes, in the spelling of a fingerprint. The bytes are those of the JWS in its JSON
// serialization as the route returns them to the caller (the string of the member receipt, not its payload and not a
// parsed copy), and nothing is stripped, trimmed or normalized. The service writes the hash as the item of the anchor
// table before it answers, the daily file lists it, and a reviewer who holds the record works the same hash out of
// the bytes it kept, so that the file shows the record existed on that day. The record's random id (a receipt's jti, a
// signed answer's check_id) is in the bytes, so the hash cannot be guessed. The one thing a reader of a file must take
// care of is a line break that a file or a terminal puts after the record: it is not part of the record, and the hash
// is of the record without it.
func RecordHash(record []byte) string {
	return namedSHA256(record)
}

// namedSHA256 writes the SHA-256 of some bytes with the name of the hash, as a fingerprint and a record
// hash are written.
func namedSHA256(data []byte) string {
	digest := sha256.Sum256(data)
	return fingerprintPrefix + hex.EncodeToString(digest[:])
}

// Validate checks one entry on its own: the key id, the algorithm with its key type and member, the
// length and the encoding of the public key, that the public key is not a weak one (publicKeyBytes), the fingerprint
// (recomputed, so a hand-edited key cannot keep a stale one), the status and the dates.
func (key Key) Validate() error {
	if err := validateKeyID(key.KeyID); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidKeySet, err)
	}
	publicKey, err := key.publicKeyBytes()
	if err != nil {
		return err
	}
	if key.Fingerprint != fingerprintOf(publicKey) {
		return fmt.Errorf("%w: the fingerprint is not the hash of the public key", ErrInvalidKeySet)
	}
	return key.validateLifecycle()
}

// publicKeyBytes checks that the algorithm, key type, curve and member agree, and returns the
// decoded public key at its exact length. An ML-DSA-65 key is also parsed, so a key that is not a
// point of the scheme is refused here and not at the first signature, and a weak key (an Ed25519 point of
// small order or a second spelling of one, an ML-DSA-65 t1 with too many small coefficients) is refused too.
func (key Key) publicKeyBytes() ([]byte, error) {
	switch key.Algorithm {
	case AlgorithmEd25519:
		if key.KeyType != KeyTypeOKP || key.Curve != CurveEd25519 || key.Pub != "" || key.X == "" {
			return nil, fmt.Errorf("%w: an %s key is kty %s with crv %s and the public key in x", ErrInvalidKeySet, AlgorithmEd25519, KeyTypeOKP, CurveEd25519)
		}
		publicKey, err := decodePublicKey(key.X, ed25519PublicKeyLength, "x")
		if err != nil {
			return nil, err
		}
		// The weak-key rule an agent's key gets (VerifyDetached) holds for a key of the key set too: a key set that lists
		// a point of small order is one a checker must refuse where it is parsed, since a signature can be made under it without a
		// private key.
		if err := refuseWeakEd25519Key(publicKey); err != nil {
			return nil, err
		}
		return publicKey, nil
	case AlgorithmMLDSA65:
		if key.KeyType != KeyTypeAKP || key.Curve != "" || key.X != "" || key.Pub == "" {
			return nil, fmt.Errorf("%w: an %s key is kty %s with the public key in pub", ErrInvalidKeySet, AlgorithmMLDSA65, KeyTypeAKP)
		}
		publicKey, err := decodePublicKey(key.Pub, mldsa65PublicKeyLength, "pub")
		if err != nil {
			return nil, err
		}
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), publicKey); err != nil {
			return nil, fmt.Errorf("%w: pub is not an %s public key: %w", ErrInvalidKeySet, AlgorithmMLDSA65, err)
		}
		// And the rule on t1, for the same reason.
		if err := refuseWeakMLDSA65Key(publicKey); err != nil {
			return nil, err
		}
		return publicKey, nil
	default:
		return nil, fmt.Errorf("%w: %w", ErrInvalidKeySet, ErrUnknownAlgorithm)
	}
}

// decodePublicKey decodes a base64url member and checks its length.
func decodePublicKey(encoded string, wantLength int, member string) ([]byte, error) {
	publicKey, err := decodeSegment(encoded)
	if err != nil {
		// The segment error is not wrapped: it wraps ErrMalformed, which means a record and not a key set.
		return nil, fmt.Errorf("%w: member %s is not base64url without padding or line breaks", ErrInvalidKeySet, member)
	}
	if len(publicKey) != wantLength {
		return nil, fmt.Errorf("%w: member %s is %d bytes, want %d", ErrInvalidKeySet, member, len(publicKey), wantLength)
	}
	return publicKey, nil
}

// validateLifecycle checks the status and the dates of a key.
func (key Key) validateLifecycle() error {
	switch key.Status {
	case StatusActive, StatusNext, StatusRetired, StatusCompromised:
	default:
		return fmt.Errorf("%w: status is not one of active, next, retired and compromised", ErrInvalidKeySet)
	}
	if key.NotBefore.IsZero() || key.NotAfter.IsZero() {
		return fmt.Errorf("%w: not_before and not_after are both required", ErrInvalidKeySet)
	}
	if !key.NotBefore.Before(key.NotAfter) {
		return fmt.Errorf("%w: not_before is not before not_after", ErrInvalidKeySet)
	}
	isCompromised := key.Status == StatusCompromised
	if isCompromised && key.CompromisedSince.IsZero() {
		return fmt.Errorf("%w: a compromised key needs compromised_since", ErrInvalidKeySet)
	}
	if !isCompromised && !key.CompromisedSince.IsZero() {
		return fmt.Errorf("%w: compromised_since is only for a compromised key", ErrInvalidKeySet)
	}
	return nil
}

// validAt reports whether a record issued at issuedAt may be believed as signed by the key: the
// time is inside not_before to not_after, both ends included, and, for a compromised key, before
// compromised_since. The status is not asked: a retired key still counts for what it signed.
func (key Key) validAt(issuedAt time.Time) error {
	if issuedAt.Before(key.NotBefore) || issuedAt.After(key.NotAfter) {
		return fmt.Errorf("%w: the record was issued outside the key's not_before to not_after", ErrKeyNotValid)
	}
	if key.Status == StatusCompromised && !issuedAt.Before(key.CompromisedSince) {
		return fmt.Errorf("%w: the record was issued at or after the key's compromised_since", ErrKeyNotValid)
	}
	return nil
}

// verifySignature checks one signature over message with the key. The algorithm is the key's own.
func (key Key) verifySignature(message, signature []byte) error {
	publicKey, err := key.publicKeyBytes()
	if err != nil {
		return err
	}
	switch key.Algorithm {
	case AlgorithmEd25519:
		if !ed25519.Verify(publicKey, message, signature) {
			return ErrBadSignature
		}
		return nil
	case AlgorithmMLDSA65:
		parsedKey, err := mldsa.NewPublicKey(mldsa.MLDSA65(), publicKey)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidKeySet, err)
		}
		if err := mldsa.Verify(parsedKey, message, signature, nil); err != nil {
			return ErrBadSignature
		}
		return nil
	default:
		return fmt.Errorf("%w: %w", ErrInvalidKeySet, ErrUnknownAlgorithm)
	}
}

// Lookup returns the key with the id. The id is compared as it is, with no case folding.
func (keySet KeySet) Lookup(keyID string) (Key, bool) {
	for _, key := range keySet.Keys {
		if key.KeyID == keyID {
			return key, true
		}
	}
	return Key{}, false
}

// Validate checks every key and that no key id is used twice, and that no public key is listed under two key ids, whatever
// the status of either: the fingerprint is the hash of the public key, and Validate has checked that it is,
// so two entries with one fingerprint are one key. An empty set is refused: a checker that was handed no keys must say so, not
// find that nothing verifies.
func (keySet KeySet) Validate() error {
	if len(keySet.Keys) == 0 {
		return fmt.Errorf("%w: the set has no keys", ErrInvalidKeySet)
	}
	seen := make(map[string]struct{}, len(keySet.Keys))
	seenKeys := make(map[string]struct{}, len(keySet.Keys))
	for index, key := range keySet.Keys {
		if err := key.Validate(); err != nil {
			return fmt.Errorf("key %d of the set: %w", index, err)
		}
		if _, isDuplicate := seen[key.KeyID]; isDuplicate {
			return fmt.Errorf("key %d of the set: %w: its kid is used by an earlier key", index, ErrInvalidKeySet)
		}
		if _, isListed := seenKeys[key.Fingerprint]; isListed {
			return fmt.Errorf("key %d of the set: %w: its public key is listed under another kid already", index, ErrInvalidKeySet)
		}
		seen[key.KeyID] = struct{}{}
		seenKeys[key.Fingerprint] = struct{}{}
	}
	return nil
}

// ParseKeySet reads the key set file: one JSON document, with no member this version does not
// know (the file decides what a signature is believed for, so a misspelt compromised_since must
// not be ignored), no member name in another case or twice in one object, every key valid, no
// key id used twice and no public key listed under two key ids (KeySet.Validate).
func ParseKeySet(data []byte) (KeySet, error) {
	if len(data) > maxKeySetBytes {
		return KeySet{}, fmt.Errorf("%w: the file is %d bytes, the limit is %d", ErrInvalidKeySet, len(data), maxKeySetBytes)
	}
	if err := checkKeySetNames(data); err != nil {
		return KeySet{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var keySet KeySet
	if err := decoder.Decode(&keySet); err != nil {
		return KeySet{}, fmt.Errorf("%w: reading the file: %w", ErrInvalidKeySet, err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return KeySet{}, fmt.Errorf("%w: data after the JSON document", ErrInvalidKeySet)
	}
	if err := keySet.Validate(); err != nil {
		return KeySet{}, err
	}
	return keySet, nil
}

// keySetMemberKeys is the one member of the key set document.
const keySetMemberKeys = "keys"

// keyMemberNames are the members a key set entry may have: the json names of Key's fields.
var keyMemberNames = []string{
	"kid", "alg", "kty", "crv", "x", "pub", "status", "not_before", "not_after", "compromised_since", "fingerprint",
}

// checkKeySetNames reads the member names of the file as they are written, which the struct
// decoder does not do: it matches a name in any case and keeps the last of two, so `Not_After`
// after `not_after` would set the date that a reader of the file does not see. Each name must be
// one this version knows, in its exact case, and appear once in its object. The errors of
// decodeObject are not wrapped: they wrap ErrMalformed, which means a record and not a key set.
func checkKeySetNames(data []byte) error {
	members, err := decodeObject(data)
	if err != nil {
		return fmt.Errorf("%w: the file is not one JSON object with unique member names", ErrInvalidKeySet)
	}
	for name := range members {
		if name != keySetMemberKeys {
			return fmt.Errorf("%w: the file has a member this version does not know", ErrInvalidKeySet)
		}
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(members[keySetMemberKeys], &entries); err != nil {
		return fmt.Errorf("%w: %s is not an array", ErrInvalidKeySet, keySetMemberKeys)
	}
	for index, entry := range entries {
		entryMembers, err := decodeObject(entry)
		if err != nil {
			return fmt.Errorf("key %d of the set: %w: not a JSON object with unique member names", index, ErrInvalidKeySet)
		}
		for name := range entryMembers {
			if !slices.Contains(keyMemberNames, name) {
				return fmt.Errorf("key %d of the set: %w: a member this version does not know", index, ErrInvalidKeySet)
			}
		}
	}
	return nil
}

// validateKeyID checks a key id: 1 to 64 characters from letters, digits, dot, underscore and
// hyphen, so that it is safe to put in a header, a file name or a log line.
func validateKeyID(keyID string) error {
	if keyID == "" || len(keyID) > maxKeyIDLength {
		return fmt.Errorf("%w: length %d, want 1 to %d", ErrInvalidKeyID, len(keyID), maxKeyIDLength)
	}
	for _, character := range keyID {
		isAllowed := character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' ||
			character == '.' || character == '_' || character == '-'
		if !isAllowed {
			return fmt.Errorf("%w: it has a character outside letters, digits, dot, underscore and hyphen", ErrInvalidKeyID)
		}
	}
	return nil
}
