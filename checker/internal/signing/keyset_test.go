package signing

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestKeySetKeepsEachPublicKeyInTheMemberItsKeyTypeDefines(t *testing.T) {
	keys := newTestKeys(t)
	edKey := testKeyOf(t, keys.ed, StatusActive, testWindowStart, testWindowEnd)
	mlKey := testKeyOf(t, keys.ml, StatusNext, testWindowStart, testWindowEnd)

	if edKey.KeyType != KeyTypeOKP || edKey.Curve != CurveEd25519 || edKey.X == "" || edKey.Pub != "" {
		t.Errorf("Ed25519 entry = %+v, want kty OKP, crv Ed25519 and the key in x only", edKey)
	}
	if mlKey.KeyType != KeyTypeAKP || mlKey.Curve != "" || mlKey.Pub == "" || mlKey.X != "" {
		t.Errorf("ML-DSA-65 entry = %+v, want kty AKP and the key in pub only", mlKey)
	}

	written, err := json.Marshal(KeySet{Keys: []Key{edKey, mlKey}})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var loose struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(written, &loose); err != nil {
		t.Fatalf("read back: %v", err)
	}
	wantMembers := [][]string{
		{"kid", "alg", "kty", "crv", "x", "status", "not_before", "not_after", "fingerprint"},
		{"kid", "alg", "kty", "pub", "status", "not_before", "not_after", "fingerprint"},
	}
	for index, want := range wantMembers {
		if len(loose.Keys[index]) != len(want) {
			t.Errorf("entry %d has members %v, want exactly %v", index, loose.Keys[index], want)
		}
		for _, member := range want {
			if _, isPresent := loose.Keys[index][member]; !isPresent {
				t.Errorf("entry %d has no member %q", index, member)
			}
		}
	}
	if loose.Keys[0]["alg"] != "Ed25519" || loose.Keys[1]["alg"] != "ML-DSA-65" {
		t.Errorf("alg members = %v and %v, want Ed25519 and ML-DSA-65", loose.Keys[0]["alg"], loose.Keys[1]["alg"])
	}
}

func TestKeySetFingerprintIsTheNamedHashOfThePublicKeyBytes(t *testing.T) {
	keys := newTestKeys(t)
	for _, signer := range []publicSigner{keys.ed, keys.ml} {
		key := testKeyOf(t, signer, StatusActive, testWindowStart, testWindowEnd)
		digest := sha256.Sum256(signer.PublicKey())
		want := "sha256:" + hex.EncodeToString(digest[:])
		if key.Fingerprint != want {
			t.Errorf("%s fingerprint = %s, want %s", signer.KeyID(), key.Fingerprint, want)
		}
	}
}

// TestRecordHashIsTheNamedSHA256OfTheExactBytes checks the one definition of a record's hash against the published
// SHA-256 test vectors, and that it is of the bytes as they are: a line break, a space or a re-encoding of the
// same JSON is another hash, so that no reader and no writer can hash a different record than the caller got.
func TestRecordHashIsTheNamedSHA256OfTheExactBytes(t *testing.T) {
	for input, want := range map[string]string{
		"":    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"abc": "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
	} {
		if got := RecordHash([]byte(input)); got != want {
			t.Errorf("RecordHash(%q) = %s, want %s", input, got, want)
		}
	}

	record := `{"payload":"eyJ2IjoxfQ","signatures":[{"protected":"e30","signature":"c2ln"}]}`
	reencoded := `{"payload": "eyJ2IjoxfQ", "signatures": [{"protected": "e30", "signature": "c2ln"}]}`
	shape := regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	seen := map[string]string{}
	for name, text := range map[string]string{"the record": record, "with a line break": record + "\n", "with a space": record + " ", "spread out": reencoded} {
		hash := RecordHash([]byte(text))
		if !shape.MatchString(hash) {
			t.Errorf("%s: the hash %q is not sha256: and 64 lowercase hex digits", name, hash)
		}
		if other, taken := seen[hash]; taken {
			t.Errorf("%s and %s have one hash, %s", name, other, hash)
		}
		seen[hash] = name
	}

	keys := newTestKeys(t)
	key := testKeyOf(t, keys.ed, StatusActive, testWindowStart, testWindowEnd)
	if got := RecordHash(keys.ed.PublicKey()); got != key.Fingerprint {
		t.Errorf("RecordHash of a public key's bytes = %s, want the fingerprint %s: one spelling for both", got, key.Fingerprint)
	}
}

func TestKeySetRoundTripsThroughItsFile(t *testing.T) {
	keys := newTestKeys(t)
	original := keys.keySet(t)
	badSigner, err := NewEd25519Signer("ed-bad", testSeedOf("ed-bad"))
	if err != nil {
		t.Fatalf("NewEd25519Signer ed-bad: %v", err)
	}
	compromised := testKeyOf(t, badSigner, StatusActive, testWindowStart, testWindowEnd)
	compromised.Status = StatusCompromised
	compromised.CompromisedSince = testIssuedAt
	original.Keys = append(original.Keys, compromised)

	file, err := json.MarshalIndent(original, "", "  ")
	if err != nil {
		t.Fatalf("MarshalIndent: %v", err)
	}
	parsed, err := ParseKeySet(file)
	if err != nil {
		t.Fatalf("ParseKeySet: %v", err)
	}
	if len(parsed.Keys) != len(original.Keys) {
		t.Fatalf("%d keys after the round trip, want %d", len(parsed.Keys), len(original.Keys))
	}
	for index, want := range original.Keys {
		got := parsed.Keys[index]
		if got.KeyID != want.KeyID || got.Algorithm != want.Algorithm || got.Status != want.Status ||
			got.X != want.X || got.Pub != want.Pub || got.Fingerprint != want.Fingerprint ||
			!got.NotBefore.Equal(want.NotBefore) || !got.NotAfter.Equal(want.NotAfter) ||
			!got.CompromisedSince.Equal(want.CompromisedSince) {
			t.Errorf("key %d = %+v after the round trip, want %+v", index, got, want)
		}
	}
	if key, isKnown := parsed.Lookup("ed-bad"); !isKnown || key.Status != StatusCompromised {
		t.Errorf("Lookup(ed-bad) = %+v, %v, want the compromised key", key, isKnown)
	}
	if _, isKnown := parsed.Lookup("ED-1"); isKnown {
		t.Error("Lookup found a key by a kid in another case")
	}
	if _, isKnown := parsed.Lookup(""); isKnown {
		t.Error("Lookup found a key by an empty kid")
	}
}

func TestKeySetRefusesAnEntryThatBreaksARule(t *testing.T) {
	keys := newTestKeys(t)
	valid := func() Key { return testKeyOf(t, keys.ed, StatusActive, testWindowStart, testWindowEnd) }
	validML := func() Key { return testKeyOf(t, keys.ml, StatusActive, testWindowStart, testWindowEnd) }
	// A public key of the right length that is not an ML-DSA-65 key cannot exist for every string,
	// so the encoded key is changed only in ways that the length or the fingerprint catches.
	cases := []struct {
		name   string
		key    Key
		wantIn string
	}{
		{name: "an empty kid", key: func() Key { key := valid(); key.KeyID = ""; return key }(), wantIn: "key id"},
		{name: "a kid with a space", key: func() Key { key := valid(); key.KeyID = "ed 1"; return key }(), wantIn: "key id"},
		{name: "a kid of 65 characters", key: func() Key { key := valid(); key.KeyID = strings.Repeat("k", 65); return key }(), wantIn: "key id"},
		{name: "an unknown alg", key: func() Key { key := valid(); key.Algorithm = "RS256"; return key }(), wantIn: "unknown algorithm"},
		{name: "the deprecated EdDSA name", key: func() Key { key := valid(); key.Algorithm = "EdDSA"; return key }(), wantIn: "unknown algorithm"},
		{name: "an Ed25519 key with kty AKP", key: func() Key { key := valid(); key.KeyType = KeyTypeAKP; return key }(), wantIn: "kty OKP"},
		{name: "an Ed25519 key with another crv", key: func() Key { key := valid(); key.Curve = "Ed448"; return key }(), wantIn: "kty OKP"},
		{name: "an Ed25519 key in pub", key: func() Key { key := valid(); key.Pub, key.X = key.X, ""; return key }(), wantIn: "kty OKP"},
		{name: "an ML-DSA-65 key with kty OKP", key: func() Key { key := validML(); key.KeyType = KeyTypeOKP; return key }(), wantIn: "kty AKP"},
		{name: "an ML-DSA-65 key in x", key: func() Key { key := validML(); key.X, key.Pub = key.Pub, ""; return key }(), wantIn: "kty AKP"},
		{name: "an Ed25519 key of 31 bytes", key: func() Key {
			key := valid()
			key.X = encodeSegment(keys.ed.PublicKey()[:31])
			return key
		}(), wantIn: "want 32"},
		{name: "an ML-DSA-65 key of 1951 bytes", key: func() Key {
			key := validML()
			key.Pub = encodeSegment(keys.ml.PublicKey()[:1951])
			return key
		}(), wantIn: "want 1952"},
		{name: "a public key that is not base64url", key: func() Key { key := valid(); key.X = "!!!"; return key }(), wantIn: "base64url"},
		{name: "a fingerprint of another key", key: func() Key { key := valid(); key.Fingerprint = validML().Fingerprint; return key }(), wantIn: "fingerprint"},
		{name: "a fingerprint without the hash name", key: func() Key {
			key := valid()
			key.Fingerprint = strings.TrimPrefix(key.Fingerprint, "sha256:")
			return key
		}(), wantIn: "fingerprint"},
		{name: "an unknown status", key: func() Key { key := valid(); key.Status = "revoked"; return key }(), wantIn: "status"},
		{name: "no not_before", key: func() Key { key := valid(); key.NotBefore = time.Time{}; return key }(), wantIn: "not_before"},
		{name: "no not_after", key: func() Key { key := valid(); key.NotAfter = time.Time{}; return key }(), wantIn: "not_before"},
		{name: "not_after before not_before", key: func() Key { key := valid(); key.NotAfter = key.NotBefore.Add(-time.Hour); return key }(), wantIn: "not_before is not before"},
		{name: "not_after equal to not_before", key: func() Key { key := valid(); key.NotAfter = key.NotBefore; return key }(), wantIn: "not_before is not before"},
		{name: "a compromised key with no compromised_since", key: func() Key { key := valid(); key.Status = StatusCompromised; return key }(), wantIn: "compromised_since"},
		{name: "compromised_since on an active key", key: func() Key { key := valid(); key.CompromisedSince = testIssuedAt; return key }(), wantIn: "compromised_since"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.key.Validate()
			if !errors.Is(err, ErrInvalidKeySet) && !errors.Is(err, ErrInvalidKeyID) {
				t.Fatalf("Validate error = %v, want an invalid key set or key id error", err)
			}
			if !strings.Contains(err.Error(), tc.wantIn) {
				t.Fatalf("Validate error = %q, want it to say %q", err, tc.wantIn)
			}
			if errors.Is(err, ErrMalformed) {
				t.Fatalf("Validate error = %v also says a record is malformed", err)
			}
			if _, parseErr := ParseKeySet(mustMarshalKeySet(t, KeySet{Keys: []Key{tc.key}})); parseErr == nil {
				t.Fatal("ParseKeySet accepted a key set holding the entry")
			}
		})
	}
}

// mustMarshalKeySet writes a key set as its file.
func mustMarshalKeySet(tb testing.TB, keySet KeySet) []byte {
	tb.Helper()
	file, err := json.Marshal(keySet)
	if err != nil {
		tb.Fatalf("marshal key set: %v", err)
	}
	return file
}

func TestKeySetRefusesAFileThatBreaksARule(t *testing.T) {
	keys := newTestKeys(t)
	valid := mustMarshalKeySet(t, keys.keySet(t))
	duplicated := keys.keySet(t)
	duplicated.Keys[1] = testKeyOf(t, keys.ml, StatusActive, testWindowStart, testWindowEnd)
	duplicated.Keys[1].KeyID = duplicated.Keys[0].KeyID

	cases := []struct {
		name string
		file []byte
	}{
		{name: "empty", file: nil},
		{name: "not JSON", file: []byte("keys")},
		{name: "no keys member", file: []byte(`{}`)},
		{name: "an empty list of keys", file: []byte(`{"keys":[]}`)},
		{name: "a member this version does not know", file: bytes.Replace(valid, []byte(`"keys":`), []byte(`"version":2,"keys":`), 1)},
		{name: "a misspelt entry member", file: bytes.Replace(valid, []byte(`"status":`), []byte(`"stauts":`), 1)},
		{name: "an entry member this version does not know", file: bytes.Replace(valid, []byte(`"status":`), []byte(`"d":"a seed","status":`), 1)},
		// The struct decoder matches a name in any case and keeps the last of two: each of these
		// would set a value that a reader of the file does not see.
		{name: "an entry member in another case", file: bytes.Replace(valid, []byte(`"status":`), []byte(`"STATUS":`), 1)},
		{name: "an entry member twice, in two cases", file: bytes.Replace(valid, []byte(`"not_after":"2027-12-01T00:00:00Z"`), []byte(`"not_after":"2027-12-01T00:00:00Z","Not_After":"2099-01-01T00:00:00Z"`), 1)},
		{name: "an entry member twice", file: bytes.Replace(valid, []byte(`"not_after":"2027-12-01T00:00:00Z"`), []byte(`"not_after":"2027-12-01T00:00:00Z","not_after":"2099-01-01T00:00:00Z"`), 1)},
		{name: "keys twice", file: bytes.Replace(valid, []byte(`{"keys":`), []byte(`{"keys":[],"keys":`), 1)},
		{name: "keys in another case", file: bytes.Replace(valid, []byte(`{"keys":`), []byte(`{"Keys":`), 1)},
		{name: "data after the document", file: append(bytes.Clone(valid), []byte(` {}`)...)},
		// A valid file padded with white space, which the decoder would read: only the limit refuses it.
		{name: "a file over its limit", file: append(bytes.Clone(valid), bytes.Repeat([]byte(" "), maxKeySetBytes)...)},
		{name: "a kid used twice", file: mustMarshalKeySet(t, duplicated)},
		{name: "a date that is not a time", file: bytes.Replace(valid, []byte(`"2026-12-01T00:00:00Z"`), []byte(`"yesterday"`), 1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseKeySet(tc.file)
			if !errors.Is(err, ErrInvalidKeySet) {
				t.Fatalf("ParseKeySet error = %v, want %v", err, ErrInvalidKeySet)
			}
			if errors.Is(err, ErrMalformed) {
				t.Fatalf("ParseKeySet error = %v also says the record is malformed", err)
			}
		})
	}

	if _, err := ParseKeySet(valid); err != nil {
		t.Fatalf("ParseKeySet of the valid file: %v", err)
	}
}

func TestKeySetMemberNamesAreTheFieldsOfKey(t *testing.T) {
	keyType := reflect.TypeFor[Key]()
	tagged := make([]string, 0, keyType.NumField())
	for index := range keyType.NumField() {
		name, _, _ := strings.Cut(keyType.Field(index).Tag.Get("json"), ",")
		tagged = append(tagged, name)
	}
	if !slices.Equal(slices.Sorted(slices.Values(tagged)), slices.Sorted(slices.Values(keyMemberNames))) {
		t.Errorf("keyMemberNames = %v, want the json names of Key's fields %v", keyMemberNames, tagged)
	}
}

func TestKeySetNewKeyRefusesWhatItCannotDescribe(t *testing.T) {
	keys := newTestKeys(t)
	if _, err := NewKey("ed-1", "EdDSA", keys.ed.PublicKey(), StatusActive, testWindowStart, testWindowEnd); !errors.Is(err, ErrUnknownAlgorithm) {
		t.Errorf("an unknown algorithm: error = %v, want %v", err, ErrUnknownAlgorithm)
	}
	if _, err := NewKey("ed-1", AlgorithmEd25519, keys.ml.PublicKey(), StatusActive, testWindowStart, testWindowEnd); !errors.Is(err, ErrInvalidKeySet) {
		t.Errorf("a key of another algorithm: error = %v, want %v", err, ErrInvalidKeySet)
	}
	if _, err := NewKey("ed-1", AlgorithmEd25519, keys.ed.PublicKey(), StatusCompromised, testWindowStart, testWindowEnd); !errors.Is(err, ErrInvalidKeySet) {
		t.Errorf("a compromised key with no compromised_since: error = %v, want %v", err, ErrInvalidKeySet)
	}
	zone := time.FixedZone("test", 3600)
	key, err := NewKey("ed-1", AlgorithmEd25519, keys.ed.PublicKey(), StatusActive, testWindowStart.In(zone), testWindowEnd.In(zone))
	if err != nil {
		t.Fatalf("NewKey: %v", err)
	}
	if key.NotBefore.Location() != time.UTC || key.NotAfter.Location() != time.UTC {
		t.Error("NewKey did not write the dates in UTC")
	}
}

func TestSignersRefuseABadSeedOrKeyID(t *testing.T) {
	seedOf := func(length int) []byte { return bytes.Repeat([]byte{7}, length) }
	for _, length := range []int{0, 31, 33, 64} {
		if _, err := NewEd25519Signer("ed-1", seedOf(length)); !errors.Is(err, ErrInvalidSeed) {
			t.Errorf("Ed25519 seed of %d bytes: error = %v, want %v", length, err, ErrInvalidSeed)
		}
		if _, err := NewMLDSA65Signer("ml-1", seedOf(length)); !errors.Is(err, ErrInvalidSeed) {
			t.Errorf("ML-DSA-65 seed of %d bytes: error = %v, want %v", length, err, ErrInvalidSeed)
		}
	}
	for _, keyID := range []string{"", "a b", "a/b", "é", strings.Repeat("k", 65)} {
		if _, err := NewEd25519Signer(keyID, seedOf(32)); !errors.Is(err, ErrInvalidKeyID) {
			t.Errorf("Ed25519 key id %q: error = %v, want %v", keyID, err, ErrInvalidKeyID)
		}
		if _, err := NewMLDSA65Signer(keyID, seedOf(32)); !errors.Is(err, ErrInvalidKeyID) {
			t.Errorf("ML-DSA-65 key id %q: error = %v, want %v", keyID, err, ErrInvalidKeyID)
		}
	}
}

func TestSignersNameTheirKeyAndAlgorithmAndKeepTheirKeyFromTheSeed(t *testing.T) {
	seed := testSeedOf("a signer")
	var edSigner Signer
	edSigner, err := NewEd25519Signer("ed-a", seed)
	if err != nil {
		t.Fatalf("NewEd25519Signer: %v", err)
	}
	mlSigner, err := NewMLDSA65Signer("ml-a", seed)
	if err != nil {
		t.Fatalf("NewMLDSA65Signer: %v", err)
	}
	if edSigner.KeyID() != "ed-a" || edSigner.Algorithm() != AlgorithmEd25519 {
		t.Errorf("Ed25519 signer is %s %s", edSigner.KeyID(), edSigner.Algorithm())
	}
	if mlSigner.KeyID() != "ml-a" || mlSigner.Algorithm() != AlgorithmMLDSA65 {
		t.Errorf("ML-DSA-65 signer is %s %s", mlSigner.KeyID(), mlSigner.Algorithm())
	}

	// The same seed always gives the same public key, which is what lets a seed kept as a secret stand for the key.
	again, err := NewMLDSA65Signer("ml-b", seed)
	if err != nil {
		t.Fatalf("NewMLDSA65Signer again: %v", err)
	}
	if !bytes.Equal(mlSigner.PublicKey(), again.PublicKey()) {
		t.Error("one seed gave two ML-DSA-65 public keys")
	}
	if len(mlSigner.PublicKey()) != 1952 {
		t.Errorf("ML-DSA-65 public key is %d bytes, want 1952", len(mlSigner.PublicKey()))
	}
	publicKey := mlSigner.PublicKey()
	publicKey[0] ^= 0xFF
	if bytes.Equal(publicKey, mlSigner.PublicKey()) {
		t.Error("PublicKey returned the signer's own bytes, not a copy")
	}
	edKey := mustEd25519(t, seed)
	edKey.PublicKey()[0] ^= 0xFF
	if !bytes.Equal(edKey.PublicKey(), mustEd25519(t, seed).PublicKey()) {
		t.Error("changing a returned Ed25519 public key changed the signer's")
	}
}

func TestSignersKeepTheirPrivateKeyOutOfFmt(t *testing.T) {
	seed := testSeedOf("a signer")
	edSigner := mustEd25519(t, seed)
	mlSigner, err := NewMLDSA65Signer("ml-a", seed)
	if err != nil {
		t.Fatalf("NewMLDSA65Signer: %v", err)
	}
	// The forms the seed's first bytes take under the verbs: decimal in a list, and hex.
	decimal := make([]string, 0, 8)
	for _, value := range seed[:8] {
		decimal = append(decimal, strconv.Itoa(int(value)))
	}
	seedForms := []string{strings.Join(decimal, " "), hex.EncodeToString(seed[:8])}
	for _, value := range []any{edSigner, *edSigner, mlSigner, *mlSigner} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%X", "%q"} {
			printed := fmt.Sprintf(verb, value)
			if !strings.Contains(printed, "private key hidden") {
				t.Errorf("%s of a %T = %q, want the redacted form", verb, value, printed)
			}
			for _, form := range seedForms {
				if strings.Contains(strings.ToLower(printed), form) {
					t.Errorf("%s of a %T shows the seed: %q", verb, value, printed)
				}
			}
		}
	}
}

func mustEd25519(tb testing.TB, seed []byte) *Ed25519Signer {
	tb.Helper()
	signer, err := NewEd25519Signer("ed-c", seed)
	if err != nil {
		tb.Fatalf("NewEd25519Signer: %v", err)
	}
	return signer
}

func TestSignersPlatformKeyIDFollowsFromTheAlgorithmAndTheSecretVersion(t *testing.T) {
	cases := []struct {
		algorithm Algorithm
		version   int64
		want      string
	}{
		{AlgorithmEd25519, 1, "whoisagent-ed25519-v1"},
		{AlgorithmEd25519, 12, "whoisagent-ed25519-v12"},
		{AlgorithmMLDSA65, 1, "whoisagent-ml-dsa-65-v1"},
		{AlgorithmMLDSA65, 9223372036854775807, "whoisagent-ml-dsa-65-v9223372036854775807"},
	}
	for _, tc := range cases {
		got := PlatformKeyID(tc.algorithm, tc.version)
		if got != tc.want {
			t.Errorf("PlatformKeyID(%s, %d) = %q, want %q", tc.algorithm, tc.version, got, tc.want)
		}
		if err := validateKeyID(got); err != nil {
			t.Errorf("PlatformKeyID(%s, %d) = %q is not a valid key id: %v", tc.algorithm, tc.version, got, err)
		}
	}
	if PlatformKeyID(AlgorithmEd25519, 1) == PlatformKeyID(AlgorithmMLDSA65, 1) || PlatformKeyID(AlgorithmEd25519, 1) == PlatformKeyID(AlgorithmEd25519, 2) {
		t.Error("two different keys got one key id")
	}
}

// TestKeySetRefusesOnePublicKeyUnderTwoKeyIds checks that a public key listed twice
// under two kids is refused whatever the status of either entry, since a record is judged by the kid it names and one key would
// then be valid under two dates and two statuses (a compromised kid and a clean one), and a set that lists a key once under each of two
// kids of two other keys is accepted.
func TestKeySetRefusesOnePublicKeyUnderTwoKeyIds(t *testing.T) {
	keys := newTestKeys(t)
	for _, first := range []Status{StatusActive, StatusNext, StatusRetired, StatusCompromised} {
		for _, second := range []Status{StatusActive, StatusNext, StatusRetired, StatusCompromised} {
			set := KeySet{Keys: []Key{testKeyOf(t, keys.ed, StatusActive, testWindowStart, testWindowEnd)}}
			set.Keys[0].Status = first
			twin := testKeyOf(t, keys.ed, StatusActive, testWindowStart, testWindowEnd)
			twin.KeyID, twin.Status = "ed-twin", second
			for _, key := range []*Key{&set.Keys[0], &twin} {
				if key.Status == StatusCompromised {
					key.CompromisedSince = testIssuedAt
				}
			}
			set.Keys = append(set.Keys, twin)
			file, err := json.Marshal(set)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			if _, err := ParseKeySet(file); !errors.Is(err, ErrInvalidKeySet) || !strings.Contains(err.Error(), "another kid") {
				t.Errorf("one key as %s and as %s: ParseKeySet = %v, want it refused for the second kid", first, second, err)
			}
			if err := set.Validate(); !errors.Is(err, ErrInvalidKeySet) {
				t.Errorf("one key as %s and as %s: Validate = %v, want ErrInvalidKeySet", first, second, err)
			}
		}
	}
	if _, err := ParseKeySet(mustMarshalKeySet(t, keys.keySet(t))); err != nil {
		t.Errorf("a set of four different keys: ParseKeySet = %v, want it accepted", err)
	}
}

// TestKeySetRefusesAWeakKeyWhereItIsParsed checks that the rules that refuse a weak key for an agent
// (a point of small order of Ed25519, a t1 of ML-DSA-65 with more than 128 small coefficients) hold where the key set is parsed
// and where an entry is validated, so that a key set that lists such a key is refused as a whole, before any record is checked
// with it, and an entry made from a private key is not.
func TestKeySetRefusesAWeakKeyWhereItIsParsed(t *testing.T) {
	keys := newTestKeys(t)
	identity := make([]byte, ed25519PublicKeyLength)
	identity[0] = 1
	weakML := craftedMLDSA65Key(1, func(int) int { return 0 })
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), weakML); err != nil {
		t.Fatalf("the crafted key is not a public key of the scheme at all, so the test would pass for the wrong reason: %v", err)
	}
	// Each weak entry has a kid of its own, which no key of the good set uses, so that the set is refused for the weak key and not
	// for a kid used twice; the refusal must name what makes the key weak.
	for name, weak := range map[string]struct {
		key    Key
		reason string
	}{
		"the identity as an Ed25519 key": {func() Key {
			key := testKeyOf(t, keys.edOther, StatusActive, testWindowStart, testWindowEnd)
			key.KeyID, key.X, key.Fingerprint = "ed-weak", EncodeBase64URL(identity), Fingerprint(identity)
			return key
		}(), "small order"},
		"an ML-DSA-65 key with a t1 of zeros": {func() Key {
			key := testKeyOf(t, keys.mlOther, StatusActive, testWindowStart, testWindowEnd)
			key.KeyID, key.Pub, key.Fingerprint = "ml-weak", EncodeBase64URL(weakML), Fingerprint(weakML)
			return key
		}(), "t1 has"},
	} {
		if err := weak.key.Validate(); !errors.Is(err, ErrInvalidKeySet) || !strings.Contains(err.Error(), weak.reason) {
			t.Errorf("%s: Validate = %v, want ErrInvalidKeySet for %q", name, err, weak.reason)
		}
		set := keys.keySet(t)
		set.Keys = append(set.Keys, weak.key)
		if _, err := ParseKeySet(mustMarshalKeySet(t, set)); !errors.Is(err, ErrInvalidKeySet) || !strings.Contains(err.Error(), weak.reason) {
			t.Errorf("%s in a key set of good keys: ParseKeySet = %v, want the whole set refused for %q", name, err, weak.reason)
		}
	}
	if err := testKeyOf(t, keys.ed, StatusActive, testWindowStart, testWindowEnd).Validate(); err != nil {
		t.Errorf("a key made from a private key: Validate = %v", err)
	}
}
