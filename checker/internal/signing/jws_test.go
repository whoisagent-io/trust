package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// testRecordType is the typ of the records these tests sign.
const testRecordType = "whoisagent-test+jws"

// The key window of the test keys, and the time the test records are issued at, inside it.
var (
	testWindowStart = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	testWindowEnd   = time.Date(2027, 12, 1, 0, 0, 0, 0, time.UTC)
	testIssuedAt    = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
)

// testKeys holds a signer for each of two Ed25519 keys and two ML-DSA-65 keys, from seeds that
// are fixed, derived from a label, and signed nothing real.
type testKeys struct {
	ed, edOther *Ed25519Signer
	ml, mlOther *MLDSA65Signer
}

// testSeedOf derives a 32-byte test seed from a label.
func testSeedOf(label string) []byte {
	digest := sha256.Sum256([]byte("whoisagent test seed " + label))
	return digest[:]
}

func newTestKeys(tb testing.TB) testKeys {
	tb.Helper()
	var keys testKeys
	var err error
	if keys.ed, err = NewEd25519Signer("ed-1", testSeedOf("ed-1")); err != nil {
		tb.Fatalf("NewEd25519Signer ed-1: %v", err)
	}
	if keys.edOther, err = NewEd25519Signer("ed-2", testSeedOf("ed-2")); err != nil {
		tb.Fatalf("NewEd25519Signer ed-2: %v", err)
	}
	if keys.ml, err = NewMLDSA65Signer("ml-1", testSeedOf("ml-1")); err != nil {
		tb.Fatalf("NewMLDSA65Signer ml-1: %v", err)
	}
	if keys.mlOther, err = NewMLDSA65Signer("ml-2", testSeedOf("ml-2")); err != nil {
		tb.Fatalf("NewMLDSA65Signer ml-2: %v", err)
	}
	return keys
}

// publicSigner is a signer that can also give its public key, which both concrete signers do.
type publicSigner interface {
	Signer
	PublicKey() []byte
}

// testKeyOf makes the key set entry of a signer.
func testKeyOf(tb testing.TB, signer publicSigner, status Status, notBefore, notAfter time.Time) Key {
	tb.Helper()
	key, err := NewKey(signer.KeyID(), signer.Algorithm(), signer.PublicKey(), status, notBefore, notAfter)
	if err != nil {
		tb.Fatalf("NewKey %s: %v", signer.KeyID(), err)
	}
	return key
}

// keySet is the set of the four test keys, all active in the test window.
func (keys testKeys) keySet(tb testing.TB) KeySet {
	tb.Helper()
	return KeySet{Keys: []Key{
		testKeyOf(tb, keys.ed, StatusActive, testWindowStart, testWindowEnd),
		testKeyOf(tb, keys.ml, StatusActive, testWindowStart, testWindowEnd),
		testKeyOf(tb, keys.edOther, StatusActive, testWindowStart, testWindowEnd),
		testKeyOf(tb, keys.mlOther, StatusActive, testWindowStart, testWindowEnd),
	}}
}

// testPayloadAt is a payload issued at a time.
func testPayloadAt(issuedAt time.Time) []byte {
	return []byte(fmt.Sprintf(`{"v":1,"iat":%d,"note":"a test record"}`, issuedAt.Unix()))
}

// signedRecord signs the test payload with the signers, as a receipt would be.
func signedRecord(tb testing.TB, signers ...Signer) []byte {
	tb.Helper()
	record, err := Sign(testPayloadAt(testIssuedAt), testRecordType, signers...)
	if err != nil {
		tb.Fatalf("Sign: %v", err)
	}
	return record
}

// signWithHeader signs the payload with the protected header exactly as given, which Sign would not
// write: a header with another alg than the key's, or an unknown kid.
func signWithHeader(tb testing.TB, signer Signer, headerJSON string, payload []byte) jwsSignature {
	tb.Helper()
	signature, err := signSegments(signer, []byte(headerJSON), encodeSegment(payload))
	if err != nil {
		tb.Fatalf("signSegments: %v", err)
	}
	return signature
}

// assembleRecord writes a JWS from signatures that were made separately.
func assembleRecord(tb testing.TB, payload []byte, signatures ...jwsSignature) []byte {
	tb.Helper()
	record, err := json.Marshal(jwsEnvelope{Payload: encodeSegment(payload), Signatures: signatures})
	if err != nil {
		tb.Fatalf("marshal record: %v", err)
	}
	return record
}

// rewriteRecord reads a record Sign made, lets edit change it, and writes it again.
func rewriteRecord(tb testing.TB, record []byte, edit func(*jwsEnvelope)) []byte {
	tb.Helper()
	var envelope jwsEnvelope
	if err := json.Unmarshal(record, &envelope); err != nil {
		tb.Fatalf("read record: %v", err)
	}
	edit(&envelope)
	rewritten, err := json.Marshal(envelope)
	if err != nil {
		tb.Fatalf("marshal record: %v", err)
	}
	return rewritten
}

// protectedHeaderJSON is the protected header JSON of a test signature.
func protectedHeaderJSON(algorithm Algorithm, keyID, typ string) string {
	return fmt.Sprintf(`{"alg":%q,"kid":%q,"typ":%q}`, algorithm, keyID, typ)
}

// requireRefusal fails unless err is a refusal that wraps want, and says which rule did refuse.
func requireRefusal(t *testing.T, err, want error) {
	t.Helper()
	if err == nil {
		t.Fatalf("Verify accepted the record, want %v", want)
	}
	if !errors.Is(err, want) {
		t.Fatalf("Verify refused with %v, want an error wrapping %v", err, want)
	}
}

func TestSignThenVerifyAcceptsBothSignatures(t *testing.T) {
	keys := newTestKeys(t)
	keySet := keys.keySet(t)

	for _, order := range []struct {
		name    string
		signers []Signer
		wantIDs []string
	}{
		{name: "Ed25519 first", signers: []Signer{keys.ed, keys.ml}, wantIDs: []string{"ed-1", "ml-1"}},
		{name: "ML-DSA-65 first", signers: []Signer{keys.ml, keys.ed}, wantIDs: []string{"ml-1", "ed-1"}},
	} {
		t.Run(order.name, func(t *testing.T) {
			record := signedRecord(t, order.signers...)
			verified, err := Verify(record, keySet, PolicyV1(testRecordType))
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if !bytes.Equal(verified.Payload, testPayloadAt(testIssuedAt)) {
				t.Errorf("payload = %q, want the signed bytes", verified.Payload)
			}
			if verified.Typ != testRecordType {
				t.Errorf("typ = %q, want %q", verified.Typ, testRecordType)
			}
			if !verified.IssuedAt.Equal(testIssuedAt) {
				t.Errorf("issued at %v, want %v", verified.IssuedAt, testIssuedAt)
			}
			if strings.Join(verified.KeyIDs, ",") != strings.Join(order.wantIDs, ",") {
				t.Errorf("key ids = %v, want %v", verified.KeyIDs, order.wantIDs)
			}
		})
	}
}

func TestSignWritesTheSigningInputOfRFC7515(t *testing.T) {
	keys := newTestKeys(t)
	record := signedRecord(t, keys.ed, keys.ml)

	var envelope jwsEnvelope
	if err := json.Unmarshal(record, &envelope); err != nil {
		t.Fatalf("read record: %v", err)
	}
	if len(envelope.Signatures) != 2 {
		t.Fatalf("%d signatures, want 2", len(envelope.Signatures))
	}
	if envelope.Payload != encodeSegment(testPayloadAt(testIssuedAt)) {
		t.Error("the payload segment is not the base64url of the payload bytes")
	}
	wantHeaders := []string{
		`{"alg":"Ed25519","kid":"ed-1","typ":"whoisagent-test+jws"}`,
		`{"alg":"ML-DSA-65","kid":"ml-1","typ":"whoisagent-test+jws"}`,
	}
	for index, signature := range envelope.Signatures {
		protected, err := decodeSegment(signature.Protected)
		if err != nil {
			t.Fatalf("signature %d: protected header: %v", index, err)
		}
		if string(protected) != wantHeaders[index] {
			t.Errorf("signature %d: protected header = %s, want %s", index, protected, wantHeaders[index])
		}
	}

	// The two signatures check against the signing input with the standard library alone, so a
	// checker in another language that follows RFC 7515 gets the same answer.
	signingInputText := []byte(signingInput(envelope.Signatures[0].Protected, envelope.Payload))
	edSignature, err := decodeSegment(envelope.Signatures[0].Signature)
	if err != nil {
		t.Fatalf("Ed25519 signature: %v", err)
	}
	if !ed25519.Verify(keys.ed.PublicKey(), signingInputText, edSignature) {
		t.Error("the Ed25519 signature is not over BASE64URL(protected) || '.' || BASE64URL(payload)")
	}
	mlInput := []byte(signingInput(envelope.Signatures[1].Protected, envelope.Payload))
	mlSignature, err := decodeSegment(envelope.Signatures[1].Signature)
	if err != nil {
		t.Fatalf("ML-DSA-65 signature: %v", err)
	}
	mlPublicKey, err := mldsa.NewPublicKey(mldsa.MLDSA65(), keys.ml.PublicKey())
	if err != nil {
		t.Fatalf("ML-DSA-65 public key: %v", err)
	}
	if err := mldsa.Verify(mlPublicKey, mlInput, mlSignature, nil); err != nil {
		t.Errorf("the ML-DSA-65 signature is not over the signing input with an empty context: %v", err)
	}
}

func TestSignRefusesInputItCannotSign(t *testing.T) {
	keys := newTestKeys(t)
	payload := testPayloadAt(testIssuedAt)
	cases := []struct {
		name     string
		typ      string
		critical map[string]any
		signers  []Signer
	}{
		{name: "no signer", typ: testRecordType},
		{name: "no typ", signers: []Signer{keys.ed}},
		{name: "a crit name RFC 7515 defines", typ: testRecordType, critical: map[string]any{"kid": "x"}, signers: []Signer{keys.ed}},
		{name: "an empty crit name", typ: testRecordType, critical: map[string]any{"": 1}, signers: []Signer{keys.ed}},
		{name: "a nil signer", typ: testRecordType, signers: []Signer{keys.ed, nil}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := SignWithCrit(payload, tc.typ, tc.critical, tc.signers...); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("SignWithCrit error = %v, want %v", err, ErrInvalidInput)
			}
		})
	}
}

func TestVerifyRefusesATamperedPayload(t *testing.T) {
	keys := newTestKeys(t)
	record := signedRecord(t, keys.ed, keys.ml)
	tampered := testPayloadAt(testIssuedAt)
	tampered = bytes.Replace(tampered, []byte("a test record"), []byte("a test recorD"), 1)
	changed := rewriteRecord(t, record, func(envelope *jwsEnvelope) { envelope.Payload = encodeSegment(tampered) })

	_, err := Verify(changed, keys.keySet(t), PolicyV1(testRecordType))
	requireRefusal(t, err, ErrBadSignature)
}

func TestVerifyRefusesABadSignature(t *testing.T) {
	keys := newTestKeys(t)
	record := signedRecord(t, keys.ed, keys.ml)
	for index, name := range []string{"Ed25519", "ML-DSA-65"} {
		t.Run(name, func(t *testing.T) {
			changed := rewriteRecord(t, record, func(envelope *jwsEnvelope) {
				signature, err := decodeSegment(envelope.Signatures[index].Signature)
				if err != nil {
					t.Fatalf("decode signature: %v", err)
				}
				signature[len(signature)/2] ^= 0x01
				envelope.Signatures[index].Signature = encodeSegment(signature)
			})
			_, err := Verify(changed, keys.keySet(t), PolicyV1(testRecordType))
			requireRefusal(t, err, ErrBadSignature)
		})
	}
}

func TestVerifyRefusesASwappedAlg(t *testing.T) {
	keys := newTestKeys(t)
	payload := testPayloadAt(testIssuedAt)
	mlSignature := signWithHeader(t, keys.ml, protectedHeaderJSON(AlgorithmMLDSA65, "ml-1", testRecordType), payload)

	cases := []struct {
		name      string
		algorithm Algorithm
	}{
		{name: "the other algorithm of the policy", algorithm: AlgorithmMLDSA65},
		{name: "the deprecated EdDSA name", algorithm: "EdDSA"},
		{name: "an algorithm of no key", algorithm: "RS256"},
		{name: "the name in lower case", algorithm: "ed25519"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The signature is a real one by the real key, so only the key set can refuse it.
			swapped := signWithHeader(t, keys.ed, protectedHeaderJSON(tc.algorithm, "ed-1", testRecordType), payload)
			record := assembleRecord(t, payload, swapped, mlSignature)
			_, err := Verify(record, keys.keySet(t), PolicyV1(testRecordType))
			requireRefusal(t, err, ErrAlgorithmMismatch)
		})
	}
}

func TestVerifyRefusesAnUnknownKeyID(t *testing.T) {
	keys := newTestKeys(t)
	payload := testPayloadAt(testIssuedAt)
	mlSignature := signWithHeader(t, keys.ml, protectedHeaderJSON(AlgorithmMLDSA65, "ml-1", testRecordType), payload)

	for _, keyID := range []string{"ed-9", "ED-1", "ed-1 "} {
		t.Run(keyID, func(t *testing.T) {
			stranger := signWithHeader(t, keys.ed, protectedHeaderJSON(AlgorithmEd25519, keyID, testRecordType), payload)
			record := assembleRecord(t, payload, stranger, mlSignature)
			_, err := Verify(record, keys.keySet(t), PolicyV1(testRecordType))
			requireRefusal(t, err, ErrUnknownKeyID)
		})
	}
}

func TestVerifyRefusesAnUnknownCrit(t *testing.T) {
	keys := newTestKeys(t)
	critical := map[string]any{"x-new-rule": true}
	record, err := SignWithCrit(testPayloadAt(testIssuedAt), testRecordType, critical, keys.ed, keys.ml)
	if err != nil {
		t.Fatalf("SignWithCrit: %v", err)
	}

	t.Run("a version that does not understand the parameter refuses", func(t *testing.T) {
		_, err := Verify(record, keys.keySet(t), PolicyV1(testRecordType))
		requireRefusal(t, err, ErrUnknownCrit)
	})

	t.Run("a policy that names the parameter accepts the same record", func(t *testing.T) {
		policy := PolicyV1(testRecordType)
		policy.UnderstoodCrit = []string{"x-new-rule"}
		if _, err := Verify(record, keys.keySet(t), policy); err != nil {
			t.Fatalf("Verify with the parameter understood: %v", err)
		}
	})

	t.Run("an unknown member that crit does not list is ignored", func(t *testing.T) {
		payload := testPayloadAt(testIssuedAt)
		withExtra := `{"alg":"Ed25519","kid":"ed-1","typ":"` + testRecordType + `","x-extra":1}`
		edSignature := signWithHeader(t, keys.ed, withExtra, payload)
		mlSignature := signWithHeader(t, keys.ml, protectedHeaderJSON(AlgorithmMLDSA65, "ml-1", testRecordType), payload)
		record := assembleRecord(t, payload, edSignature, mlSignature)
		if _, err := Verify(record, keys.keySet(t), PolicyV1(testRecordType)); err != nil {
			t.Fatalf("Verify with an extra header member: %v", err)
		}
	})
}

func TestVerifyRefusesACritThatIsNotWellFormed(t *testing.T) {
	keys := newTestKeys(t)
	payload := testPayloadAt(testIssuedAt)
	mlSignature := signWithHeader(t, keys.ml, protectedHeaderJSON(AlgorithmMLDSA65, "ml-1", testRecordType), payload)
	prefix := `{"alg":"Ed25519","kid":"ed-1","typ":"` + testRecordType + `"`

	cases := []struct {
		name   string
		header string
		policy func(*Policy)
	}{
		{name: "an empty list", header: prefix + `,"crit":[]}`},
		{name: "not a list", header: prefix + `,"crit":"x-new-rule","x-new-rule":1}`},
		{name: "a name RFC 7515 defines", header: prefix + `,"crit":["typ"]}`},
		{
			name:   "a name the header does not have",
			header: prefix + `,"crit":["x-new-rule"]}`,
			policy: func(policy *Policy) { policy.UnderstoodCrit = []string{"x-new-rule"} },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			edSignature := signWithHeader(t, keys.ed, tc.header, payload)
			record := assembleRecord(t, payload, edSignature, mlSignature)
			policy := PolicyV1(testRecordType)
			if tc.policy != nil {
				tc.policy(&policy)
			}
			_, err := Verify(record, keys.keySet(t), policy)
			requireRefusal(t, err, ErrMalformed)
		})
	}
}

func TestVerifyRefusesOneMissingSignature(t *testing.T) {
	keys := newTestKeys(t)
	cases := []struct {
		name    string
		signers []Signer
	}{
		{name: "Ed25519 alone", signers: []Signer{keys.ed}},
		{name: "ML-DSA-65 alone", signers: []Signer{keys.ml}},
		{name: "a third signature", signers: []Signer{keys.ed, keys.ml, keys.edOther}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Verify(signedRecord(t, tc.signers...), keys.keySet(t), PolicyV1(testRecordType))
			requireRefusal(t, err, ErrPolicy)
		})
	}

	t.Run("no signatures", func(t *testing.T) {
		record := []byte(`{"payload":"` + encodeSegment(testPayloadAt(testIssuedAt)) + `","signatures":[]}`)
		_, err := Verify(record, keys.keySet(t), PolicyV1(testRecordType))
		requireRefusal(t, err, ErrPolicy)
	})
}

func TestVerifyRefusesTwoSignaturesOfOneAlgorithm(t *testing.T) {
	keys := newTestKeys(t)
	cases := []struct {
		name    string
		signers []Signer
	}{
		{name: "two Ed25519 keys", signers: []Signer{keys.ed, keys.edOther}},
		{name: "two ML-DSA-65 keys", signers: []Signer{keys.ml, keys.mlOther}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Both keys are in the set and both signatures verify: only the policy refuses.
			_, err := Verify(signedRecord(t, tc.signers...), keys.keySet(t), PolicyV1(testRecordType))
			requireRefusal(t, err, ErrPolicy)
		})
	}
}

func TestVerifyRefusesOneKeyIDTwice(t *testing.T) {
	keys := newTestKeys(t)
	cases := []struct {
		name    string
		signers []Signer
	}{
		{name: "the Ed25519 key twice", signers: []Signer{keys.ed, keys.ed}},
		{name: "the ML-DSA-65 key twice", signers: []Signer{keys.ml, keys.ml}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Verify(signedRecord(t, tc.signers...), keys.keySet(t), PolicyV1(testRecordType))
			requireRefusal(t, err, ErrDuplicateKeyID)
		})
	}
}

func TestVerifyRefusesAKeyOutsideItsValidity(t *testing.T) {
	keys := newTestKeys(t)
	record := signedRecord(t, keys.ed, keys.ml)
	hour := time.Hour

	// A key is replaced in the set by the same key with another status or other dates.
	type change struct {
		name    string
		replace func(tb testing.TB, signer publicSigner) Key
		on      string // "ed" or "ml": which key of the pair is changed
		wantErr error  // nil means the record is accepted
	}
	window := func(status Status, notBefore, notAfter time.Time) func(testing.TB, publicSigner) Key {
		return func(tb testing.TB, signer publicSigner) Key {
			return testKeyOf(tb, signer, status, notBefore, notAfter)
		}
	}
	compromisedSince := func(since time.Time) func(testing.TB, publicSigner) Key {
		return func(tb testing.TB, signer publicSigner) Key {
			key := testKeyOf(tb, signer, StatusActive, testWindowStart, testWindowEnd)
			key.Status, key.CompromisedSince = StatusCompromised, since
			if err := key.Validate(); err != nil {
				tb.Fatalf("compromised key: %v", err)
			}
			return key
		}
	}
	cases := []change{
		{name: "Ed25519 key not yet valid", on: "ed", replace: window(StatusActive, testIssuedAt.Add(hour), testWindowEnd), wantErr: ErrKeyNotValid},
		{name: "Ed25519 key expired", on: "ed", replace: window(StatusRetired, testWindowStart, testIssuedAt.Add(-hour)), wantErr: ErrKeyNotValid},
		{name: "ML-DSA-65 key not yet valid", on: "ml", replace: window(StatusNext, testIssuedAt.Add(hour), testWindowEnd), wantErr: ErrKeyNotValid},
		{name: "ML-DSA-65 key expired", on: "ml", replace: window(StatusRetired, testWindowStart, testIssuedAt.Add(-time.Second)), wantErr: ErrKeyNotValid},
		{name: "Ed25519 key compromised before the record", on: "ed", replace: compromisedSince(testIssuedAt.Add(-hour)), wantErr: ErrKeyNotValid},
		{name: "ML-DSA-65 key compromised at the instant of the record", on: "ml", replace: compromisedSince(testIssuedAt), wantErr: ErrKeyNotValid},
		{name: "retired key, record inside its window", on: "ed", replace: window(StatusRetired, testWindowStart, testWindowEnd)},
		{name: "record at the first instant of the window", on: "ed", replace: window(StatusActive, testIssuedAt, testWindowEnd)},
		{name: "record at the last instant of the window", on: "ml", replace: window(StatusRetired, testWindowStart, testIssuedAt)},
		{name: "compromised key, record before the compromise", on: "ed", replace: compromisedSince(testIssuedAt.Add(time.Second))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keySet := keys.keySet(t)
			signer, position := publicSigner(keys.ed), 0
			if tc.on == "ml" {
				signer, position = keys.ml, 1
			}
			keySet.Keys[position] = tc.replace(t, signer)
			_, err := Verify(record, keySet, PolicyV1(testRecordType))
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				return
			}
			requireRefusal(t, err, tc.wantErr)
		})
	}
}

func TestVerifyJudgesKeysAtTheIssueTimeAndNotTheCurrentTime(t *testing.T) {
	keys := newTestKeys(t)
	// A record issued in 2024 by keys that were valid then, and retired since: it verifies.
	issuedAt := time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC)
	record, err := Sign(testPayloadAt(issuedAt), testRecordType, keys.ed, keys.ml)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	keySet := KeySet{Keys: []Key{
		testKeyOf(t, keys.ed, StatusRetired, time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2024, 12, 31, 0, 0, 0, 0, time.UTC)),
		testKeyOf(t, keys.ml, StatusRetired, time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2024, 12, 31, 0, 0, 0, 0, time.UTC)),
	}}
	if _, err := Verify(record, keySet, PolicyV1(testRecordType)); err != nil {
		t.Fatalf("Verify of a record signed by retired keys: %v", err)
	}
}

func TestVerifyRefusesAWrongTyp(t *testing.T) {
	keys := newTestKeys(t)
	t.Run("the caller expects another typ", func(t *testing.T) {
		record := signedRecord(t, keys.ed, keys.ml)
		_, err := Verify(record, keys.keySet(t), PolicyV1("whoisagent-other+jws"))
		requireRefusal(t, err, ErrTypeMismatch)
	})
	t.Run("the signatures disagree on typ", func(t *testing.T) {
		payload := testPayloadAt(testIssuedAt)
		edSignature := signWithHeader(t, keys.ed, protectedHeaderJSON(AlgorithmEd25519, "ed-1", testRecordType), payload)
		mlSignature := signWithHeader(t, keys.ml, protectedHeaderJSON(AlgorithmMLDSA65, "ml-1", "whoisagent-other+jws"), payload)
		record := assembleRecord(t, payload, edSignature, mlSignature)
		policy := PolicyV1("")
		_, err := Verify(record, keys.keySet(t), policy)
		requireRefusal(t, err, ErrTypeMismatch)
	})
	t.Run("a policy with no typ accepts any typ the signatures share", func(t *testing.T) {
		record := signedRecord(t, keys.ed, keys.ml)
		if _, err := Verify(record, keys.keySet(t), PolicyV1("")); err != nil {
			t.Fatalf("Verify: %v", err)
		}
	})
}

func TestVerifyRefusesAPayloadWithoutAUsableIat(t *testing.T) {
	keys := newTestKeys(t)
	cases := []struct {
		name    string
		payload string
	}{
		{name: "no iat", payload: `{"v":1}`},
		{name: "iat as a string", payload: `{"iat":"1797681600"}`},
		{name: "iat with a fraction", payload: `{"iat":1797681600.5}`},
		{name: "iat in exponent form", payload: `{"iat":1.7976816e9}`},
		{name: "iat twice", payload: `{"iat":1797681600,"iat":1}`},
		{name: "a payload that is not an object", payload: `[1797681600]`},
		{name: "a payload that is not JSON", payload: `not json`},
		{name: "data after the object", payload: `{"iat":1797681600} {}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			record, err := Sign([]byte(tc.payload), testRecordType, keys.ed, keys.ml)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			_, err = Verify(record, keys.keySet(t), PolicyV1(testRecordType))
			requireRefusal(t, err, ErrNoIssuedAt)
			if errors.Is(err, ErrMalformed) {
				t.Fatalf("Verify error = %v also says the record is malformed, and its signatures verified", err)
			}
		})
	}

	t.Run("white space around the members is fine", func(t *testing.T) {
		record, err := Sign([]byte(fmt.Sprintf("{ \"iat\" : %d }", testIssuedAt.Unix())), testRecordType, keys.ed, keys.ml)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		if _, err := Verify(record, keys.keySet(t), PolicyV1(testRecordType)); err != nil {
			t.Fatalf("Verify: %v", err)
		}
	})
}

func TestVerifyRefusesRecordsOfTheWrongShape(t *testing.T) {
	keys := newTestKeys(t)
	valid := signedRecord(t, keys.ed, keys.ml)
	payload := testPayloadAt(testIssuedAt)
	mlHeader := protectedHeaderJSON(AlgorithmMLDSA65, "ml-1", testRecordType)

	signWith := func(headerJSON string) jwsSignature { return signWithHeader(t, keys.ed, headerJSON, payload) }
	otherSignature := signWithHeader(t, keys.ml, mlHeader, payload)
	assembleWith := func(first jwsSignature) []byte { return assembleRecord(t, payload, first, otherSignature) }

	cases := []struct {
		name   string
		record []byte
		want   error
	}{
		{name: "empty input", record: nil, want: ErrMalformed},
		{name: "not JSON", record: []byte("eyJhbGciOi"), want: ErrMalformed},
		{name: "a JSON array", record: []byte(`[]`), want: ErrMalformed},
		{name: "data after the record", record: append(bytes.Clone(valid), []byte(` {}`)...), want: ErrMalformed},
		{name: "the record twice", record: append(bytes.Clone(valid), valid...), want: ErrMalformed},
		{
			name:   "the flattened serialization",
			record: []byte(`{"payload":"e30","protected":"e30","signature":"AA"}`),
			want:   ErrMalformed,
		},
		{
			name: "an unprotected header member",
			record: rewriteRawRecord(t, valid, func(signature map[string]any) {
				signature["header"] = map[string]any{"alg": "Ed25519"}
			}),
			want: ErrMalformed,
		},
		{
			name:   "a member name twice in the record",
			record: []byte(strings.Replace(string(valid), `"payload":`, `"payload":"e30","payload":`, 1)),
			want:   ErrMalformed,
		},
		{
			name:   "a member name twice in the protected header",
			record: assembleWith(signWith(`{"alg":"Ed25519","alg":"ML-DSA-65","kid":"ed-1","typ":"` + testRecordType + `"}`)),
			want:   ErrMalformed,
		},
		{
			name:   "a member name in the wrong case",
			record: assembleWith(signWith(`{"ALG":"Ed25519","kid":"ed-1","typ":"` + testRecordType + `"}`)),
			want:   ErrMalformed,
		},
		{name: "no alg", record: assembleWith(signWith(`{"kid":"ed-1","typ":"` + testRecordType + `"}`)), want: ErrMalformed},
		{name: "no kid", record: assembleWith(signWith(`{"alg":"Ed25519","typ":"` + testRecordType + `"}`)), want: ErrMalformed},
		{name: "no typ", record: assembleWith(signWith(`{"alg":"Ed25519","kid":"ed-1"}`)), want: ErrMalformed},
		{name: "kid that is not a string", record: assembleWith(signWith(`{"alg":"Ed25519","kid":1,"typ":"` + testRecordType + `"}`)), want: ErrMalformed},
		{name: "a protected header that is not an object", record: assembleWith(signWith(`["Ed25519"]`)), want: ErrMalformed},
		{
			name: "a protected header over its limit",
			record: assembleWith(signWith(
				`{"alg":"Ed25519","kid":"ed-1","typ":"` + testRecordType + `","pad":"` + strings.Repeat("a", maxProtectedHeaderBytes) + `"}`)),
			want: ErrMalformed,
		},
		{
			name: "a base64url segment with padding",
			record: rewriteRecord(t, valid, func(envelope *jwsEnvelope) {
				envelope.Payload += "="
			}),
			want: ErrMalformed,
		},
		{
			name: "a base64url segment with a line break",
			record: rewriteRecord(t, valid, func(envelope *jwsEnvelope) {
				envelope.Signatures[0].Signature = envelope.Signatures[0].Signature[:8] + "\n" + envelope.Signatures[0].Signature[8:]
			}),
			want: ErrMalformed,
		},
		{
			name: "a base64url segment with a plus sign",
			record: rewriteRecord(t, valid, func(envelope *jwsEnvelope) {
				envelope.Signatures[0].Signature = "+" + envelope.Signatures[0].Signature[1:]
			}),
			want: ErrMalformed,
		},
		{
			// The 64 bytes of an Ed25519 signature take 86 characters, and the last one carries 4
			// bits that no byte holds. Setting one keeps the bytes: only a strict decoder refuses it.
			name: "a base64url segment with a trailing bit set",
			record: rewriteRecord(t, valid, func(envelope *jwsEnvelope) {
				const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
				signature := envelope.Signatures[0].Signature
				last := strings.IndexByte(alphabet, signature[len(signature)-1])
				envelope.Signatures[0].Signature = signature[:len(signature)-1] + string(alphabet[last|1])
			}),
			want: ErrMalformed,
		},
		{
			name:   "signatures that are not an array",
			record: []byte(`{"payload":"` + encodeSegment(payload) + `","signatures":{}}`),
			want:   ErrMalformed,
		},
		{name: "a payload that is not a string", record: []byte(`{"payload":1,"signatures":[]}`), want: ErrMalformed},
		// A valid record padded with white space, which the parser would read: only the limit refuses it.
		{name: "a record over its limit", record: append(bytes.Clone(valid), bytes.Repeat([]byte(" "), maxRecordBytes)...), want: ErrMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Verify(tc.record, keys.keySet(t), PolicyV1(testRecordType))
			requireRefusal(t, err, tc.want)
		})
	}
}

// rewriteRawRecord changes the first signature entry of a record as a loose JSON object, so that
// a test can add a member the typed envelope has no field for.
func rewriteRawRecord(tb testing.TB, record []byte, edit func(signature map[string]any)) []byte {
	tb.Helper()
	var envelope map[string]any
	if err := json.Unmarshal(record, &envelope); err != nil {
		tb.Fatalf("read record: %v", err)
	}
	signatures, isList := envelope["signatures"].([]any)
	if !isList || len(signatures) == 0 {
		tb.Fatal("the record has no signatures")
	}
	first, isObject := signatures[0].(map[string]any)
	if !isObject {
		tb.Fatal("the first signature is not an object")
	}
	edit(first)
	rewritten, err := json.Marshal(envelope)
	if err != nil {
		tb.Fatalf("marshal record: %v", err)
	}
	return rewritten
}

func TestVerifyIgnoresMembersItDoesNotKnow(t *testing.T) {
	keys := newTestKeys(t)
	record := rewriteRawRecord(t, signedRecord(t, keys.ed, keys.ml), func(signature map[string]any) {
		signature["x-future"] = "ignored"
	})
	if _, err := Verify(record, keys.keySet(t), PolicyV1(testRecordType)); err != nil {
		t.Fatalf("Verify with an unknown member of a signature: %v", err)
	}
	topLevel := bytes.Replace(signedRecord(t, keys.ed, keys.ml), []byte(`{"payload":`), []byte(`{"x-future":["ignored"],"payload":`), 1)
	if _, err := Verify(topLevel, keys.keySet(t), PolicyV1(testRecordType)); err != nil {
		t.Fatalf("Verify with an unknown member of the record: %v", err)
	}
}

func TestVerifyRefusesAnInvalidKeySetAndAPolicyThatAsksForNothing(t *testing.T) {
	keys := newTestKeys(t)
	record := signedRecord(t, keys.ed, keys.ml)

	if _, err := Verify(record, KeySet{}, PolicyV1(testRecordType)); !errors.Is(err, ErrInvalidKeySet) {
		t.Errorf("an empty key set: error = %v, want %v", err, ErrInvalidKeySet)
	}
	duplicated := keys.keySet(t)
	duplicated.Keys = append(duplicated.Keys, duplicated.Keys[0])
	if _, err := Verify(record, duplicated, PolicyV1(testRecordType)); !errors.Is(err, ErrInvalidKeySet) {
		t.Errorf("a key id twice: error = %v, want %v", err, ErrInvalidKeySet)
	}
	if _, err := Verify(record, keys.keySet(t), Policy{Typ: testRecordType}); !errors.Is(err, ErrPolicy) {
		t.Errorf("a policy with no algorithm: error = %v, want %v", err, ErrPolicy)
	}
}

func TestVerifyRefusesASignatureOfAnotherRecordsKey(t *testing.T) {
	// A signature made by a key that is not the one the header names: the kid and alg are right,
	// the key behind them is not.
	keys := newTestKeys(t)
	payload := testPayloadAt(testIssuedAt)
	forged := signWithHeader(t, keys.edOther, protectedHeaderJSON(AlgorithmEd25519, "ed-1", testRecordType), payload)
	genuine := signWithHeader(t, keys.ml, protectedHeaderJSON(AlgorithmMLDSA65, "ml-1", testRecordType), payload)
	_, err := Verify(assembleRecord(t, payload, forged, genuine), keys.keySet(t), PolicyV1(testRecordType))
	requireRefusal(t, err, ErrBadSignature)
}

func TestVerifyErrorsNameARuleAndNotTheRecord(t *testing.T) {
	keys := newTestKeys(t)
	payload := testPayloadAt(testIssuedAt)
	secretKeyID := "attacker-chosen-kid"
	stranger := signWithHeader(t, keys.ed, protectedHeaderJSON(AlgorithmEd25519, secretKeyID, testRecordType), payload)
	genuine := signWithHeader(t, keys.ml, protectedHeaderJSON(AlgorithmMLDSA65, "ml-1", testRecordType), payload)
	_, err := Verify(assembleRecord(t, payload, stranger, genuine), keys.keySet(t), PolicyV1(testRecordType))
	if err == nil || strings.Contains(err.Error(), secretKeyID) {
		t.Fatalf("error = %v, want a refusal that does not quote the record's kid", err)
	}
}
