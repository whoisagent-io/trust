package signing

import (
	"errors"
	"testing"
)

// verifyRefusals lists every error Verify may return, so the fuzz targets can tell a refusal the
// package meant from anything else.
var verifyRefusals = []error{
	ErrMalformed,
	ErrUnknownKeyID,
	ErrAlgorithmMismatch,
	ErrUnknownCrit,
	ErrPolicy,
	ErrDuplicateKeyID,
	ErrTypeMismatch,
	ErrBadSignature,
	ErrNoIssuedAt,
	ErrKeyNotValid,
	ErrInvalidKeySet,
}

// isVerifyRefusal reports whether err is one of the refusals of Verify.
func isVerifyRefusal(err error) bool {
	for _, refusal := range verifyRefusals {
		if errors.Is(err, refusal) {
			return true
		}
	}
	return false
}

// FuzzVerify feeds Verify arbitrary bytes, starting from valid and nearly valid records. It must
// never panic, must refuse with one of its own errors, and must accept only a record that has a
// payload and two signatures by two different keys, one Ed25519 and one ML-DSA-65, each valid at
// the record's iat.
func FuzzVerify(f *testing.F) {
	keys := newTestKeys(f)
	keySet := keys.keySet(f)
	policy := PolicyV1(testRecordType)
	valid := signedRecord(f, keys.ed, keys.ml)

	f.Add(valid)
	f.Add(signedRecord(f, keys.ed, keys.edOther))
	f.Add(signedRecord(f, keys.ed))
	f.Add(signedRecord(f, keys.ed, keys.ed))
	f.Add(rewriteRawRecord(f, valid, func(signature map[string]any) { signature["header"] = map[string]any{"alg": "Ed25519"} }))
	f.Add(assembleRecord(f, testPayloadAt(testIssuedAt),
		signWithHeader(f, keys.ed, protectedHeaderJSON("EdDSA", "ed-1", testRecordType), testPayloadAt(testIssuedAt)),
		signWithHeader(f, keys.ml, protectedHeaderJSON(AlgorithmMLDSA65, "ml-1", testRecordType), testPayloadAt(testIssuedAt))))
	f.Add([]byte(`{"payload":"e30","signatures":[]}`))
	f.Add([]byte(`{"payload":"e30","signature":"AA","protected":"e30"}`))
	f.Add([]byte(`{`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, record []byte) {
		verified, err := Verify(record, keySet, policy)
		if err != nil {
			if !isVerifyRefusal(err) {
				t.Fatalf("Verify returned an error that is none of its refusals: %v", err)
			}
			return
		}
		if len(verified.KeyIDs) != 2 || verified.KeyIDs[0] == verified.KeyIDs[1] {
			t.Fatalf("Verify accepted a record signed by key ids %v", verified.KeyIDs)
		}
		if verified.Typ != testRecordType || len(verified.Payload) == 0 {
			t.Fatalf("Verify accepted typ %q with a payload of %d bytes", verified.Typ, len(verified.Payload))
		}
		// The key set holds two keys of each algorithm, so two different kids alone do not show
		// that the policy held: the algorithms and the dates are read from the set again.
		signedWith := make(map[Algorithm]bool, len(verified.KeyIDs))
		for _, keyID := range verified.KeyIDs {
			key, isKnown := keySet.Lookup(keyID)
			if !isKnown {
				t.Fatalf("Verify accepted a signature by kid %q, which is not in the set", keyID)
			}
			if err := key.validAt(verified.IssuedAt); err != nil {
				t.Fatalf("Verify accepted kid %q at %v: %v", keyID, verified.IssuedAt, err)
			}
			signedWith[key.Algorithm] = true
		}
		if !signedWith[AlgorithmEd25519] || !signedWith[AlgorithmMLDSA65] {
			t.Fatalf("Verify accepted a record signed by key ids %v, not by one key of each algorithm", verified.KeyIDs)
		}
	})
}

// FuzzParseKeySet feeds ParseKeySet arbitrary bytes, starting from a valid file. It must never
// panic, must refuse with ErrInvalidKeySet, and must accept only a set that Validate accepts.
func FuzzParseKeySet(f *testing.F) {
	keys := newTestKeys(f)
	f.Add(mustMarshalKeySet(f, keys.keySet(f)))
	f.Add([]byte(`{"keys":[]}`))
	f.Add([]byte(`{"keys":[{}]}`))
	f.Add([]byte(`null`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, file []byte) {
		keySet, err := ParseKeySet(file)
		if err != nil {
			if !errors.Is(err, ErrInvalidKeySet) {
				t.Fatalf("ParseKeySet returned an error that is not ErrInvalidKeySet: %v", err)
			}
			return
		}
		if err := keySet.Validate(); err != nil {
			t.Fatalf("ParseKeySet accepted a set that Validate refuses: %v", err)
		}
	})
}
