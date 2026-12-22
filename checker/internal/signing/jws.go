package signing

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The members of the JSON serialization and of a protected header (RFC 7515, sections 4 and 7.2.1).
const (
	memberPayload    = "payload"
	memberSignatures = "signatures"
	memberProtected  = "protected"
	memberSignature  = "signature"
	memberHeader     = "header"

	headerAlgorithm = "alg"
	headerKeyID     = "kid"
	headerType      = "typ"
	headerCritical  = "crit"

	payloadIssuedAt = "iat"
)

// Limits on what Verify reads, so that a hostile record costs a bounded amount of work.
const (
	// maxRecordBytes bounds a whole JWS. A receipt is a few KB and both signatures take about 6 KB.
	maxRecordBytes = 256 << 10
	// maxProtectedHeaderBytes bounds a decoded protected header.
	maxProtectedHeaderBytes = 4 << 10
)

// registeredHeaderNames are the header parameters RFC 7515 (section 4.1) defines. A `crit` list
// must not name one (section 4.1.11).
var registeredHeaderNames = []string{
	headerAlgorithm, "jku", "jwk", headerKeyID, "x5u", "x5c", "x5t", "x5t#S256", headerType, "cty", headerCritical,
}

// segmentEncoding is base64url with no padding, and no trailing bits that a decoder would drop
// (RFC 7515, section 2), so that one signed value has one text.
var segmentEncoding = base64.RawURLEncoding.Strict()

// Errors of Sign and Verify. Each rule has its own, so that a caller and a test can tell which one
// refused a record. None carries a value from the record: an error names the rule and a position,
// and at most the one character, quoted, at which a JSON syntax error stopped.
var (
	// ErrInvalidInput means Sign was called with no signer, no typ or a bad crit name.
	ErrInvalidInput = errors.New("invalid input")
	// ErrMalformed means the text is not a JWS of the form this package reads.
	ErrMalformed = errors.New("malformed record")
	// ErrUnknownKeyID means a signature names a kid that is not in the key set.
	ErrUnknownKeyID = errors.New("kid not in the key set")
	// ErrAlgorithmMismatch means a header's alg is not the algorithm the key set gives its kid.
	ErrAlgorithmMismatch = errors.New("alg is not the algorithm of the key")
	// ErrUnknownCrit means crit names a header parameter this version does not understand.
	ErrUnknownCrit = errors.New("crit names a parameter that is not understood")
	// ErrPolicy means the signatures are not the set the policy requires.
	ErrPolicy = errors.New("signatures do not meet the policy")
	// ErrDuplicateKeyID means two signatures name the same kid.
	ErrDuplicateKeyID = errors.New("one kid signed twice")
	// ErrTypeMismatch means the typ is not the one asked for, or the signatures disagree on it.
	ErrTypeMismatch = errors.New("typ is not the expected one")
	// ErrBadSignature means a signature does not verify.
	ErrBadSignature = errors.New("signature does not verify")
	// ErrNoIssuedAt means the payload has no iat that is an integer NumericDate.
	ErrNoIssuedAt = errors.New("payload has no valid iat")
)

// Policy is the rule a record must meet beyond its format. It is separate from the
// format: if Ed25519 is broken, a later policy can require ML-DSA-65 alone without a new format.
type Policy struct {
	// Typ is the record type every signature must carry, for example a receipt's. Empty accepts any
	// typ, as long as the signatures agree.
	Typ string
	// RequiredAlgorithms is the set of algorithms the record must be signed with: exactly one
	// signature for each, by different keys, and no other signature.
	RequiredAlgorithms []Algorithm
	// UnderstoodCrit lists the header parameters a crit list may name. Version 1 understands none.
	UnderstoodCrit []string
}

// PolicyV1 is the policy of version 1 of the format: exactly two signatures, one Ed25519 and one
// ML-DSA-65, by two different keys, both verifying, so that a forger of one algorithm alone never
// passes. typ is the record type the caller expects.
func PolicyV1(typ string) Policy {
	return Policy{Typ: typ, RequiredAlgorithms: []Algorithm{AlgorithmEd25519, AlgorithmMLDSA65}}
}

// Verified is what a record that passed Verify says.
type Verified struct {
	// Payload is the signed bytes, exactly as the signers had them.
	Payload []byte
	// Typ is the record type every signature carried.
	Typ string
	// IssuedAt is the payload's iat, the time the keys were judged at.
	IssuedAt time.Time
	// KeyIDs lists the kid of each signature, in the order of the record.
	KeyIDs []string
}

// jwsEnvelope and jwsSignature are the JSON serialization as Sign writes it.
type jwsEnvelope struct {
	Payload    string         `json:"payload"`
	Signatures []jwsSignature `json:"signatures"`
}

type jwsSignature struct {
	Protected string `json:"protected"`
	Signature string `json:"signature"`
}

// Sign signs payload, byte for byte, once with each signer, and returns the JWS in the JSON
// serialization. Each signature has its own protected header with alg, kid and typ. Sign does not
// apply a policy: Verify does.
func Sign(payload []byte, typ string, signers ...Signer) ([]byte, error) {
	return SignWithCrit(payload, typ, nil, signers...)
}

// SignWithCrit is Sign for a record that carries header parameters a checker must understand
// (the format's rule on critical header parameters): each name in critical is written into every protected header with its value, and
// listed in `crit`. A checker that does not understand a name refuses the record.
func SignWithCrit(payload []byte, typ string, critical map[string]any, signers ...Signer) ([]byte, error) {
	if typ == "" {
		return nil, fmt.Errorf("sign: %w: typ is empty", ErrInvalidInput)
	}
	if len(signers) == 0 || slices.Contains(signers, nil) {
		return nil, fmt.Errorf("sign: %w: no signer, or a nil one", ErrInvalidInput)
	}
	for name := range critical {
		if name == "" || slices.Contains(registeredHeaderNames, name) {
			return nil, fmt.Errorf("sign: %w: a crit name is empty or one that RFC 7515 defines", ErrInvalidInput)
		}
	}
	payloadSegment := encodeSegment(payload)
	envelope := jwsEnvelope{Payload: payloadSegment, Signatures: make([]jwsSignature, 0, len(signers))}
	for index, signer := range signers {
		protectedHeader, err := encodeProtectedHeader(signer.Algorithm(), signer.KeyID(), typ, critical)
		if err != nil {
			return nil, fmt.Errorf("sign: header of signature %d: %w", index, err)
		}
		signature, err := signSegments(signer, protectedHeader, payloadSegment)
		if err != nil {
			return nil, fmt.Errorf("sign: signature %d: %w", index, err)
		}
		envelope.Signatures = append(envelope.Signatures, signature)
	}
	record, err := json.Marshal(envelope)
	if err != nil {
		return nil, fmt.Errorf("sign: write the record: %w", err)
	}
	return record, nil
}

// encodeProtectedHeader writes the header JSON of one signature. The members are written in the
// order encoding/json sorts them, which is also the order the checker's tests expect.
func encodeProtectedHeader(algorithm Algorithm, keyID, typ string, critical map[string]any) ([]byte, error) {
	header := map[string]any{
		headerAlgorithm: algorithm,
		headerKeyID:     keyID,
		headerType:      typ,
	}
	if len(critical) > 0 {
		header[headerCritical] = slices.Sorted(maps.Keys(critical))
		maps.Copy(header, critical)
	}
	encoded, err := json.Marshal(header)
	if err != nil {
		return nil, fmt.Errorf("write the protected header: %w", err)
	}
	return encoded, nil
}

// signSegments signs the JWS signing input, BASE64URL(protected) "." BASE64URL(payload) (RFC 7515,
// section 5.1), for the protected header as given. Tests give it headers that Sign would not write.
func signSegments(signer Signer, protectedHeader []byte, payloadSegment string) (jwsSignature, error) {
	protectedSegment := encodeSegment(protectedHeader)
	signature, err := signer.Sign([]byte(signingInput(protectedSegment, payloadSegment)))
	if err != nil {
		return jwsSignature{}, err
	}
	return jwsSignature{Protected: protectedSegment, Signature: encodeSegment(signature)}, nil
}

// signingInput joins the two segments the way RFC 7515 signs them.
func signingInput(protectedSegment, payloadSegment string) string {
	return protectedSegment + "." + payloadSegment
}

func encodeSegment(data []byte) string {
	return segmentEncoding.EncodeToString(data)
}

// decodeSegment decodes one base64url segment. A decoder skips carriage returns and line feeds, so
// they are refused here: the signature covers the text of the segment, and two texts must not
// stand for one value.
func decodeSegment(segment string) ([]byte, error) {
	if strings.ContainsAny(segment, "\r\n") {
		return nil, fmt.Errorf("%w: a line break in a base64url segment", ErrMalformed)
	}
	decoded, err := segmentEncoding.DecodeString(segment)
	if err != nil {
		return nil, fmt.Errorf("%w: base64url: %w", ErrMalformed, err)
	}
	return decoded, nil
}

// protectedHeader is the part of a signature's protected header that Verify reads.
type protectedHeader struct {
	algorithm Algorithm
	keyID     string
	typ       string
	critical  []string
	members   map[string]json.RawMessage
}

// parsedSignature is one entry of `signatures`, with its protected header read.
type parsedSignature struct {
	protectedSegment string
	signature        []byte
	header           protectedHeader
}

// Verify checks a JWS in the JSON serialization against a key set and a policy.
//
// It takes each key's algorithm from the key set by kid, and refuses a header that names another
// alg, a kid that is not in the set and a crit entry the policy does not understand. The policy
// decides how many signatures there must be, and by which algorithms. Every signature must verify,
// and each key must be valid at the payload's iat, which is read only after the signatures verify.
// The first rule that fails is the error, and it wraps one of this package's sentinels.
func Verify(jws []byte, keySet KeySet, policy Policy) (Verified, error) {
	if len(policy.RequiredAlgorithms) == 0 {
		return Verified{}, fmt.Errorf("verify: %w: the policy requires no algorithm", ErrPolicy)
	}
	if err := keySet.Validate(); err != nil {
		return Verified{}, fmt.Errorf("verify: %w", err)
	}
	payloadSegment, payload, signatureEntries, err := splitEnvelope(jws, len(policy.RequiredAlgorithms))
	if err != nil {
		return Verified{}, fmt.Errorf("verify: %w", err)
	}
	signatures := make([]parsedSignature, len(signatureEntries))
	keys := make([]Key, len(signatureEntries))
	for index, entry := range signatureEntries {
		if signatures[index], err = parseSignature(entry); err != nil {
			return Verified{}, fmt.Errorf("verify: signature %d: %w", index, err)
		}
		if keys[index], err = resolveKey(signatures[index].header, keySet, policy); err != nil {
			return Verified{}, fmt.Errorf("verify: signature %d: %w", index, err)
		}
	}
	if err := checkSignatureSet(signatures, policy); err != nil {
		return Verified{}, fmt.Errorf("verify: %w", err)
	}
	for index, signature := range signatures {
		message := []byte(signingInput(signature.protectedSegment, payloadSegment))
		if err := keys[index].verifySignature(message, signature.signature); err != nil {
			return Verified{}, fmt.Errorf("verify: signature %d: %w", index, err)
		}
	}
	issuedAt, err := readIssuedAt(payload)
	if err != nil {
		return Verified{}, fmt.Errorf("verify: %w", err)
	}
	keyIDs := make([]string, len(keys))
	for index, key := range keys {
		if err := key.validAt(issuedAt); err != nil {
			return Verified{}, fmt.Errorf("verify: signature %d: %w", index, err)
		}
		keyIDs[index] = key.KeyID
	}
	return Verified{Payload: payload, Typ: signatures[0].header.typ, IssuedAt: issuedAt, KeyIDs: keyIDs}, nil
}

// splitEnvelope reads the JSON serialization: the payload, and the entries of `signatures`, as many
// as the policy asks for. The flattened serialization (a top-level `signature`) has no `signatures`
// and is refused, and members this version does not know are ignored (RFC 7515, section 7.2.1).
func splitEnvelope(jws []byte, wantSignatures int) (payloadSegment string, payload []byte, entries []json.RawMessage, err error) {
	if len(jws) > maxRecordBytes {
		return "", nil, nil, fmt.Errorf("%w: the record is %d bytes, the limit is %d", ErrMalformed, len(jws), maxRecordBytes)
	}
	members, err := decodeObject(jws)
	if err != nil {
		return "", nil, nil, err
	}
	if payloadSegment, err = stringMember(members, memberPayload); err != nil {
		return "", nil, nil, err
	}
	if payload, err = decodeSegment(payloadSegment); err != nil {
		return "", nil, nil, err
	}
	rawSignatures, hasSignatures := members[memberSignatures]
	if !hasSignatures {
		return "", nil, nil, fmt.Errorf("%w: no %s member (only the general serialization is read)", ErrMalformed, memberSignatures)
	}
	if err := json.Unmarshal(rawSignatures, &entries); err != nil {
		return "", nil, nil, fmt.Errorf("%w: %s is not an array", ErrMalformed, memberSignatures)
	}
	if len(entries) != wantSignatures {
		return "", nil, nil, fmt.Errorf("%w: the policy needs %d signatures, the record has %d", ErrPolicy, wantSignatures, len(entries))
	}
	return payloadSegment, payload, entries, nil
}

// parseSignature reads one entry of `signatures`. Only the protected header is read for alg and
// kid, so an unprotected `header` is refused: it would be a place a downstream reader could take
// an algorithm from that no signature covers.
func parseSignature(entry json.RawMessage) (parsedSignature, error) {
	members, err := decodeObject(entry)
	if err != nil {
		return parsedSignature{}, err
	}
	if _, hasUnprotectedHeader := members[memberHeader]; hasUnprotectedHeader {
		return parsedSignature{}, fmt.Errorf("%w: an unprotected %s member", ErrMalformed, memberHeader)
	}
	protectedSegment, err := stringMember(members, memberProtected)
	if err != nil {
		return parsedSignature{}, err
	}
	signatureSegment, err := stringMember(members, memberSignature)
	if err != nil {
		return parsedSignature{}, err
	}
	protectedBytes, err := decodeSegment(protectedSegment)
	if err != nil {
		return parsedSignature{}, err
	}
	if len(protectedBytes) > maxProtectedHeaderBytes {
		return parsedSignature{}, fmt.Errorf("%w: the protected header is %d bytes, the limit is %d", ErrMalformed, len(protectedBytes), maxProtectedHeaderBytes)
	}
	signature, err := decodeSegment(signatureSegment)
	if err != nil {
		return parsedSignature{}, err
	}
	header, err := parseProtectedHeader(protectedBytes)
	if err != nil {
		return parsedSignature{}, err
	}
	return parsedSignature{protectedSegment: protectedSegment, signature: signature, header: header}, nil
}

// parseProtectedHeader reads alg, kid, typ and crit from the header JSON. A member name is matched
// exactly and may appear once (RFC 7515, section 4: a duplicate name is a refusal).
func parseProtectedHeader(headerJSON []byte) (protectedHeader, error) {
	members, err := decodeObject(headerJSON)
	if err != nil {
		return protectedHeader{}, err
	}
	algorithm, err := stringMember(members, headerAlgorithm)
	if err != nil {
		return protectedHeader{}, err
	}
	keyID, err := stringMember(members, headerKeyID)
	if err != nil {
		return protectedHeader{}, err
	}
	typ, err := stringMember(members, headerType)
	if err != nil {
		return protectedHeader{}, err
	}
	header := protectedHeader{algorithm: Algorithm(algorithm), keyID: keyID, typ: typ, members: members}
	if rawCritical, hasCritical := members[headerCritical]; hasCritical {
		if err := json.Unmarshal(rawCritical, &header.critical); err != nil || len(header.critical) == 0 {
			return protectedHeader{}, fmt.Errorf("%w: crit is not a non-empty array of names", ErrMalformed)
		}
	}
	return header, nil
}

// resolveKey finds the key a signature names and checks the header against it: every crit name is
// understood, the kid is in the set, and the alg is the one the set gives that key.
func resolveKey(header protectedHeader, keySet KeySet, policy Policy) (Key, error) {
	if err := checkCritical(header, policy); err != nil {
		return Key{}, err
	}
	key, isKnown := keySet.Lookup(header.keyID)
	if !isKnown {
		return Key{}, ErrUnknownKeyID
	}
	if header.algorithm != key.Algorithm {
		return Key{}, ErrAlgorithmMismatch
	}
	return key, nil
}

// checkCritical refuses a crit entry that is registered, that the policy does not understand, or
// that has no member in the header.
func checkCritical(header protectedHeader, policy Policy) error {
	for _, name := range header.critical {
		if slices.Contains(registeredHeaderNames, name) {
			return fmt.Errorf("%w: crit names a parameter RFC 7515 defines", ErrMalformed)
		}
		if !slices.Contains(policy.UnderstoodCrit, name) {
			return ErrUnknownCrit
		}
		if _, isPresent := header.members[name]; !isPresent {
			return fmt.Errorf("%w: crit names a parameter the header does not have", ErrMalformed)
		}
	}
	return nil
}

// checkSignatureSet applies the policy to the signatures as a set: no kid twice, one typ for all
// (the policy's, if it names one), and exactly the required algorithms, each once.
func checkSignatureSet(signatures []parsedSignature, policy Policy) error {
	seenKeyIDs := make(map[string]struct{}, len(signatures))
	seenAlgorithms := make(map[Algorithm]struct{}, len(signatures))
	for index, signature := range signatures {
		header := signature.header
		if _, isRepeated := seenKeyIDs[header.keyID]; isRepeated {
			return fmt.Errorf("signature %d: %w", index, ErrDuplicateKeyID)
		}
		seenKeyIDs[header.keyID] = struct{}{}
		if header.typ != signatures[0].header.typ || (policy.Typ != "" && header.typ != policy.Typ) {
			return fmt.Errorf("signature %d: %w", index, ErrTypeMismatch)
		}
		if !slices.Contains(policy.RequiredAlgorithms, header.algorithm) {
			return fmt.Errorf("signature %d: %w: its algorithm is not one the policy requires", index, ErrPolicy)
		}
		if _, isRepeated := seenAlgorithms[header.algorithm]; isRepeated {
			return fmt.Errorf("signature %d: %w: its algorithm already signed", index, ErrPolicy)
		}
		seenAlgorithms[header.algorithm] = struct{}{}
	}
	return nil
}

// readIssuedAt reads iat from the payload: a JSON object whose iat is an integer count of seconds
// since the Unix epoch (a NumericDate, RFC 7519, section 2). The payload is read only after its
// signatures verified, so an iat that no key signed cannot pick a key. Whoever holds the seeds can
// still sign any iat, which the daily file of record hashes answers, not Verify.
func readIssuedAt(payload []byte) (time.Time, error) {
	members, err := decodeObject(payload)
	if err != nil {
		// Not wrapped: the error wraps ErrMalformed, and this record's envelope and signatures are sound.
		return time.Time{}, fmt.Errorf("%w: the payload is not a JSON object with unique member names", ErrNoIssuedAt)
	}
	rawIssuedAt, hasIssuedAt := members[payloadIssuedAt]
	if !hasIssuedAt {
		return time.Time{}, fmt.Errorf("%w: the payload has no %s", ErrNoIssuedAt, payloadIssuedAt)
	}
	seconds, err := strconv.ParseInt(string(rawIssuedAt), 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %s is not an integer", ErrNoIssuedAt, payloadIssuedAt)
	}
	return time.Unix(seconds, 0).UTC(), nil
}

// decodeObject reads one JSON object into its members, as raw JSON. It refuses what encoding/json
// alone would let through: a name that appears twice (the decoder keeps the last), anything after
// the object, and anything that is not an object. Names are matched exactly, with no case folding.
func decodeObject(data []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	opening, err := decoder.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: not JSON: %w", ErrMalformed, err)
	}
	if delimiter, isDelimiter := opening.(json.Delim); !isDelimiter || delimiter != '{' {
		return nil, fmt.Errorf("%w: not a JSON object", ErrMalformed)
	}
	members := make(map[string]json.RawMessage)
	for decoder.More() {
		nameToken, err := decoder.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: reading a member name: %w", ErrMalformed, err)
		}
		name, isString := nameToken.(string)
		if !isString {
			return nil, fmt.Errorf("%w: a member name is not a string", ErrMalformed)
		}
		if _, isRepeated := members[name]; isRepeated {
			return nil, fmt.Errorf("%w: a member name appears twice", ErrMalformed)
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, fmt.Errorf("%w: reading a member value: %w", ErrMalformed, err)
		}
		members[name] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, fmt.Errorf("%w: the object does not close: %w", ErrMalformed, err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: data after the JSON object", ErrMalformed)
	}
	return members, nil
}

// stringMember reads a member that must be a non-empty JSON string.
func stringMember(members map[string]json.RawMessage, name string) (string, error) {
	raw, isPresent := members[name]
	if !isPresent {
		return "", fmt.Errorf("%w: no %s member", ErrMalformed, name)
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil || value == "" {
		return "", fmt.Errorf("%w: %s is not a non-empty string", ErrMalformed, name)
	}
	return value, nil
}
