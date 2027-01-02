package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/whoisagent-io/trust/checker/internal/signing"
)

// These tests make their own keys and records, with the signing package and the standard library alone, so that they run
// unchanged in the published copy of this program. They check the rules that the vectors cannot show for every value: how long a
// receipt may last, what an answer is compared with, the one spelling of the audience of a challenge, the key and the agent an answer
// to a challenge must be of, a file that is too large, the report when the time of the action is before the day of the record, and a
// challenge checked against the daily files.

// rulesKeys are the two keys the tests sign with, the key set that lists them, and its pins.
type rulesKeys struct {
	ed      *signing.Ed25519Signer
	ml      *signing.MLDSA65Signer
	keySet  []byte
	pinning pinSet
}

// rulesSeed makes a 32-byte seed from a label, for keys that are worth nothing.
func rulesSeed(label string) []byte {
	digest := sha256.Sum256([]byte("a test of whoisagent-check, worth nothing: " + label))
	return digest[:]
}

// newRulesKeys makes the two keys of a test, their key set, which is good for ten years from the start of 2026, and the pins that
// are the fingerprints of both.
func newRulesKeys(t *testing.T) rulesKeys {
	t.Helper()
	ed, err := signing.NewEd25519Signer("rules-test-ed25519", rulesSeed("ed25519"))
	if err != nil {
		t.Fatal(err)
	}
	ml, err := signing.NewMLDSA65Signer("rules-test-ml-dsa-65", rulesSeed("ml-dsa-65"))
	if err != nil {
		t.Fatal(err)
	}
	var set signing.KeySet
	var pins []string
	for _, signer := range []interface {
		KeyID() string
		Algorithm() signing.Algorithm
		PublicKey() []byte
	}{ed, ml} {
		key, err := signing.NewKey(signer.KeyID(), signer.Algorithm(), signer.PublicKey(), signing.StatusActive,
			time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		set.Keys = append(set.Keys, key)
		pins = append(pins, key.Fingerprint)
	}
	content, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	return rulesKeys{ed: ed, ml: ml, keySet: content, pinning: pinSet{fingerprints: pins}}
}

// sign signs a payload as a record of a type with both keys.
func (keys rulesKeys) sign(t *testing.T, payload map[string]any, typ string) []byte {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	record, err := signing.Sign(body, typ, keys.ed, keys.ml)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

// rulesAgentID is the id of the agent of the receipts of these tests.
const rulesAgentID = "wia_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"

// receipt makes a receipt that is made at a time and lasts for a number of seconds, and lists an active signing key or a retired
// one, as the service writes the members the checker reads.
func (keys rulesKeys) receipt(t *testing.T, issuedAt time.Time, lifeSeconds int64, active bool) []byte {
	t.Helper()
	return keys.receiptOf(t, rulesAgentID, issuedAt, lifeSeconds, active)
}

// receiptOf is receipt for the agent it is given, which need not be an agent id as the service writes one.
func (keys rulesKeys) receiptOf(t *testing.T, agentID string, issuedAt time.Time, lifeSeconds int64, active bool) []byte {
	t.Helper()
	status := "retired"
	if active {
		status = "active"
	}
	return keys.sign(t, map[string]any{
		"v": 1, "iss": issuerURL, "iat": issuedAt.Unix(), "exp": issuedAt.Unix() + lifeSeconds, "jti": "AAAAAAAAAAAAAAAAAAAAAA", "host": "agents.example.test",
		"domain": map[string]any{"methods": []string{"dns_txt"}}, "verified_at": "2026-12-01T09:00:00Z", "last_checked_at": "2026-12-20T06:15:30Z",
		"org_id": "org_x", "agent_id": agentID,
		"signing_keys": []map[string]any{{"alg": "Ed25519", "thumbprint": signing.Fingerprint(keys.ed.PublicKey()), "status": status, "registered_at": "2026-12-02T09:00:00Z"}},
		"statement":    "a statement",
	}, receiptType)
}

// answer makes a signed answer of a check that was refused, made at a time, with a nonce and the address member the check named
// (called or own_address, or none of them when the member is empty).
func (keys rulesKeys) answer(t *testing.T, madeAt time.Time, nonce, member, address string) []byte {
	t.Helper()
	payload := map[string]any{
		"v": 1, "iss": issuerURL, "iat": madeAt.Unix(), "check_id": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 16)), "checked_at": madeAt.UTC().Format(time.RFC3339),
		"nonce": nonce, "verified": false, "error": map[string]any{"code": "nonce_mismatch", "message": "The nonce is not the one this credential was issued for."},
	}
	if member != "" {
		payload[member] = address
	}
	return keys.sign(t, payload, answerType)
}

// passedAnswer makes a signed answer of a check that passed, made at a time, with the nonce and the address member the check named,
// as the service writes the members the checker reads.
func (keys rulesKeys) passedAnswer(t *testing.T, madeAt time.Time, nonce, member, address string) []byte {
	t.Helper()
	payload := map[string]any{
		"v": 1, "iss": issuerURL, "iat": madeAt.Unix(), "check_id": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 16)), "checked_at": madeAt.UTC().Format(time.RFC3339),
		"nonce": nonce, "verified": true, "credential_status": "valid", "relay_protection": "full",
		"agent": map[string]any{"id": rulesAgentID, "slug": "a-test-agent"}, "organization": map[string]any{"id": "org_x"},
		"endpoint": address, "endpoint_on_verified_host": false,
		"domain":    map[string]any{"host": "agents.example.test", "methods": []string{"dns_txt"}, "status": "verified", "verified_at": "2026-12-01T09:00:00Z", "last_checked_at": "2026-12-20T06:15:30Z"},
		"issued_at": "2026-12-21T08:29:00Z", "expires_at": "2026-12-21T08:34:00Z", "statement": "a statement",
	}
	if member != "" {
		payload[member] = address
	}
	return keys.sign(t, payload, answerType)
}

// writeRulesFiles writes files of a test into a new folder, by name, and returns the folder.
func writeRulesFiles(t *testing.T, files map[string][]byte) string {
	t.Helper()
	directory := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(directory, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return directory
}

// pinFlags are the --key-fingerprint flags of both keys.
func (keys rulesKeys) pinFlags() []string {
	var flags []string
	for _, fingerprint := range keys.pinning.fingerprints {
		flags = append(flags, "--key-fingerprint", fingerprint)
	}
	return flags
}

// TestPortableTheLifeOfAReceiptIsChecked checks the longest life a receipt may have, to the second: 30 days, and an hour when no
// listed key is active. A receipt that lasts longer is refused though it is signed and has not expired, and one that lasts less
// is not refused for it.
func TestPortableTheLifeOfAReceiptIsChecked(t *testing.T) {
	keys := newRulesKeys(t)
	madeAt := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	at := madeAt.Add(30 * time.Second)
	const day = 24 * 60 * 60
	for name, test := range map[string]struct {
		life    int64
		active  bool
		message string
	}{
		"an hour, with an active key":              {3600, true, ""},
		"7 days, with an active key":               {7 * day, true, ""},
		"exactly 30 days, with an active key":      {30 * day, true, ""},
		"30 days and a second, with an active key": {30*day + 1, true, "lasts 30 days at most"},
		"60 days, with an active key":              {60 * day, true, "lasts 30 days at most"},
		"a minute, with no active key":             {60, false, ""},
		"exactly an hour, with no active key":      {3600, false, ""},
		"an hour and a second, with no active key": {3601, false, "lists no active signing key, and such a receipt lasts 1 hour at most"},
		"7 days, with no active key":               {7 * day, false, "lists no active signing key"},
		"31 days, with no active key":              {31 * day, false, "lasts 30 days at most"},
	} {
		_, err := checkReceipt(keys.receipt(t, madeAt, test.life, test.active), keys.keySet, keys.pinning, at)
		if (test.message == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), test.message)) {
			t.Errorf("%s: checkReceipt = %v, want a refusal with %q", name, err, test.message)
		}
	}
	if hasActiveKey(nil) || hasActiveKey([]receiptKey{{Status: "retired"}, {Status: "revoked"}}) || !hasActiveKey([]receiptKey{{Status: "retired"}, {Status: "active"}}) {
		t.Error("hasActiveKey does not tell a receipt with an active key from one without")
	}
}

// TestPortableAnAnswerIsComparedWithTheCheckThatWasMade checks --nonce, --called and --own-address of the command `answer`: what is
// given must be what the answer holds, or the answer is refused as the answer to another check (exit 1); what is not given is not
// compared, and the report says so; and a check names one address, so both flags together are not understood. The answers here are of a check that
// was refused, which ends in 3 whatever was compared, and 3 wins over 4: the passed answers are in the next test.
func TestPortableAnAnswerIsComparedWithTheCheckThatWasMade(t *testing.T) {
	keys := newRulesKeys(t)
	madeAt := time.Date(2026, 12, 21, 8, 30, 0, 0, time.UTC)
	const nonce, address, own = "nonce-0123456789abcdefghij", "https://gateway.example.test/a2a/agent", "https://checker.example.test/"
	directory := writeRulesFiles(t, map[string][]byte{
		"called.jws": keys.answer(t, madeAt, nonce, "called", address), "none.jws": keys.answer(t, madeAt, nonce, "called", "none"),
		"own.jws": keys.answer(t, madeAt, nonce, "own_address", own), "keys.json": keys.keySet,
		"other-day.json": []byte(`{"v":1,"day":"2026-12-20","hash":"sha256","records":[],"withdrawn":[]}` + "\n"),
	})
	check := func(file string, extra ...string) (int, string, string) {
		args := append([]string{"answer", filepath.Join(directory, file), "--keys", filepath.Join(directory, "keys.json"), "--at", madeAt.Add(time.Hour).Format(time.RFC3339)}, keys.pinFlags()...)
		var stdout, stderr bytes.Buffer
		code := run(append(args, extra...), &stdout, &stderr, time.Now)
		return code, stdout.String(), stderr.String()
	}
	for name, test := range map[string]struct {
		file    string
		flags   []string
		code    int
		message string
	}{
		"the nonce and the address called":             {"called.jws", []string{"--nonce", nonce, "--called", address}, exitNotPassed, ""},
		"the nonce, and no address":                    {"called.jws", []string{"--nonce", nonce}, exitNotPassed, ""},
		"the address called, and no nonce":             {"called.jws", []string{"--called", address}, exitNotPassed, ""},
		"another nonce":                                {"called.jws", []string{"--nonce", nonce + "x", "--called", address}, exitRefused, "holds the nonce"},
		"a nonce that is empty":                        {"called.jws", []string{"--nonce", ""}, exitRefused, `holds the nonce "` + nonce + `", and you gave "":`},
		"another address":                              {"called.jws", []string{"--nonce", nonce, "--called", address + "/x"}, exitRefused, "holds the address you called"},
		"the address in capitals":                      {"called.jws", []string{"--called", strings.ToUpper(address)}, exitRefused, "form whoisAgent.io compares"},
		"an own address for a called one":              {"called.jws", []string{"--own-address", own}, exitRefused, "the answer holds the address called"},
		"none, for an answer that called none":         {"none.jws", []string{"--nonce", nonce, "--called", "none"}, exitNotPassed, ""},
		"an address for an answer that called none":    {"none.jws", []string{"--called", address}, exitRefused, "holds the address you called none"},
		"the own address":                              {"own.jws", []string{"--nonce", nonce, "--own-address", own}, exitNotPassed, ""},
		"another own address":                          {"own.jws", []string{"--own-address", own + "x"}, exitRefused, "holds the own address"},
		"a called address for an own one":              {"own.jws", []string{"--called", address}, exitRefused, "the answer holds the own address"},
		"both flags that name an address":              {"called.jws", []string{"--called", address, "--own-address", own}, exitUsage, "give --called or --own-address, not both"},
		"no flag at all, which is not compared at all": {"called.jws", nil, exitNotPassed, ""},
	} {
		code, stdout, stderr := check(test.file, test.flags...)
		if code != test.code || !strings.Contains(stderr, test.message) || (test.message == "" && stderr != "") {
			t.Errorf("%s: exit %d, stderr %q, want %d with %q", name, code, stderr, test.code, test.message)
		}
		if code == exitRefused && stdout != "" {
			t.Errorf("%s: a refusal printed %q", name, stdout)
		}
	}
	_, none, _ := check("called.jws")
	if !strings.Contains(none, "Also not checked, which the exit code 3 does not say:") || !strings.Contains(none, "you gave no --nonce") || !strings.Contains(none, "you gave neither --called nor --own-address") ||
		!strings.Contains(none, "this program did not compare the nonce and the address in the answer with the nonce and the address you sent") {
		t.Errorf("the report of a refused check with nothing to compare it with does not say so:\n%s", none)
	}
	_, both, _ := check("called.jws", "--nonce", nonce, "--called", address)
	if strings.Contains(both, "not checked") || !strings.Contains(both, "You gave --nonce and --called, and the answer holds the same nonce and the same address.") || strings.Contains(both, "--own-address") ||
		!strings.Contains(both, "this program compared them with the nonce and the address in the answer, and they are the same") {
		t.Errorf("the report of a check that was compared does not say so, names a flag that was not given, or still says it was not compared:\n%s", both)
	}
	_, partial, _ := check("called.jws", "--nonce", nonce)
	if strings.Contains(partial, "you gave no --nonce") || !strings.Contains(partial, "You gave --nonce, and the answer holds the same nonce. You gave neither --called nor --own-address, so the address of the answer was not compared with the one you named.") ||
		!strings.Contains(partial, "did not compare the address in the answer with the one you named: compare it yourself") {
		t.Errorf("the report of a check that was compared in part does not say which part:\n%s", partial)
	}
	_, byAddress, _ := check("called.jws", "--called", address)
	if strings.Contains(byAddress, "you gave neither") || !strings.Contains(byAddress, "You gave --called, and the answer holds the same address. You gave no --nonce, so the nonce of the answer was not compared with the one you sent.") ||
		!strings.Contains(byAddress, "did not compare the nonce in the answer with the one you sent: compare it yourself") || strings.Contains(byAddress, "with --nonce") {
		t.Errorf("the report of a check that was compared by its address alone does not say that the nonce was not, or names a flag that was not given:\n%s", byAddress)
	}
	_, byOwnAddress, _ := check("own.jws", "--nonce", nonce, "--own-address", own)
	if !strings.Contains(byOwnAddress, "You gave --nonce and --own-address, and the answer holds the same nonce and the same address.") || strings.Contains(byOwnAddress, "--called") {
		t.Errorf("the report of a check that was compared with an own address names another flag:\n%s", byOwnAddress)
	}
	// Compared in full, and given the file of another day: the file of its own day was not checked, and the exit code 3 does not
	// say that either, so the first lines do.
	code, anchoredRefusal, _ := check("called.jws", "--nonce", nonce, "--called", address, "--day-file", filepath.Join(directory, "other-day.json"))
	opening, _, _ := strings.Cut(anchoredRefusal, "What was checked")
	if code != exitNotPassed || !strings.Contains(opening, "Also not checked, which the exit code 3 does not say:") || !strings.Contains(opening, "NOT YET ANCHORED") ||
		strings.Contains(opening, "you gave no --nonce") {
		t.Errorf("a refused check compared in full, with a file of another day: exit %d, the first lines do not name the file of its day alone:\n%s", code, opening)
	}
}

// TestPortableAnAnswerThatPassedIsCheckedInFullOrEndsInFour checks the exit codes of a signed answer of a check that passed: 0 only
// when the nonce and the address were given and are the answer's, 4 when either was not given, 1 when either is not the answer's, and,
// with day files, 4 when the file of the answer's day was not given. The first lines of a report that ends in 4 say what was not
// checked. A check that was given no day file at all is not incomplete for it, and says that it did not look at one.
func TestPortableAnAnswerThatPassedIsCheckedInFullOrEndsInFour(t *testing.T) {
	keys := newRulesKeys(t)
	madeAt := time.Date(2026, 12, 21, 8, 30, 0, 0, time.UTC)
	const nonce, address, own = "nonce-0123456789abcdefghij", "https://gateway.example.test/a2a/agent", "https://checker.example.test/"
	answerHash := func(record []byte) string { return signing.RecordHash(record) }
	called, ownRecord := keys.passedAnswer(t, madeAt, nonce, "called", address), keys.passedAnswer(t, madeAt, nonce, "own_address", own)
	otherDay := []byte(`{"v":1,"day":"2026-12-20","hash":"sha256","records":[],"withdrawn":[]}` + "\n")
	ofItsDay := []byte(`{"v":1,"day":"2026-12-21","hash":"sha256","records":["` + answerHash(called) + `"],"withdrawn":[]}` + "\n")
	directory := writeRulesFiles(t, map[string][]byte{"called.jws": called, "own.jws": ownRecord, "keys.json": keys.keySet, "other-day.json": otherDay, "its-day.json": ofItsDay})
	check := func(file string, extra ...string) (int, string, string) {
		args := append([]string{"answer", filepath.Join(directory, file), "--keys", filepath.Join(directory, "keys.json"), "--at", madeAt.Add(time.Hour).Format(time.RFC3339)}, keys.pinFlags()...)
		var stdout, stderr bytes.Buffer
		code := run(append(args, extra...), &stdout, &stderr, time.Now)
		return code, stdout.String(), stderr.String()
	}
	itsDay, anotherDay := filepath.Join(directory, "its-day.json"), filepath.Join(directory, "other-day.json")
	for name, test := range map[string]struct {
		file       string
		flags      []string
		code       int
		notChecked []string
	}{
		"the nonce and the address called":                   {"called.jws", []string{"--nonce", nonce, "--called", address}, exitAccepted, nil},
		"the nonce and the own address":                      {"own.jws", []string{"--nonce", nonce, "--own-address", own}, exitAccepted, nil},
		"nothing given":                                      {"called.jws", nil, exitIncomplete, []string{"you gave no --nonce", "you gave neither --called nor --own-address"}},
		"the nonce, and no address":                          {"called.jws", []string{"--nonce", nonce}, exitIncomplete, []string{"you gave neither --called nor --own-address"}},
		"the address, and no nonce":                          {"called.jws", []string{"--called", address}, exitIncomplete, []string{"you gave no --nonce"}},
		"another nonce, with nothing else given":             {"called.jws", []string{"--nonce", nonce + "x"}, exitRefused, nil},
		"both given, in the file of its day":                 {"called.jws", []string{"--nonce", nonce, "--called", address, "--day-file", itsDay}, exitAccepted, nil},
		"both given, with a file of another day":             {"called.jws", []string{"--nonce", nonce, "--called", address, "--day-file", anotherDay}, exitIncomplete, []string{"NOT YET ANCHORED"}},
		"nothing given, with a file of another day":          {"called.jws", []string{"--day-file", anotherDay}, exitIncomplete, []string{"you gave no --nonce", "you gave neither", "NOT YET ANCHORED"}},
		"nothing given, in the file of its day":              {"called.jws", []string{"--day-file", itsDay}, exitIncomplete, []string{"you gave no --nonce", "you gave neither"}},
		"another nonce, with a file of another day":          {"called.jws", []string{"--nonce", nonce + "x", "--called", address, "--day-file", anotherDay}, exitRefused, nil},
		"both given, and the file of its day, two days on":   {"called.jws", []string{"--nonce", nonce, "--called", address, "--day-file", itsDay, "--at", madeAt.AddDate(0, 0, 2).Format(time.RFC3339)}, exitAccepted, nil},
		"both given, and the file of its day not listing it": {"own.jws", []string{"--nonce", nonce, "--own-address", own, "--day-file", itsDay}, exitRefused, nil},
	} {
		code, stdout, stderr := check(test.file, test.flags...)
		if code != test.code {
			t.Errorf("%s: exit %d, want %d (stderr %q)", name, code, test.code, stderr)
			continue
		}
		switch code {
		case exitRefused:
			if stdout != "" {
				t.Errorf("%s: a refusal printed %q", name, stdout)
			}
			continue
		case exitAccepted:
			if !strings.HasPrefix(stdout, "ACCEPTED: ") || strings.Contains(stdout, "NOT EVERYTHING") {
				t.Errorf("%s: an answer that was checked in full does not begin with ACCEPTED:\n%s", name, stdout)
			}
		case exitIncomplete:
			opening, _, _ := strings.Cut(stdout, "\n\n")
			if !strings.HasPrefix(opening, "GENUINE, BUT NOT EVERYTHING WAS CHECKED (exit code 4") || !strings.Contains(opening, "What was not checked:") || strings.Contains(opening, "ACCEPTED") {
				t.Errorf("%s: the first lines of an incomplete check do not say so:\n%s", name, opening)
			}
			for _, want := range test.notChecked {
				if !strings.Contains(opening, want) {
					t.Errorf("%s: the first lines do not say %q:\n%s", name, want, opening)
				}
			}
		}
		if stderr != "" {
			t.Errorf("%s: standard error is %q", name, stderr)
		}
	}
	// With no day file at all the exit code stays 0 for what was compared, and the answer does not say that it was looked up.
	code, stdout, _ := check("called.jws", "--nonce", nonce, "--called", address)
	if code != exitAccepted || !strings.Contains(stdout, "you gave no daily file (--day-file)") {
		t.Errorf("no day file at all: exit %d, the report does not say that none was given:\n%s", code, stdout)
	}
}

// TestPortableAChallengeIsCheckedAgainstTheDailyFiles checks challenge verify with daily files: a proof with no file is a command
// that was not understood, a file of the receipt's day that does not list it refuses the answer, and with a file that lists it and
// withdraws nothing the report speaks of the key shown, which is the one key the files were read for.
func TestPortableAChallengeIsCheckedAgainstTheDailyFiles(t *testing.T) {
	keys := newRulesKeys(t)
	madeAt := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	record := keys.receipt(t, madeAt, 7*24*60*60, true)
	challenge := bytes.Repeat([]byte{0x5a}, minChallengeBytes)
	thumbprint := signing.Fingerprint(keys.ed.PublicKey())
	answer, err := keys.ed.Sign(challengeMessage(rulesAgentID, thumbprint, "reviewer.example", challenge))
	if err != nil {
		t.Fatal(err)
	}
	listing := []byte(`{"v":1,"day":"2026-12-20","hash":"sha256","records":["` + signing.RecordHash(record) + `"],"withdrawn":[]}` + "\n")
	empty := []byte(`{"v":1,"day":"2026-12-20","hash":"sha256","records":[],"withdrawn":[]}` + "\n")
	directory := writeRulesFiles(t, map[string][]byte{"receipt.jws": record, "keys.json": keys.keySet, "listing.json": listing, "empty.json": empty})
	check := func(extra ...string) (int, string, string) {
		args := append([]string{"challenge", "verify", "--receipt", filepath.Join(directory, "receipt.jws"), "--keys", filepath.Join(directory, "keys.json"),
			"--alg", "Ed25519", "--public-key", signing.EncodeBase64URL(keys.ed.PublicKey()), "--audience", "reviewer.example",
			"--challenge", hex.EncodeToString(challenge), "--answer", signing.EncodeBase64URL(answer), "--at", madeAt.Add(time.Minute).Format(time.RFC3339)}, keys.pinFlags()...)
		var stdout, stderr bytes.Buffer
		code := run(append(args, extra...), &stdout, &stderr, time.Now)
		return code, stdout.String(), stderr.String()
	}
	if code, _, stderr := check("--ots", filepath.Join(directory, "listing.json.ots")); code != exitUsage || !strings.Contains(stderr, "there is no --day-file") {
		t.Errorf("a proof with no daily file: exit %d, %q, want it not understood", code, stderr)
	}
	if code, stdout, stderr := check("--day-file", filepath.Join(directory, "empty.json")); code != exitRefused || !strings.Contains(stderr, "does not list this record") || stdout != "" {
		t.Errorf("a file of the receipt's day that does not list it: exit %d, %q, %q, want it refused", code, stderr, stdout)
	}
	code, stdout, stderr := check("--day-file", filepath.Join(directory, "listing.json"))
	if code != exitAccepted || !strings.Contains(stdout, "The key shown, which the receipt lists as active, is not withdrawn in the files you gave") ||
		strings.Contains(stdout, "The one key the receipt lists as active") {
		t.Errorf("a file that lists the receipt and withdraws nothing: exit %d, %q, report:\n%s", code, stderr, stdout)
	}
	// The action is a day after the file that was given: what was withdrawn on that day is not known, which is a check that is not whole.
	code, stdout, stderr = check("--day-file", filepath.Join(directory, "listing.json"), "--at", madeAt.Add(26*time.Hour).Format(time.RFC3339))
	opening, _, _ := strings.Cut(stdout, "\n\n")
	if code != exitIncomplete || stderr != "" || !strings.HasPrefix(opening, "GENUINE, BUT NOT EVERYTHING WAS CHECKED (exit code 4") ||
		!strings.Contains(opening, "UNKNOWN after 2026-12-20: whether the key shown was withdrawn on the days after it, up to 2026-12-21") {
		t.Errorf("a file for the receipt's day and an action a day later: exit %d, %q, the opening lines:\n%s", code, stderr, opening)
	}
	// No day file at all is not incomplete for it, and the report says that no withdrawal was looked for.
	code, stdout, _ = check()
	if code != exitAccepted || !strings.Contains(stdout, "this program did not look for a withdrawal of the key") {
		t.Errorf("no daily file: exit %d, the report does not say that no withdrawal was looked for:\n%s", code, stdout)
	}
}

// TestPortableAChallengeOfAReceiptWithAnAgentThatIsNoIdIsRefused checks that challenge verify refuses a receipt whose agent_id is not an
// agent id as the service writes one, though the receipt is signed by the pinned keys and the answer is a signature of the challenge,
// by the key the receipt lists as active, over the message with that agent_id in it: nothing may be accepted for an agent that has no id.
func TestPortableAChallengeOfAReceiptWithAnAgentThatIsNoIdIsRefused(t *testing.T) {
	keys := newRulesKeys(t)
	madeAt := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	challenge := bytes.Repeat([]byte{0x5a}, minChallengeBytes)
	thumbprint := signing.Fingerprint(keys.ed.PublicKey())
	for name, agentID := range map[string]string{
		"a short id": "wia_short", "no prefix": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ0", "empty": "", "the id with a zero byte": rulesAgentID[:10] + "\x00" + rulesAgentID[11:],
		"the id of the service with a space": rulesAgentID + " ", "the id with a character that is not allowed": rulesAgentID[:20] + "!" + rulesAgentID[21:],
	} {
		record := keys.receiptOf(t, agentID, madeAt, 3600, true)
		answer, err := keys.ed.Sign(challengeMessage(agentID, thumbprint, "reviewer.example", challenge))
		if err != nil {
			t.Fatal(err)
		}
		directory := writeRulesFiles(t, map[string][]byte{"receipt.jws": record, "keys.json": keys.keySet})
		args := append([]string{"challenge", "verify", "--receipt", filepath.Join(directory, "receipt.jws"), "--keys", filepath.Join(directory, "keys.json"),
			"--alg", "Ed25519", "--public-key", signing.EncodeBase64URL(keys.ed.PublicKey()), "--audience", "reviewer.example",
			"--challenge", hex.EncodeToString(challenge), "--answer", signing.EncodeBase64URL(answer), "--at", madeAt.Add(time.Minute).Format(time.RFC3339)}, keys.pinFlags()...)
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr, time.Now); code != exitRefused || stdout.Len() != 0 || !strings.Contains(stderr.String(), "not an agent id as the service writes one") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q, want a refusal that the agent is not an agent id", name, code, stdout.String(), stderr.String())
		}
		// The same receipt with the id the service writes is accepted for a signature made over that id, so the refusal is the id's.
		good := keys.receiptOf(t, rulesAgentID, madeAt, 3600, true)
		goodAnswer, err := keys.ed.Sign(challengeMessage(rulesAgentID, thumbprint, "reviewer.example", challenge))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, "receipt.jws"), good, 0o600); err != nil {
			t.Fatal(err)
		}
		args[len(args)-len(keys.pinFlags())-3] = signing.EncodeBase64URL(goodAnswer)
		stdout.Reset()
		stderr.Reset()
		if code := run(args, &stdout, &stderr, time.Now); code != exitAccepted {
			t.Errorf("%s: the receipt with a good id is not accepted: exit %d, %q", name, code, stderr.String())
		}
	}
}

// TestPortableAChallengeIsAnsweredWithAnActiveKeyOfTheAgentOfTheReceipt checks that challenge verify accepts only a signature by a key
// the receipt lists as active, over the receipt's own agent: a key it lists as retired, a key it does not list, which anyone can make,
// and a signature made for another agent are refused, though each signature is good.
func TestPortableAChallengeIsAnsweredWithAnActiveKeyOfTheAgentOfTheReceipt(t *testing.T) {
	keys := newRulesKeys(t)
	madeAt := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	challenge := bytes.Repeat([]byte{0x5a}, minChallengeBytes)
	stranger, err := signing.NewEd25519Signer("rules-test-stranger", rulesSeed("a key that no receipt lists"))
	if err != nil {
		t.Fatal(err)
	}
	const otherAgentID = "wia_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq"
	signed := func(signer *signing.Ed25519Signer, agentID string) []byte {
		answer, err := signer.Sign(challengeMessage(agentID, signing.Fingerprint(signer.PublicKey()), "reviewer.example", challenge))
		if err != nil {
			t.Fatal(err)
		}
		return answer
	}
	for name, test := range map[string]struct {
		receipt []byte
		signer  *signing.Ed25519Signer
		answer  []byte
		code    int
		message string
	}{
		"the active key of the receipt's agent":   {keys.receipt(t, madeAt, 3600, true), keys.ed, signed(keys.ed, rulesAgentID), exitAccepted, ""},
		"a key the receipt lists as retired":      {keys.receipt(t, madeAt, 3600, false), keys.ed, signed(keys.ed, rulesAgentID), exitRefused, "is not one of the active signing keys that the receipt lists"},
		"a key the receipt does not list":         {keys.receipt(t, madeAt, 3600, true), stranger, signed(stranger, rulesAgentID), exitRefused, "is not one of the active signing keys that the receipt lists"},
		"an answer made for another agent's name": {keys.receiptOf(t, otherAgentID, madeAt, 3600, true), keys.ed, signed(keys.ed, rulesAgentID), exitRefused, "is not a signature of this challenge, for this agent"},
	} {
		directory := writeRulesFiles(t, map[string][]byte{"receipt.jws": test.receipt, "keys.json": keys.keySet})
		args := append([]string{"challenge", "verify", "--receipt", filepath.Join(directory, "receipt.jws"), "--keys", filepath.Join(directory, "keys.json"),
			"--alg", "Ed25519", "--public-key", signing.EncodeBase64URL(test.signer.PublicKey()), "--audience", "reviewer.example",
			"--challenge", hex.EncodeToString(challenge), "--answer", signing.EncodeBase64URL(test.answer), "--at", madeAt.Add(time.Minute).Format(time.RFC3339)}, keys.pinFlags()...)
		var stdout, stderr bytes.Buffer
		code := run(args, &stdout, &stderr, time.Now)
		if code != test.code || !strings.Contains(stderr.String(), test.message) || (test.message == "" && stderr.Len() != 0) || (code == exitRefused && stdout.Len() != 0) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q, want %d with %q", name, code, stdout.String(), stderr.String(), test.code, test.message)
		}
	}
}

// TestPortableTheAudienceOfAChallengeHasOneSpelling checks the form of the reviewer's name in a challenge: a host in lower case, as
// an A-label, with no scheme, port, path, user information or trailing dot, and not an address. What is not already that form is
// refused, never corrected.
func TestPortableTheAudienceOfAChallengeHasOneSpelling(t *testing.T) {
	for _, good := range []string{"reviewer.example", "a.b.c.example", "xn--bcher-kva.example", "localhost", "r-1.example", strings.Repeat("a", 63) + ".example", strings.Repeat("a.", 100) + "co",
		strings.Repeat("a.", 125) + "abc"} {
		if !validAudience(good) {
			t.Errorf("%q is refused, and is an audience in its one form", good)
		}
	}
	for name, bad := range map[string]string{
		"empty": "", "capitals": "Reviewer.example", "a scheme": "https://reviewer.example", "a port": "reviewer.example:443", "a path": "reviewer.example/x",
		"a trailing dot": "reviewer.example.", "user information": "me" + "@" + "reviewer.example", "an empty label": "reviewer..example", "a leading dot": ".example",
		"an underscore": "reviewer_x.example", "a hyphen first": "-a.example", "a hyphen last": "a-.example", "hyphens in the third and fourth places": "ab--cd.example",
		"a bare xn--": "xn--.example", "a space": "reviewer .example", "a zero byte": "reviewer\x00.example", "a line feed": "reviewer.example\n", "an address": "192.0.2.1",
		"an address in hex": "0x7f.0x1", "a last label that is a number": "reviewer.123", "a last label of 0x": "reviewer.0x", "a letter that is not ASCII": "b\u00fccher.example",
		"a label of 64": strings.Repeat("a", 64) + ".example", "a name of 254": strings.Repeat("a.", 126) + "ab",
	} {
		if validAudience(bad) {
			t.Errorf("%s: %q is taken for an audience", name, bad)
		}
	}
}

// TestPortableTheChallengeMessageHoldsTheAudience checks the bytes that an agent signs: the label, the agent's id, the key's
// thumbprint and the audience, each followed by a zero byte, and the challenge as it is. The four before the challenge hold no zero
// byte, so no two sets of parts make one message, whatever the challenge holds, and an audience that moves a byte to or from the
// challenge makes another message.
func TestPortableTheChallengeMessageHoldsTheAudience(t *testing.T) {
	thumbprint := "sha256:" + strings.Repeat("a", 64)
	challenge := []byte{0, 1, 'x', 0, 0xff}
	want := append([]byte("whoisagent/challenge/v1\x00"+rulesAgentID+"\x00"+thumbprint+"\x00reviewer.example\x00"), challenge...)
	if got := challengeMessage(rulesAgentID, thumbprint, "reviewer.example", challenge); !bytes.Equal(got, want) {
		t.Errorf("the message is %q, want %q", got, want)
	}
	seen := map[string]string{}
	for _, audience := range []string{"reviewer.example", "reviewer.exampl", "reviewer.example2", "other.example", "a", "ab"} {
		for _, text := range [][]byte{nil, []byte("example"), []byte("e\x00"), []byte("\x00"), []byte("2\x00x")} {
			message := string(challengeMessage(rulesAgentID, thumbprint, audience, text))
			label := audience + "/" + string(text)
			if other, same := seen[message]; same {
				t.Errorf("the audience and challenge %q and %q make the same message", label, other)
			}
			seen[message] = label
		}
	}
}

// TestPortableADayFileOverTheLimitIsRefused checks that a file larger than the program reads of a day's file is not read: it is a
// command that could not be done (exit 2), and one of exactly the limit is read. The limit is lowered for the test, so that no file
// of 100 MB is written; that it is 100 MB is held by the first lines of this test.
func TestPortableADayFileOverTheLimitIsRefused(t *testing.T) {
	if maxDayFileBytes != 100<<20 || dayFileSizeLimit != maxDayFileBytes {
		t.Fatalf("the limit of a day's file is %d bytes (%d), want 100 MB", dayFileSizeLimit, int64(maxDayFileBytes))
	}
	keys := newRulesKeys(t)
	madeAt := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	record := keys.receipt(t, madeAt, 3600, true)
	file := []byte(`{"v":1,"day":"2026-12-20","hash":"sha256","records":["` + signing.RecordHash(record) + `"],"withdrawn":[]}` + "\n")
	directory := writeRulesFiles(t, map[string][]byte{"receipt.jws": record, "keys.json": keys.keySet, "day.json": file})
	check := func() (int, string) {
		args := append([]string{"receipt", filepath.Join(directory, "receipt.jws"), "--keys", filepath.Join(directory, "keys.json"), "--at", madeAt.Add(time.Minute).Format(time.RFC3339),
			"--day-file", filepath.Join(directory, "day.json")}, keys.pinFlags()...)
		var stdout, stderr bytes.Buffer
		return run(args, &stdout, &stderr, time.Now), stderr.String()
	}
	original := dayFileSizeLimit
	defer func() { dayFileSizeLimit = original }()
	dayFileSizeLimit = int64(len(file))
	if code, stderr := check(); code != exitAccepted {
		t.Errorf("a file of exactly the limit: exit %d, %q, want it read", code, stderr)
	}
	dayFileSizeLimit = int64(len(file)) - 1
	if code, stderr := check(); code != exitUsage || !strings.Contains(stderr, "read the day file") || !strings.Contains(stderr, "is more than "+strconv.Itoa(len(file)-1)+" bytes") {
		t.Errorf("a file of one byte over the limit: exit %d, %q, want it refused as one that could not be read", code, stderr)
	}
}

// TestPortableTheReportWhenTheActionIsBeforeTheDayOfTheRecord checks the report for a time of the action that is on a day before
// the day of the record, which the clocks' allowance of a few minutes lets through: a receipt made at 00:02 UTC, checked at 23:59 of
// the day before. It says so, reads no withdrawal, and does not say that the key was not withdrawn.
func TestPortableTheReportWhenTheActionIsBeforeTheDayOfTheRecord(t *testing.T) {
	keys := newRulesKeys(t)
	madeAt := time.Date(2026, 12, 20, 0, 2, 0, 0, time.UTC)
	record := keys.receipt(t, madeAt, 24*60*60, true)
	file := []byte(`{"v":1,"day":"2026-12-20","hash":"sha256","records":["` + signing.RecordHash(record) + `"],"withdrawn":[{"thumbprint":"` + signing.Fingerprint(keys.ed.PublicKey()) + `","reason":"revoked"}]}` + "\n")
	directory := writeRulesFiles(t, map[string][]byte{"receipt.jws": record, "keys.json": keys.keySet, "day.json": file})
	args := append([]string{"receipt", filepath.Join(directory, "receipt.jws"), "--keys", filepath.Join(directory, "keys.json"), "--at", "2026-12-19T23:59:00Z",
		"--day-file", filepath.Join(directory, "day.json")}, keys.pinFlags()...)
	var stdout, stderr bytes.Buffer
	if code := run(args, &stdout, &stderr, time.Now); code != exitAccepted {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	report := stdout.String()
	for _, want := range []string{"The time of the action (--at) is on 2026-12-19, a day before 2026-12-20, the day of the record", "A withdrawal that a file lists on or after the day of the record came after the action, so none is read"} {
		if !strings.Contains(report, want) {
			t.Errorf("the report does not say %q:\n%s", want, report)
		}
	}
	for _, wrong := range []string{"WITHDRAWN", "is not withdrawn in the files you gave", "UNKNOWN"} {
		if strings.Contains(report, wrong) {
			t.Errorf("the report says %q of a day it did not read:\n%s", wrong, report)
		}
	}
	// A day later, the key is withdrawn by the day of the action, which is the exit code 3 the vectors show.
	args[5] = "2026-12-20T09:00:00Z"
	stdout.Reset()
	stderr.Reset()
	if code := run(args, &stdout, &stderr, time.Now); code != exitNotPassed || !strings.Contains(stdout.String(), "WITHDRAWN") {
		t.Errorf("an action on the day of the withdrawal: exit %d, %s", code, stdout.String())
	}
}

// TestAPayloadNamesEachMemberOnceAndInOneLetterCase checks the names of a payload: one that stands twice in any object is refused, and so
// is one of version 1 in another letter case where version 1 has it, and a name that version 1 does not have there is ignored.
func TestAPayloadNamesEachMemberOnceAndInOneLetterCase(t *testing.T) {
	const twice, otherCase = "twice", "in another letter case"
	for payload, want := range map[string]string{
		`{"iat":1,"exp":2,"domain":{"methods":["dns_txt"]},"signing_keys":[{"status":"active"},{"status":"retired"}]}`: "",
		`{"iat":1,"IAT":1}`:                            otherCase,
		`{"IAT":2,"iat":1}`:                            otherCase,
		`{"iat":1,"iAt":null}`:                         otherCase,
		`{"EXP":2}`:                                    otherCase,
		`{"\u0045xp":2}`:                               otherCase,
		`{"i\u017fs":"x"}`:                             otherCase,
		`{"\u212aind":"x"}`:                            "",
		`{"signing_\u212aeys":[]}`:                     otherCase,
		`{"domain":{"Methods":[]}}`:                    otherCase,
		`{"signing_keys":[{},{"Status":"active"}]}`:    otherCase,
		`{"exp":1,"exp":1}`:                            twice,
		`{"domain":{"methods":[],"methods":[]}}`:       twice,
		`{"domain":{"x":{"a":1,"a":2}}}`:               twice,
		`{"signing_keys":[{"alg":"x","\u0061lg":""}]}`: twice,
		`{"other":[1,[{"a":null,"a":null}]]}`:          twice,
		`{"Other":1,"other":2,"Methods":3}`:            "",
		`{"domain":{"EXP":1,"exp":2},"x":{"IAT":1}}`:   "",
		`{"domain":null,"signing_keys":null}`:          "",
	} {
		var read receiptPayload
		err := readPayload([]byte(payload), &read)
		if (want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), want)) {
			t.Errorf("readPayload(%s) = %v, want a refusal with %q", payload, err, want)
		}
	}
	for payload, want := range map[string]string{
		`{"verified":false,"Verified":true}`:             otherCase,
		`{"verified":false,"error":{"CODE":"x"}}`:        otherCase,
		`{"verified":true,"agent":{"id":"a","id":"b"}}`:  twice,
		`{"verified":true,"agent":{"id":"a","Host":""}}`: "",
	} {
		var read answerPayload
		err := readPayload([]byte(payload), &read)
		if (want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), want)) {
			t.Errorf("readPayload(%s) = %v, want a refusal with %q", payload, err, want)
		}
	}
}

// TestTheReportSaysThatAKeyIsMarkedCompromised checks that the report of each command that reads a record names the key that signed it
// and that the key set marks as compromised since a later time, says to get the daily file when none lists the record, says what the
// file shows when one does, and says nothing of it when no key is marked. The exit code is the one the record has without the mark.
func TestTheReportSaysThatAKeyIsMarkedCompromised(t *testing.T) {
	keys := newRulesKeys(t)
	madeAt := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	set, err := signing.ParseKeySet(keys.keySet)
	if err != nil {
		t.Fatal(err)
	}
	set.Keys[1].Status, set.Keys[1].CompromisedSince = signing.StatusCompromised, madeAt.Add(time.Hour)
	marked, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	receipt := keys.receipt(t, madeAt, 24*60*60, true)
	answer := keys.passedAnswer(t, madeAt, "a-nonce-of-a-test", "called", "https://agents.example.test/a2a")
	hashes := []string{signing.RecordHash(receipt), signing.RecordHash(answer)}
	slices.Sort(hashes)
	dayFile := []byte(`{"v":1,"day":"2026-12-20","hash":"sha256","records":["` + hashes[0] + `","` + hashes[1] + `"],"withdrawn":[]}`)
	challenge := bytes.Repeat([]byte{9}, 16)
	thumbprint := signing.Fingerprint(keys.ed.PublicKey())
	signed, err := keys.ed.Sign(challengeMessage(rulesAgentID, thumbprint, "reviewer.example.test", challenge))
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	path := func(name string) string { return filepath.Join(directory, name) }
	for name, data := range map[string][]byte{"marked.json": marked, "plain.json": keys.keySet, "receipt.jws": receipt, "answer.jws": answer, "2026-12-20.json": dayFile} {
		if err := os.WriteFile(path(name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	commands := map[string][]string{
		"receipt": {"receipt", path("receipt.jws")},
		"answer":  {"answer", path("answer.jws"), "--nonce", "a-nonce-of-a-test", "--called", "https://agents.example.test/a2a"},
		"challenge verify": {"challenge", "verify", "--receipt", path("receipt.jws"), "--alg", "Ed25519", "--public-key", signing.EncodeBase64URL(keys.ed.PublicKey()),
			"--audience", "reviewer.example.test", "--challenge", hex.EncodeToString(challenge), "--answer", signing.EncodeBase64URL(signed)},
	}
	const mark, get, shown = "the key set marks the key rules-test-ml-dsa-65, which signed this", "until the daily file of its day lists it: fetch the file of 2026-12-20", "that you gave lists this"
	for name, command := range commands {
		for _, test := range []struct {
			keySet string
			file   bool
			want   []string
			absent []string
		}{
			{"marked.json", false, []string{mark, "as compromised since 2026-12-20T13:00:00Z", get}, []string{shown, "rules-test-ed25519, which signed"}},
			{"marked.json", true, []string{mark, shown, "ots verify"}, []string{get}},
			{"plain.json", false, nil, []string{"COMPROMISED", get}},
		} {
			args := append(append(slices.Clone(command), "--keys", path(test.keySet), "--at", "2026-12-20T14:00:00Z"), keys.pinFlags()...)
			if test.file {
				args = append(args, "--day-file", path("2026-12-20.json"))
			}
			var stdout, stderr bytes.Buffer
			if code := run(args, &stdout, &stderr, time.Now); code != exitAccepted {
				t.Errorf("%s with %s: exit %d, want 0: %s", name, test.keySet, code, stderr.String())
			}
			for _, text := range test.want {
				if !strings.Contains(stdout.String(), text) {
					t.Errorf("%s with %s, day file %v: the report does not say %q:\n%s", name, test.keySet, test.file, text, stdout.String())
				}
			}
			for _, text := range test.absent {
				if strings.Contains(stdout.String(), text) {
					t.Errorf("%s with %s, day file %v: the report says %q", name, test.keySet, test.file, text)
				}
			}
		}
	}
}
