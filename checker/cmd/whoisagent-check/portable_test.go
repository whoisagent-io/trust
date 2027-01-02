package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/whoisagent-io/trust/checker/internal/signing"
)

// These tests need nothing but the standard library, the signing package and the program's own code, so they run unchanged
// in the published copy of this program, with only the files of that folder. They run every case of the two indexes of the
// test vectors, index.json and anchor-index.json, as the index lists it: the command line, the exit code it must give,
// the reason of a refusal on standard error, the facts that the daily files must give, and the report that is kept for the
// case, byte for byte. A checker of another make can be held to the same indexes.

// portableVectorsDirectory finds the test vectors: the folder vectors next to cmd in the published copy, and the folder where
// the service's own repository keeps the same files.
func portableVectorsDirectory(t *testing.T) string {
	t.Helper()
	for _, candidate := range []string{filepath.Join("..", "..", "vectors"), filepath.Join("..", "..", "docs", "receipts", "vectors")} {
		if _, err := os.Stat(filepath.Join(candidate, "index.json")); err == nil {
			return candidate
		}
	}
	t.Fatal("the test vectors are not found: they are the folder vectors, two levels above this one")
	return ""
}

// portableFacts are the facts about the daily files that a report must hold, which do not depend on how a checker words
// them (anchor-index.json lists them for each case).
type portableFacts struct {
	Listed         bool                `json:"listed"`
	NotYetAnchored bool                `json:"not_yet_anchored"`
	Stamped        bool                `json:"stamped"`
	Withdrawn      []portableWithdrawn `json:"withdrawn"`
	MissingDays    []string            `json:"missing_days"`
	UnknownAfter   string              `json:"unknown_after"`
}

// portableWithdrawn is a key that a daily file lists as withdrawn on a day.
type portableWithdrawn struct {
	Thumbprint string `json:"thumbprint"`
	Day        string `json:"day"`
	Reason     string `json:"reason"`
}

// portableCase is one entry of either index. The record is named receipt in index.json and record in anchor-index.json. The
// command is receipt (when the index leaves it out), answer or "challenge verify", and the members after the key set are those that
// the command takes: nonce, called and own_address of an answer (each given to the command only when the index has it), and the
// algorithm, the public key, the audience, the challenge and the answer of a reviewer's challenge.
type portableCase struct {
	Name       string         `json:"name"`
	Command    string         `json:"command"`
	Receipt    string         `json:"receipt"`
	Record     string         `json:"record"`
	Keys       string         `json:"keys"`
	At         string         `json:"at"`
	Nonce      string         `json:"nonce"`
	Called     string         `json:"called"`
	OwnAddress string         `json:"own_address"`
	Alg        string         `json:"alg"`
	PublicKey  string         `json:"public_key"`
	Audience   string         `json:"audience"`
	Challenge  string         `json:"challenge"`
	Answer     string         `json:"answer"`
	Pins       []string       `json:"pins"`
	DayFiles   []string       `json:"day_files"`
	Proofs     []string       `json:"ots"`
	Expect     string         `json:"expect"`
	Refusal    string         `json:"refusal"`
	Output     string         `json:"output"`
	Facts      *portableFacts `json:"facts"`
}

// file is the record of a case.
func (one portableCase) file() string {
	if one.Record != "" {
		return one.Record
	}
	return one.Receipt
}

// readPortableIndex reads an index of the vectors.
func readPortableIndex(t *testing.T, directory, name string) []portableCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(directory, name)) //nolint:gosec // a fixed folder of test vectors and a name this test lists
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	var cases []portableCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if len(cases) == 0 {
		t.Fatalf("%s lists no case", name)
	}
	return cases
}

// portableArguments is the command line of a case: the command (receipt when the index leaves it out), the record, the key
// set, the time of the check, what the command takes besides (the nonce and the address of an answer that the case lists, the
// audience, challenge and answer of a reviewer's challenge), one --key-fingerprint for each pin the case lists and no other, and
// the daily files and proofs.
func portableArguments(one portableCase, directory string) []string {
	command := one.Command
	if command == "" {
		command = "receipt"
	}
	record, keys := filepath.Join(directory, one.file()), filepath.Join(directory, one.Keys)
	var args []string
	if command == "challenge verify" {
		args = []string{"challenge", "verify", "--receipt", record, "--keys", keys, "--alg", one.Alg, "--public-key", one.PublicKey,
			"--audience", one.Audience, "--challenge", one.Challenge, "--answer", one.Answer, "--at", one.At}
	} else {
		args = []string{command, record, "--keys", keys, "--at", one.At}
		for _, flag := range []struct{ name, value string }{{"--nonce", one.Nonce}, {"--called", one.Called}, {"--own-address", one.OwnAddress}} {
			if flag.value != "" {
				args = append(args, flag.name, flag.value)
			}
		}
	}
	for _, pin := range one.Pins {
		args = append(args, "--key-fingerprint", pin)
	}
	for _, name := range one.DayFiles {
		args = append(args, "--day-file", filepath.Join(directory, name))
	}
	for _, name := range one.Proofs {
		args = append(args, "--ots", filepath.Join(directory, name))
	}
	return args
}

// portableFactsOf reads the daily files of a case the way the command does and writes what the report holds as facts.
func portableFactsOf(t *testing.T, one portableCase, directory string) portableFacts {
	t.Helper()
	at, err := time.Parse(time.RFC3339, one.At)
	if err != nil {
		t.Fatalf("%s: %v", one.Name, err)
	}
	record, err := os.ReadFile(filepath.Join(directory, one.file())) //nolint:gosec // a fixed folder of test vectors
	if err != nil {
		t.Fatal(err)
	}
	keySet, err := os.ReadFile(filepath.Join(directory, one.Keys)) //nolint:gosec // a fixed folder of test vectors
	if err != nil {
		t.Fatal(err)
	}
	var days, proofs []string
	for _, name := range one.DayFiles {
		days = append(days, filepath.Join(directory, name))
	}
	for _, name := range one.Proofs {
		proofs = append(proofs, filepath.Join(directory, name))
	}
	pins := pinSet{fingerprints: one.Pins}
	var report anchorReport
	switch one.Command {
	case "challenge verify":
		// The keys looked for are the one the presenter shows: its thumbprint is the fingerprint of the public key.
		publicKey, err := signing.ParsePublicKey(signing.Algorithm(one.Alg), one.PublicKey)
		if err != nil {
			t.Fatalf("%s: %v", one.Name, err)
		}
		checked, err := checkReceipt(record, keySet, pins, at)
		if err != nil {
			t.Fatalf("%s: %v", one.Name, err)
		}
		report, err = readAnchor(days, proofs, record, time.Unix(checked.payload.IssuedAt, 0), at, true, []string{signing.Fingerprint(publicKey)})
		if err != nil {
			t.Fatalf("%s: %v", one.Name, err)
		}
	case "answer":
		answer, err := checkAnswer(record, keySet, pins, at)
		if err != nil {
			t.Fatalf("%s: %v", one.Name, err)
		}
		report, err = readAnchor(days, proofs, record, time.Unix(answer.payload.IssuedAt, 0), at, false, nil)
		if err != nil {
			t.Fatalf("%s: %v", one.Name, err)
		}
	default:
		checked, err := checkReceipt(record, keySet, pins, at)
		if err != nil {
			t.Fatalf("%s: %v", one.Name, err)
		}
		report, err = readAnchor(days, proofs, record, time.Unix(checked.payload.IssuedAt, 0), at, true, checked.activeKeys())
		if err != nil {
			t.Fatalf("%s: %v", one.Name, err)
		}
	}
	facts := portableFacts{Listed: report.file != nil, NotYetAnchored: report.file == nil, Stamped: report.stamped, Withdrawn: []portableWithdrawn{}, MissingDays: []string{}}
	for _, key := range report.withdrawn {
		facts.Withdrawn = append(facts.Withdrawn, portableWithdrawn{Thumbprint: key.thumbprint, Day: key.day, Reason: key.reason})
	}
	facts.MissingDays = append(facts.MissingDays, report.missing...)
	if report.unknownAfter {
		facts.UnknownAfter = report.lastDay
	}
	return facts
}

// TestPortableVectorCasesAreAnsweredAsListed runs every case of index.json and of anchor-index.json as it is listed, with the
// pins it lists and no others, and checks the exit code, the reason of a refusal, the facts of the daily files and the report.
func TestPortableVectorCasesAreAnsweredAsListed(t *testing.T) {
	directory := portableVectorsDirectory(t)
	wantCodes := map[string]int{"accepted": exitAccepted, "not_passed": exitNotPassed, "incomplete": exitIncomplete, "refused": exitRefused}
	for _, name := range []string{"index.json", "anchor-index.json"} {
		seen := map[string]int{}
		for _, one := range readPortableIndex(t, directory, name) {
			wantCode, known := wantCodes[one.Expect]
			if !known {
				t.Errorf("%s: %s expects %q, which is none of accepted, not_passed, incomplete and refused", name, one.Name, one.Expect)
				continue
			}
			seen[one.Expect]++
			var stdout, stderr bytes.Buffer
			code := run(portableArguments(one, directory), &stdout, &stderr, time.Now)
			if code != wantCode {
				t.Errorf("%s: %s: exit %d, want %d (stderr %q)", name, one.Name, code, wantCode, stderr.String())
				continue
			}
			if one.Expect == "refused" {
				if one.Refusal == "" || !strings.Contains(stderr.String(), one.Refusal) || stdout.Len() != 0 {
					t.Errorf("%s: %s: stderr %q and stdout %q, want a refusal that says %q and nothing on standard output", name, one.Name, stderr.String(), stdout.String(), one.Refusal)
				}
				continue
			}
			if stderr.Len() != 0 {
				t.Errorf("%s: %s: standard error is %q, want nothing", name, one.Name, stderr.String())
			}
			if one.Expect == "incomplete" {
				checkIncompleteOpening(t, name+": "+one.Name, one, stdout.String())
			}
			if one.Output != "" {
				golden, err := os.ReadFile(filepath.Join(directory, one.Output)) //nolint:gosec // a fixed folder of test vectors and a name its index lists
				if err != nil {
					t.Errorf("%s: %s: %v", name, one.Name, err)
				} else if !bytes.Equal(golden, stdout.Bytes()) {
					t.Errorf("%s: %s: the report is not the file %s", name, one.Name, one.Output)
				}
			}
			if name == "anchor-index.json" {
				if one.Facts == nil {
					t.Errorf("%s: %s lists no facts", name, one.Name)
				} else if got := portableFactsOf(t, one, directory); !portableJSONEqual(t, got, *one.Facts) {
					t.Errorf("%s: %s: the daily files give %+v, the index lists %+v", name, one.Name, got, *one.Facts)
				}
			}
		}
		for expect := range wantCodes {
			if seen[expect] == 0 {
				t.Errorf("%s has no case that is %s", name, expect)
			}
		}
	}
}

// checkIncompleteOpening checks that a report that ends in the exit code 4 says in its first lines, before the first blank line, that
// not everything was checked and what was not: the nonce of an answer that was given no --nonce, its address when it was given neither
// --called nor --own-address, the file of the record's day, and the days that have no file where withdrawals are read.
func checkIncompleteOpening(t *testing.T, name string, one portableCase, report string) {
	t.Helper()
	opening, _, _ := strings.Cut(report, "\n\n")
	wants := []string{"GENUINE, BUT NOT EVERYTHING WAS CHECKED (exit code 4", "What was not checked:"}
	if one.Command == "answer" && one.Nonce == "" {
		wants = append(wants, "you gave no --nonce")
	}
	if one.Command == "answer" && one.Called == "" && one.OwnAddress == "" {
		wants = append(wants, "you gave neither --called nor --own-address")
	}
	if one.Facts != nil {
		if one.Facts.NotYetAnchored {
			wants = append(wants, "NOT YET ANCHORED")
		}
		if len(one.Facts.MissingDays) > 0 && one.Command != "answer" {
			wants = append(wants, "UNKNOWN on "+strings.Join(one.Facts.MissingDays, ", "))
		}
		if one.Facts.UnknownAfter != "" {
			wants = append(wants, "UNKNOWN after "+one.Facts.UnknownAfter)
		}
	}
	for _, want := range wants {
		if !strings.Contains(opening, want) {
			t.Errorf("%s: the first lines of the report do not say %q:\n%s", name, want, opening)
		}
	}
	if !strings.HasPrefix(report, "GENUINE, BUT NOT EVERYTHING WAS CHECKED") {
		t.Errorf("%s: the report does not begin with what was not checked:\n%s", name, report)
	}
	if strings.Contains(opening, "ACCEPTED") {
		t.Errorf("%s: the opening lines of a report that ends in 4 say ACCEPTED:\n%s", name, opening)
	}
}

// portableJSONEqual compares two values as the JSON they are written as.
func portableJSONEqual(t *testing.T, left, right any) bool {
	t.Helper()
	first, err := json.Marshal(left)
	if err != nil {
		t.Fatal(err)
	}
	second, err := json.Marshal(right)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Equal(first, second)
}

// TestPortableEveryFileTheIndexesNameIsThereAndTheKeysAreTestKeys checks that every file that an index names is there, that
// the key sets of the vectors hold no key that is built into the program (the vectors' keys are made from test seeds and are
// worth nothing as pins), and that no vector file holds a private key block.
func TestPortableEveryFileTheIndexesNameIsThereAndTheKeysAreTestKeys(t *testing.T) {
	directory := portableVectorsDirectory(t)
	for _, name := range []string{"index.json", "anchor-index.json"} {
		for _, one := range readPortableIndex(t, directory, name) {
			named := append([]string{one.file(), one.Keys, one.Output}, slices.Concat(one.DayFiles, one.Proofs)...)
			for _, file := range named {
				if file == "" {
					continue
				}
				if _, err := os.Stat(filepath.Join(directory, file)); err != nil {
					t.Errorf("%s: %s names %s, which is not there: %v", name, one.Name, file, err)
				}
			}
		}
	}
	for _, name := range []string{"keys.json", "forged-keys.json", "keys-compromised-after-receipt.json", "keys-compromised-at-receipt.json", "keys-compromised-before-receipt.json"} {
		data, err := os.ReadFile(filepath.Join(directory, name)) //nolint:gosec // a fixed folder of test vectors
		if err != nil {
			t.Fatal(err)
		}
		keySet, err := signing.ParseKeySet(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, key := range keySet.Keys {
			if slices.Contains(builtInPins(), key.Fingerprint) {
				t.Errorf("%s holds the key %s, whose fingerprint is built into the program: a vector must hold test keys only", name, key.KeyID)
			}
			if !strings.HasPrefix(key.KeyID, "whoisagent-test-") {
				t.Errorf("%s holds the key %s, which is not named as a test key", name, key.KeyID)
			}
		}
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(directory, entry.Name())) //nolint:gosec // a fixed folder of test vectors
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte("PRIVATE KEY")) {
			t.Errorf("%s holds a private key block", entry.Name())
		}
	}
}

// TestPortableTheBuiltInPinsAreFingerprints checks that each pin built into the program is a fingerprint as the signing
// package writes one, that there are at least two, one for each algorithm of version 1, and that none is there twice. A
// key set that lists the next keys too has more, and the pins name every key of it.
func TestPortableTheBuiltInPinsAreFingerprints(t *testing.T) {
	pins := builtInPins()
	if len(pins) < 2 || len(slices.Compact(slices.Sorted(slices.Values(pins)))) != len(pins) {
		t.Fatalf("the program has %d built-in pins, want two or more that differ: %v", len(pins), pins)
	}
	if err := checkPins(pins); err != nil {
		t.Errorf("a built-in pin is not a fingerprint: %v", err)
	}
	if got := pinsFor(nil); !got.builtIn || !slices.Equal(got.fingerprints, pins) {
		t.Errorf("a check with no pins given uses %+v, want the built-in ones", got)
	}
	if got := pinsFor([]string{pins[0]}); got.builtIn || len(got.fingerprints) != 1 {
		t.Errorf("a check with a pin given uses %+v, want only the one given", got)
	}
}
