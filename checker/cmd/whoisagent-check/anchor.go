package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/whoisagent-io/trust/checker/internal/signing"
)

// The daily file of the anchor: every day, from a little after 00:20 UTC, whoisagent publishes the file of the
// UTC day that ended at https://whoisagent.io/anchor/<yyyy-mm-dd>.json. It lists the hash of every receipt and signed
// answer made on that day and the thumbprint of every signing key withdrawn on it, and nothing else (no host,
// organization, agent or contact). Once the trust repository holds a copy of a file, its SHA-256 is stamped with
// OpenTimestamps there, so a record that is in the file of its day existed no later than the time a Bitcoin block gives
// the stamp, and a key that a file lists was withdrawn on that day.
//
// This file reads that file and the .ots proof of it. It is the service's own format written out, so that the program
// need not import the service, which is not published: the service's own tests hold these constants (the version, the
// name of the hash, the form of a day, the three reasons and the address of a file) equal to its own.
const (
	dayFileVersion = 1
	dayFileHash    = "sha256"
	dayLayout      = "2006-01-02"
	// dayFilePath and dayFileSuffix make the address of a day's file after the issuer's: https://whoisagent.io/anchor/<day>.json.
	dayFilePath   = "/anchor/"
	dayFileSuffix = ".json"
	// The reasons a key is withdrawn: its holder retired it, it was revoked (by its organization, with its agent, or in a
	// revoke-all, or as an active key of the agents of an organization that was closed or suspended that day), or its
	// organization lost the domain it was verified for.
	reasonRetired    = "retired"
	reasonRevoked    = "revoked"
	reasonDomainLost = "domain_lost"
	// maxDayFileBytes is the most the tool reads of a day's file: at the daily cap of a million records a file is about 74 MB, and
	// a file of the trust repository may have 100 MB.
	maxDayFileBytes = 100 << 20
	// maxProofBytes is the most the tool reads of a proof: a proof that holds the path to a Bitcoin block is a few KB.
	maxProofBytes = 1 << 20
	// hashHexLength is the length of the hex of a SHA-256.
	hashHexLength = 64
)

// dayFileURL writes the address of the file of a day.
func dayFileURL(day string) string {
	return issuerURL + dayFilePath + day + dayFileSuffix
}

// withdrawal is a signing key a day's file lists as withdrawn on that day, with why. The file names the key, not whoever
// holds it: the same public key may be an agent's key in more than one organization.
type withdrawal struct {
	Thumbprint string `json:"thumbprint"`
	Reason     string `json:"reason"`
}

// dayFile is a day's file as it was read.
type dayFile struct {
	day       string
	date      time.Time
	records   []string
	withdrawn []withdrawal
	// sum is the SHA-256 of the exact bytes of the file, which is what the trust workflow stamps.
	sum [sha256.Size]byte
}

// sumText writes the SHA-256 of the file in hex.
func (file dayFile) sumText() string {
	return hex.EncodeToString(file.sum[:])
}

// validDigestText reports whether text is a hash as the service writes one (internal/signing): sha256: and 64 lowercase
// hex digits.
func validDigestText(text string) bool {
	digits, found := strings.CutPrefix(text, "sha256:")
	return found && len(digits) == hashHexLength && strings.Trim(digits, "0123456789abcdef") == ""
}

// dayFileSizeLimit is the most the tool reads of a day's file. It is maxDayFileBytes; a variable only so that a test can lower it and
// show that a file over it is refused without writing a file of 100 MB.
var dayFileSizeLimit int64 = maxDayFileBytes

// readLimited reads a file the tool is given, at most limit bytes.
func readLimited(name string, limit int64) ([]byte, error) {
	file, err := os.Open(name) //nolint:gosec // the file is the one the user named on the command line
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is more than %d bytes", name, limit)
	}
	return data, nil
}

// parseDayFile reads a day's file strictly: one JSON object with exactly the members v, day, hash, records and withdrawn,
// none twice, and nothing after it but white space; version 1, a day that is a date written as the service writes it,
// the hash sha256; the record hashes and the thumbprints each in the form of a hash, strictly ascending (so none twice);
// and each reason one of the three. A file that is read differently by two readers is a file one of them may be fooled
// by, so a member twice or a member that is not known is refused, not skipped.
func parseDayFile(data []byte) (dayFile, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if opening, err := decoder.Token(); err != nil || opening != json.Delim('{') {
		return dayFile{}, errors.New("the file is not one JSON object")
	}
	var (
		version   *int
		day, hash *string
		records   *[]string
		withdrawn *[]withdrawal
	)
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return dayFile{}, fmt.Errorf("the file is not one JSON object: %w", err)
		}
		name, _ := token.(string)
		if seen[name] {
			return dayFile{}, fmt.Errorf("the file has the member %s twice", safe(name))
		}
		seen[name] = true
		switch name {
		case "v":
			err = decoder.Decode(&version)
		case "day":
			err = decoder.Decode(&day)
		case "hash":
			err = decoder.Decode(&hash)
		case "records":
			err = decoder.Decode(&records)
		case "withdrawn":
			withdrawn, err = decodeWithdrawals(decoder)
		default:
			return dayFile{}, fmt.Errorf("the file has the member %s, which a file of version %d does not have", safe(name), dayFileVersion)
		}
		if err != nil {
			return dayFile{}, fmt.Errorf("the member %s is not what a day's file holds there: %w", name, err)
		}
	}
	if _, err := decoder.Token(); err != nil {
		return dayFile{}, fmt.Errorf("the file is not one JSON object: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return dayFile{}, errors.New("the file holds more than one JSON value")
	}
	if version == nil || day == nil || hash == nil || records == nil || withdrawn == nil {
		return dayFile{}, errors.New("the file lacks one of the members v, day, hash, records and withdrawn, or one of them is null")
	}
	if *version != dayFileVersion {
		return dayFile{}, fmt.Errorf("this checker reads version %d of the day's file and this one is version %d: use a checker that knows it", dayFileVersion, *version)
	}
	date, err := time.Parse(dayLayout, *day)
	if err != nil || date.Format(dayLayout) != *day {
		return dayFile{}, fmt.Errorf("the day %s is not a date written as yyyy-mm-dd", safe(*day))
	}
	if *hash != dayFileHash {
		return dayFile{}, fmt.Errorf("the file names the hash %s, and a day's file of version %d uses %s", safe(*hash), dayFileVersion, dayFileHash)
	}
	for index, record := range *records {
		switch {
		case !validDigestText(record):
			return dayFile{}, fmt.Errorf("the record hash number %d is not sha256: and 64 lowercase hex digits", index+1)
		case index > 0 && (*records)[index-1] >= record:
			return dayFile{}, fmt.Errorf("the record hashes are not in strictly ascending order at number %d", index+1)
		}
	}
	for index, key := range *withdrawn {
		switch {
		case !validDigestText(key.Thumbprint):
			return dayFile{}, fmt.Errorf("the thumbprint number %d is not sha256: and 64 lowercase hex digits", index+1)
		case key.Reason != reasonRetired && key.Reason != reasonRevoked && key.Reason != reasonDomainLost:
			return dayFile{}, fmt.Errorf("the thumbprint number %d has the reason %s, which is none of %s, %s and %s", index+1, safe(key.Reason), reasonRetired, reasonRevoked, reasonDomainLost)
		case index > 0 && (*withdrawn)[index-1].Thumbprint >= key.Thumbprint:
			return dayFile{}, fmt.Errorf("the thumbprints are not in strictly ascending order at number %d", index+1)
		}
	}
	return dayFile{day: *day, date: date, records: *records, withdrawn: *withdrawn, sum: sha256.Sum256(data)}, nil
}

// decodeWithdrawals reads the member withdrawn token by token, as parseDayFile reads the top level: encoding/json would take
// a member of an entry whose name differs only in case, and keep the last of a member given twice, so that one entry could
// name one key to this program and another to a reader that matches names exactly. A null is no list (nil, and no error).
func decodeWithdrawals(decoder *json.Decoder) (*[]withdrawal, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if token == nil {
		return nil, nil
	}
	if token != json.Delim('[') {
		return nil, errors.New("it is not a list")
	}
	withdrawn := []withdrawal{}
	for decoder.More() {
		entry, err := decodeWithdrawal(decoder)
		if err != nil {
			return nil, err
		}
		withdrawn = append(withdrawn, entry)
	}
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	return &withdrawn, nil
}

// decodeWithdrawal reads one entry of withdrawn: an object with the members thumbprint and reason, each once and by its exact
// name, and no other.
func decodeWithdrawal(decoder *json.Decoder) (withdrawal, error) {
	opening, err := decoder.Token()
	if err != nil {
		return withdrawal{}, err
	}
	if opening != json.Delim('{') {
		return withdrawal{}, errors.New("an entry is not an object")
	}
	var entry withdrawal
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return withdrawal{}, err
		}
		name, _ := token.(string)
		if seen[name] {
			return withdrawal{}, fmt.Errorf("an entry has the member %s twice", safe(name))
		}
		seen[name] = true
		var value *string
		switch name {
		case "thumbprint":
			value = &entry.Thumbprint
		case "reason":
			value = &entry.Reason
		default:
			return withdrawal{}, fmt.Errorf("an entry has the member %s, which an entry of version %d does not have", safe(name), dayFileVersion)
		}
		if err := decoder.Decode(value); err != nil {
			return withdrawal{}, err
		}
	}
	if _, err := decoder.Token(); err != nil {
		return withdrawal{}, err
	}
	return entry, nil
}

// lists reports whether the file lists a record hash.
func (file dayFile) lists(recordHash string) bool {
	_, found := slices.BinarySearch(file.records, recordHash)
	return found
}

// withdrawalOf returns the reason the file gives for a thumbprint, and whether it lists it.
func (file dayFile) withdrawalOf(thumbprint string) (string, bool) {
	index, found := slices.BinarySearchFunc(file.withdrawn, thumbprint, func(entry withdrawal, target string) int {
		return strings.Compare(entry.Thumbprint, target)
	})
	if !found {
		return "", false
	}
	return file.withdrawn[index].Reason, true
}

// The proof of a day's file: an OpenTimestamps detached timestamp file (the .ots file the client writes). It begins with
// a magic of 31 bytes, then the version (1), the operation that made the digest (SHA-256, tag 0x08) and the digest of 32
// bytes, which is the SHA-256 of the file that was stamped, and then the path from that digest to the attestations: the
// calendars' pending attestations and, once the calendar has been confirmed, the Bitcoin block header attestation. This
// program reads the part up to the digest and no more. Reading the path and asking Bitcoin whether the block holds it is
// what `ots verify` does, and nothing here stands in for it.
var proofMagic = []byte("\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94")

const (
	proofVersion = 1
	// proofOpSHA256 is the tag of the operation that hashes the stamped file with SHA-256.
	proofOpSHA256 = 0x08
)

// parseProof reads the header of a proof and returns the digest it stamps.
func parseProof(data []byte) ([sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	rest, found := bytes.CutPrefix(data, proofMagic)
	if !found {
		return digest, errors.New("the file is not an OpenTimestamps proof: it does not begin with the header of one")
	}
	if len(rest) == 0 || rest[0] != proofVersion {
		return digest, fmt.Errorf("this checker reads version %d of the proof file: use the ots client to read this one", proofVersion)
	}
	rest = rest[1:]
	if len(rest) == 0 || rest[0] != proofOpSHA256 {
		return digest, errors.New("the proof does not stamp a SHA-256 digest of a file, which is what the daily file is stamped with")
	}
	rest = rest[1:]
	if len(rest) <= sha256.Size {
		return digest, errors.New("the proof ends before its digest, or has nothing after it")
	}
	copy(digest[:], rest[:sha256.Size])
	return digest, nil
}

// unreadable is the error of a file the tool could not read at all, which is a command that could not be done (exit 2), and
// not a record that is refused.
type unreadable struct{ error }

// Unwrap returns the error that says why the file could not be read.
func (problem *unreadable) Unwrap() error { return problem.error }

// withdrawnKey is a key of a receipt that a day's file lists, with the day and the reason.
type withdrawnKey struct {
	thumbprint string
	day        string
	reason     string
}

// anchorReport is what the daily files say of a record.
type anchorReport struct {
	// recordDay is the UTC day of the record's own time, and recordHash the hash of its exact bytes.
	recordDay  string
	recordHash string
	// file is the file of the record's day, or nil when none was given.
	file *dayFile
	// stamped says that a proof that was given stamps the digest of that file.
	stamped bool
	// files is how many day files were given, and proofs how many proofs.
	files, proofs int
	// isReceipt says that the record is a receipt, which the withdrawals of its signing keys are read for, and keys are the
	// keys it lists as active (none for a signed answer, and none for a receipt of an agent with no active key). shownKey says
	// that keys is the one key a presenter showed for a challenge, which is all that challenge verify reads the files for, and
	// not every active key of the receipt.
	isReceipt bool
	keys      []string
	shownKey  bool
	// from and to are the first and last day whose withdrawals matter: the record's day, and the day of the time of the
	// action (--at). withdrawn are the keys the files list as withdrawn from then, in the order of the days.
	from, to  string
	withdrawn []withdrawnKey
	// missing are the days from from to to, up to the last day that was given a file, that have none: what was withdrawn on
	// them is not known. lastDay is the last day of any file that was given, and unknownAfter says that to is later than it,
	// so that what was withdrawn on the days after it is not known.
	missing      []string
	lastDay      string
	unknownAfter bool
}

// readAnchor reads the day files and the proofs a command was given and says what they hold of a record: the hash of the
// record is what a file must list, madeAt is the record's time, at the time of the action, and keys the signing keys a
// receipt lists as active. The first rule that fails is the error: a file or a proof that cannot be read, two files of one
// day, a proof of a file that was not given, and a record that the file of its day does not list.
func readAnchor(dayFileNames, proofNames []string, record []byte, madeAt, at time.Time, isReceipt bool, keys []string) (anchorReport, error) {
	report := anchorReport{
		recordDay: madeAt.UTC().Format(dayLayout), recordHash: signing.RecordHash(bytes.TrimSpace(record)), isReceipt: isReceipt, keys: keys,
		files: len(dayFileNames), proofs: len(proofNames),
	}
	files := make([]dayFile, 0, len(dayFileNames))
	for _, name := range dayFileNames {
		data, err := readLimited(name, dayFileSizeLimit)
		if err != nil {
			return anchorReport{}, &unreadable{fmt.Errorf("read the day file: %w", err)}
		}
		file, err := parseDayFile(data)
		if err != nil {
			return anchorReport{}, fmt.Errorf("%s is not a day's file: %w", name, err)
		}
		for _, other := range files {
			if other.day == file.day {
				return anchorReport{}, fmt.Errorf("two day files are for the day %s: give one file for each day", file.day)
			}
		}
		files = append(files, file)
	}
	slices.SortFunc(files, func(left, right dayFile) int { return left.date.Compare(right.date) })
	stamped := map[string]bool{}
	for _, name := range proofNames {
		data, err := readLimited(name, maxProofBytes)
		if err != nil {
			return anchorReport{}, &unreadable{fmt.Errorf("read the proof: %w", err)}
		}
		digest, err := parseProof(data)
		if err != nil {
			return anchorReport{}, fmt.Errorf("%s is not a proof this checker can read: %w", name, err)
		}
		matched := false
		for _, file := range files {
			if file.sum == digest {
				stamped[file.day] = true
				matched = true
			}
		}
		if !matched {
			return anchorReport{}, fmt.Errorf("%s stamps the digest %s, which is the SHA-256 of none of the day files you gave: it is the proof of another file, or the file was changed after it was stamped", name, hex.EncodeToString(digest[:]))
		}
	}
	for index := range files {
		if files[index].day == report.recordDay {
			report.file, report.stamped = &files[index], stamped[files[index].day]
		}
	}
	if report.file != nil && !report.file.lists(report.recordHash) {
		return anchorReport{}, fmt.Errorf("the day's file of %s does not list this record: its hash %s is not among the %d the file holds, so the record is not shown to have been made that day", report.recordDay, report.recordHash, len(report.file.records))
	}
	if len(keys) > 0 {
		report.readWithdrawals(files, at)
	}
	return report, nil
}

// readWithdrawals finds the keys the files list as withdrawn from the record's day to the day of the time of the action,
// both days included, and the days of that stretch the files do not tell of. A withdrawal has a day and no time, so a key
// withdrawn on the day of the action may have been withdrawn after it.
func (report *anchorReport) readWithdrawals(files []dayFile, at time.Time) {
	report.from, report.to = report.recordDay, at.UTC().Format(dayLayout)
	if len(files) > 0 {
		report.lastDay = files[len(files)-1].day
	}
	if report.to < report.from {
		return
	}
	byDay := map[string]*dayFile{}
	for index := range files {
		byDay[files[index].day] = &files[index]
	}
	first, _ := time.Parse(dayLayout, report.from)
	last, _ := time.Parse(dayLayout, report.to)
	for date := first; !date.After(last); date = date.AddDate(0, 0, 1) {
		day := date.Format(dayLayout)
		file := byDay[day]
		switch {
		case file == nil && day > report.lastDay:
			report.unknownAfter = true
		case file == nil:
			report.missing = append(report.missing, day)
		default:
			for _, key := range report.keys {
				if reason, found := file.withdrawalOf(key); found {
					report.withdrawn = append(report.withdrawn, withdrawnKey{thumbprint: key, day: day, reason: reason})
				}
			}
		}
	}
}

// notChecked says, one sentence for each, what the daily files that were given leave out of the check of a record: the file of the
// record's day when none was given for it (NOT YET ANCHORED), and, when withdrawals were looked for (a receipt with an active key,
// or the key a presenter showed for a challenge), the days from the record's day to the day of the action that have no file
// (UNKNOWN on, UNKNOWN after), whose withdrawals are then not known. It is empty when every day that matters has its file. It
// is empty too when no day file was given at all: that check asked for nothing of the files, and the report says that no
// withdrawal was looked for.
func (report anchorReport) notChecked() []string {
	var gaps []string
	if report.file == nil {
		gaps = append(gaps, fmt.Sprintf("NOT YET ANCHORED: whether the daily file of %s lists this record, since you gave no file for that day, the UTC day the record says it was made", report.recordDay))
	}
	if len(report.keys) == 0 {
		return gaps
	}
	subject := "a signing key the receipt lists as active"
	if report.shownKey {
		subject = "the key shown"
	}
	if len(report.missing) > 0 {
		gaps = append(gaps, fmt.Sprintf("UNKNOWN on %s: whether %s was withdrawn then, since you gave no file for %s", strings.Join(report.missing, ", "), subject, dayWord(len(report.missing), "that day", "those days")))
	}
	if report.unknownAfter {
		gaps = append(gaps, fmt.Sprintf("UNKNOWN after %s: whether %s was withdrawn on the days after it, up to %s, the day of the action, since %s is the last day you gave a file for", report.lastDay, subject, report.to, report.lastDay))
	}
	return gaps
}

// printIncomplete writes the first lines of a report that ends in the exit code 4: that the record is genuine, in the words the
// caller gives, that not everything was checked, and what was not, so that nobody has to read on to find it.
func printIncomplete(out io.Writer, genuine string, notChecked []string) {
	say(out, "GENUINE, BUT NOT EVERYTHING WAS CHECKED (exit code 4, which is not the exit code 0 of a record that was checked in full): %s\n", genuine)
	say(out, "What was not checked:\n")
	for _, gap := range notChecked {
		say(out, "- %s.\n", gap)
	}
}

// reasonWords says in words why a key was withdrawn.
func reasonWords(reason string) string {
	switch reason {
	case reasonRetired:
		return "its holder retired it"
	case reasonRevoked:
		return "it was revoked"
	default:
		return "its organization lost the domain it was verified for"
	}
}

// printAnchor says what the daily files say of the record, in words.
func printAnchor(out io.Writer, report anchorReport) {
	say(out, "\nThe daily files you gave (%s and %s):\n", counted(report.files, "file"), counted(report.proofs, "proof"))
	if report.file == nil {
		say(out, "- NOT YET ANCHORED: you gave no file for %s, the UTC day this record says it was made. The file of a day is published after the day has ended, from a little after 00:20 UTC on the next day, at %s: if whoisAgent.io answers 404 for it, the day has no file, and nothing but whoisAgent.io's own word says when this record was made. Check again once the file is out; a day that still has no file three days after it began will never have one.\n", report.recordDay, dayFileURL(report.recordDay))
	} else {
		say(out, "- The file of %s lists this record: the SHA-256 of its exact bytes, %s, is one of the %d record hashes in the file, so, by the account of this file, the record was made that day and its hash was written down before the file was published.\n", report.recordDay, report.recordHash, len(report.file.records))
		say(out, "- The SHA-256 of that file is %s.\n", report.file.sumText())
		if report.stamped {
			say(out, "- A proof you gave names exactly that digest in its header. This program read the header and nothing more, and anyone can write one: run `ots verify` on the proof, with the file next to it, to see whether a Bitcoin block holds it and when. Until you have, the proof shows nothing, about the file or about time.\n")
		} else {
			say(out, "- You gave no proof of that file (--ots), so nothing here says it was stamped. Once the trust repository of whoisAgent.io holds the proof of this file, run `ots verify` on it to see which Bitcoin block holds it and when.\n")
		}
	}
	switch {
	case !report.isReceipt:
		return
	case len(report.keys) == 0:
		say(out, "- The receipt lists no active signing key, so there is no withdrawal of a key to look for.\n")
	default:
		printWithdrawals(out, report)
	}
}

// printWithdrawals says which of the receipt's active keys the files list as withdrawn, and for which days they say nothing.
func printWithdrawals(out io.Writer, report anchorReport) {
	if report.to < report.from {
		say(out, "- The time of the action (--at) is on %s, a day before %s, the day of the record, which this program takes as made, within the few minutes of difference between clocks that it allows. A withdrawal that a file lists on or after the day of the record came after the action, so none is read.\n", report.to, report.from)
		return
	}
	for _, key := range report.withdrawn {
		say(out, "- WITHDRAWN: the key %s, which the receipt lists as active, was withdrawn on %s: %s. The file has a day and no time, so ", safe(key.thumbprint), key.day, reasonWords(key.reason))
		if key.day == report.to {
			say(out, "that is the day of the action, and the key may have been withdrawn before or after it.\n")
		} else {
			say(out, "it was withdrawn before the day of the action, %s.\n", report.to)
		}
	}
	if len(report.withdrawn) == 0 {
		subject := fmt.Sprintf("None of the %d keys the receipt lists as active is", len(report.keys))
		switch {
		case report.shownKey:
			subject = "The key shown, which the receipt lists as active, is not"
		case len(report.keys) == 1:
			subject = "The one key the receipt lists as active is not"
		}
		say(out, "- %s withdrawn in the files you gave, for the days from %s to %s%s.\n", subject, report.from, report.to, knownWords(report))
	}
	if len(report.missing) > 0 {
		say(out, "- UNKNOWN on %s: you gave no file for %s, so what was withdrawn then is not known.\n", strings.Join(report.missing, ", "), dayWord(len(report.missing), "that day", "those days"))
	}
	if report.unknownAfter {
		say(out, "- UNKNOWN after %s: that is the last day you gave a file for, and the time of the action, %s, is later. A key withdrawn on a later day is not shown here: fetch the files of the days up to the day of the action, that day's included (the file of a day is published after the day has ended, from a little after 00:20 UTC on the next day).\n", report.lastDay, report.to)
	}
}

// counted writes a number of things: "1 file", "3 files", "0 proofs".
func counted(count int, noun string) string {
	if count == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", count, noun)
}

// dayWord is the singular for one day and the plural for more.
func dayWord(count int, one, more string) string {
	if count == 1 {
		return one
	}
	return more
}

// knownWords says that the days that were not given a file are not part of "none is withdrawn".
func knownWords(report anchorReport) string {
	if len(report.missing) > 0 || report.unknownAfter {
		return ", for the days that you gave a file for (the others are named below)"
	}
	return ""
}

// anchorLimitTime is the limit of the time of a record, which depends on whether a file was given and lists it.
func anchorLimitTime(madeAt time.Time, report *anchorReport, noun string) string {
	switch {
	case report == nil:
		return fmt.Sprintf("- It does not prove when it was made. The time %s is whoisAgent.io's own word: you gave no daily file (--day-file), which lists the hash of every record made on its day. Fetch the file of %s from %s and run the check again with it.\n",
			formatTime(madeAt), madeAt.UTC().Format(dayLayout), dayFileURL(madeAt.UTC().Format(dayLayout)))
	case report.file == nil:
		return fmt.Sprintf("- It does not prove when it was made. The time %s is whoisAgent.io's own word until the file of %s is out and lists this %s.\n", formatTime(madeAt), report.recordDay, noun)
	case !report.stamped:
		return fmt.Sprintf("- It does not prove when it was made beyond the daily file, which is whoisAgent.io's own word until a proof stamps it and `ots verify` has confirmed the proof: the file lists this %s for %s, and a stamp that is confirmed shows that the file, and so the %s, existed by the time of its Bitcoin block.\n", noun, report.recordDay, noun)
	default:
		return fmt.Sprintf("- It does not prove when it was made beyond what `ots verify` finds for the proof of the file of %s, which this program did not read: if it confirms, this %s existed by the time of the Bitcoin block that holds the proof. That is a latest time, not an earliest one, and it is the time of the block, not of the %s.\n", report.recordDay, noun, noun)
	}
}

// anchorLimitWithdrawn is the limit of a receipt about keys withdrawn since it was made, which depends on the files given.
func anchorLimitWithdrawn(report *anchorReport) string {
	switch {
	case report == nil:
		return "- It does not prove that a signing key was not withdrawn after the receipt was made. You gave no daily file (--day-file), so this program did not look for a withdrawn key, and the exit code 0 says nothing of one: a key it lists as active may have been retired or revoked since. Fetch the files of the days from the receipt's day to the day of the action and run the check again with them, and give the time of the action with --at.\n"
	case report.unknownAfter || len(report.missing) > 0:
		return "- It does not prove that a signing key was not withdrawn on the days named above as unknown, and a withdrawal has a day and no time. A daily file names the key, not whoever holds it.\n"
	default:
		return "- It does not prove that a signing key was not withdrawn after the day of the action, whose files this program does not read, and a daily file has the day of a withdrawal and no time, so one on the day of the action may be before or after it. A daily file names the key, not whoever holds it.\n"
	}
}

// anchorLimitSource is the limit of the daily files themselves, when some were given: nothing signs them, so they are whoisagent's
// only if the reviewer took them from whoisagent. It is empty when no file was given.
func anchorLimitSource(report *anchorReport) string {
	if report == nil {
		return ""
	}
	return fmt.Sprintf("- It does not prove that the daily files and proofs you gave are whoisAgent.io's: nothing in them is signed, and this program reads what it is given. Take each file yourself from %s or from the trust repository of whoisAgent.io, and its proof from that repository, never from the one who gives you the record: a file that leaves a withdrawal out, or lists a record that whoisAgent.io never made, is easy to write.\n", dayFileURL("<yyyy-mm-dd>"))
}

// keysNotWithdrawn returns the keys that no file the report read lists as withdrawn.
func keysNotWithdrawn(keys []string, withdrawn []withdrawnKey) []string {
	var left []string
	for _, key := range keys {
		if !slices.ContainsFunc(withdrawn, func(entry withdrawnKey) bool { return entry.thumbprint == key }) {
			left = append(left, key)
		}
	}
	return left
}
