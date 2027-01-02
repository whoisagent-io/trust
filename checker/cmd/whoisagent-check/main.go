// Command whoisagent-check is the reference checker of the signed records of whoisagent: its receipts and the signed
// answers of its checks. A reviewer builds it from its source and uses it to check a record years later, with no call
// to whoisagent:
//
//	whoisagent-check receipt <file> --keys <key set file> [--at <time>] [--key-fingerprint sha256:<hex>]... [--day-file <file>]... [--ots <file>]...
//	whoisagent-check answer <file> --keys <key set file> [--at <time>] [--key-fingerprint sha256:<hex>]... [--nonce <nonce>]
//	    [--called <address> | --own-address <address>] [--day-file <file>]... [--ots <file>]...
//	whoisagent-check challenge sign --key <key file> --agent <id> --audience <host> --challenge <hex>
//	whoisagent-check challenge verify --receipt <file> --keys <key set file> --alg <alg> --public-key <key> --audience <host>
//	    --challenge <hex> --answer <signature> [--at <time>] [--key-fingerprint sha256:<hex>]... [--day-file <file>]... [--ots <file>]...
//	whoisagent-check signing-key new --alg <Ed25519|ML-DSA-65> --out <file>
//	whoisagent-check signing-key prove --key <key file> --agent <id> [--signed-at <Unix seconds>]
//
// --day-file (once for each day) gives the daily files of the anchor, and --ots the OpenTimestamps proofs of them: see anchor.go.
//
// It imports only internal/signing and the standard library, so that the program a reviewer has to trust is small:
// the format of a record is read by that one package, and the few constants of the receipt (its type, its version,
// the labels of the two signed messages) are written out here, and the service's own tests hold them equal to the
// service's.
// It prints every limit of a receipt and of a signed answer of POST /v1/verify in words, since a record that was checked
// says less than a reader may think.
//
// The exit code is 0 when the record is accepted, 1 when it is refused (the reason is on standard error, and a record that
// the daily file of its day does not list is refused), 2 when the command was not understood or could not be done, and 3
// when the record is genuine and says something that is not a pass: a signed answer that records a check that was refused,
// a receipt that lists an active signing key that a daily file shows withdrawn by the day of the action, or an answer to a
// challenge signed with a key that a daily file shows withdrawn by then, so that a script that reads 0 as a verification is
// never told so. It is 4 when the record is genuine and nothing in it is against it, and this program did not check all of what
// it was asked to: a signed answer of a check that passed that was not compared with the nonce or the address of the reviewer's
// check, or day files that were given and leave out the file of the record's day or, where withdrawals are read, of a later
// day up to the day of the action. 3 wins over 4. A check that was given no day file at all is not 4 for a day with no file, and
// where withdrawals would be read the report says that it did not look for a withdrawn key.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/whoisagent-io/trust/checker/internal/signing"
)

// What a receipt of version 1 is, and the two messages an agent signs. They are the service's own constants,
// written out so that this program need not import the service, which is not published; the service's own tests hold
// them equal to these.
const (
	receiptType       = "whoisagent-receipt+jws"
	answerType        = "whoisagent-check+jws"
	receiptVersion    = 1
	issuerURL         = "https://whoisagent.io"
	proofLabel        = "whoisagent/signing-key/v1"
	challengeLabel    = "whoisagent/challenge/v1"
	agentIDPrefix     = "wia_"
	agentIDBodyLength = 43
)

// Limits of what the tool reads and accepts.
const (
	// maxFileBytes is the most the tool reads of one file: a receipt is about 8 KB, and a key set of a few keys is
	// smaller than the 64 KB internal/signing takes.
	maxFileBytes = 1 << 20
	// clockSkew is how far after the time of the check a receipt's iat may be, for the receipt to be believed.
	clockSkew = 5 * time.Minute
	// minChallengeBytes is the shortest challenge a reviewer should use: 128 bits, as a nonce is.
	minChallengeBytes = 16
	// receiptMaxLife is the longest a receipt lasts, from iat to exp, in seconds: 30 days. The service refuses to make a longer one, and
	// truncates every time to the second, so the difference of the two members is a whole number of seconds that is at most this. A receipt
	// that lasts longer was not made by the service as it is written, however well it is signed.
	receiptMaxLife = 30 * 24 * 60 * 60
	// receiptMaxLifeWithoutActiveKey is the longest, in seconds, that a receipt lasts when it lists no active signing key of its agent: an
	// hour, since a receipt that nobody can answer a challenge for is one that anyone who holds a copy can present.
	receiptMaxLifeWithoutActiveKey = 60 * 60
	// maxHostLength and maxLabelLength are the longest host name and the longest label of one, in characters (RFC 1035).
	maxHostLength  = 253
	maxLabelLength = 63
	// keyFileVersion is the v of a key file.
	keyFileVersion = 1
	// signerKeyID is the kid the tool gives the signer it makes from a key file: it signs no record.
	signerKeyID = "agent-signing-key"
)

// The fingerprints of the keys whoisagent has published to sign receipts, which are the default pins of every check:
// the two keys of version 1 in the key set that whoisagent serves at https://whoisagent.io/.well-known/whoisagent-keys.json
// and keeps in the public repository whoisagent-io/trust. This list is updated, and this program published again,
// with each new key, and a build that is older than a key refuses the key set that holds it. A fingerprint names a
// public key: it is not a secret.
const (
	builtInEd25519Pin = "sha256:9e7d5ace3fc9803503098be9613f0f69be4452749ca84793b5a7c563ec069fc6" // gitleaks:allow (a public key's fingerprint, not a secret)
	builtInMLDSA65Pin = "sha256:47abfc7edc3ac9479243e7866f6450816cf6b9fec530cfc1e8e783a22b756fb0" // gitleaks:allow (a public key's fingerprint, not a secret)
)

// builtInPins returns the fingerprints built into this program.
func builtInPins() []string {
	return []string{builtInEd25519Pin, builtInMLDSA65Pin}
}

// pinSet is the fingerprints that every key of a key set must be among, and whether they are the built-in ones.
type pinSet struct {
	fingerprints []string
	builtIn      bool
}

// pinsFor returns the pins of a check: the fingerprints the reviewer gave with --key-fingerprint, which replace the
// built-in ones entirely, or the built-in ones when none was given. There is no check without pins: a key set that
// anyone made would pass it.
func pinsFor(given []string) pinSet {
	if len(given) > 0 {
		return pinSet{fingerprints: slices.Clone(given)}
	}
	return pinSet{fingerprints: builtInPins(), builtIn: true}
}

// Exit codes.
const (
	exitAccepted = 0
	exitRefused  = 1
	exitUsage    = 2
	// exitNotPassed is the code of a record that is genuine and is not a pass, so that a script that reads 0 as "verified"
	// is not told so: a signed answer that records a check that was refused, a receipt that lists as active a signing key
	// that a daily file shows withdrawn by the day of the action, or an answer to a challenge signed with such a key.
	exitNotPassed = 3
	// exitIncomplete is the code of a record that is genuine and passes, and that this program did not check in full: a signed
	// answer of a check that passed that was given no --nonce, or no --called or --own-address, to compare it with the check the
	// reviewer made, or day files that were given and have no file for the record's day or, where withdrawals are read, for a day
	// after it up to the day of the action. The report names what was not checked in its first lines. 3 is the code of a record
	// that is not a pass, and wins over 4.
	exitIncomplete = 4
)

// main runs the command the arguments name and exits with its code.
func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now))
}

// run runs one command. now is the clock, which --at replaces for a check.
func run(args []string, stdout, stderr io.Writer, now func() time.Time) int {
	if len(args) == 0 {
		return usage(stderr, "no command given")
	}
	switch args[0] {
	case "receipt":
		return runReceipt(args[1:], stdout, stderr, now)
	case "answer":
		return runAnswer(args[1:], stdout, stderr, now)
	case "challenge":
		if len(args) < 2 {
			return usage(stderr, "challenge needs sign or verify")
		}
		switch args[1] {
		case "sign":
			return runChallengeSign(args[2:], stdout, stderr)
		case "verify":
			return runChallengeVerify(args[2:], stdout, stderr, now)
		}
		return usage(stderr, fmt.Sprintf("challenge %q is not a command", args[1]))
	case "signing-key":
		if len(args) < 2 {
			return usage(stderr, "signing-key needs new or prove")
		}
		switch args[1] {
		case "new":
			return runSigningKeyNew(args[2:], stdout, stderr)
		case "prove":
			return runSigningKeyProve(args[2:], stdout, stderr, now)
		}
		return usage(stderr, fmt.Sprintf("signing-key %q is not a command", args[1]))
	case "help", "-h", "--help":
		_, _ = io.WriteString(stdout, usageText)
		return exitAccepted
	}
	return usage(stderr, fmt.Sprintf("%q is not a command", args[0]))
}

// usageText is what help prints, and what a command that was not understood is followed by.
const usageText = `usage:
  whoisagent-check receipt <file> --keys <key set file> [--at <RFC 3339 time>] [--key-fingerprint sha256:<hex>]...
        [--day-file <file>]... [--ots <file>]...
  whoisagent-check answer <file> --keys <key set file> [--at <RFC 3339 time>] [--key-fingerprint sha256:<hex>]...
        [--nonce <the nonce you sent>] [--called <the address you called, or none> | --own-address <your own address>]
        [--day-file <file>]... [--ots <file>]...
  whoisagent-check challenge sign --key <key file> --agent <agent id> --audience <the reviewer's host name> --challenge <hex, at least 16 bytes>
  whoisagent-check challenge verify --receipt <file> --keys <key set file> --alg <Ed25519|ML-DSA-65>
        --public-key <base64url> --audience <your host name> --challenge <hex> --answer <base64url> [--at <time>]
        [--key-fingerprint sha256:<hex>]... [--day-file <file>]... [--ots <file>]...
  whoisagent-check signing-key new --alg <Ed25519|ML-DSA-65> --out <file>
  whoisagent-check signing-key prove --key <key file> --agent <agent id> [--signed-at <Unix seconds>]

Every key of the key set must be pinned: by default to the fingerprints built into this program, which are the keys
whoisAgent.io had published when it was built. --key-fingerprint, once for each key, replaces them entirely (take them from
the trust repository of whoisAgent.io). A check with a key that is not pinned is refused, and there is no check without pins.

--nonce and --called or --own-address (the names of the members of the answer) say which check you made: when given, they must be
the nonce and the address the answer holds, in the form whoisAgent.io compares (the scheme and the host in lower case, the host as
an A-label, no :443, one slash at the end taken off; a bare host ends in /; none for a check with no address), or the answer is
refused as the answer to another check. When you give none, or the nonce without an address or an address without the nonce, this
program cannot tell whose check the answer is: the exit code is 4, not 0, and the report says first what it did not compare. A
script must pass them.

--audience is the host name of the reviewer, in lower case, as an A-label (a name with letters outside ASCII is written as its
xn-- form), with no scheme, port, path or trailing dot: the agent signs it with the challenge, and an answer made for another
audience is refused. An agent should sign only when the audience is the party it is really talking to, and this program cannot see
whether it did: a signature shows the audience that was signed, and not that the agent knew who was asking.

--day-file gives a daily file of the anchor, the one of the UTC day of the record and, for a receipt with an active key or a
challenge, the ones of the days after it up to the day of --at (the time of the action: now when left out); give it once for each day. Fetch them from
https://whoisagent.io/anchor/<yyyy-mm-dd>.json or from the trust repository yourself, never from the one who gives you the record:
nothing signs them. The record must be in the file of its day. The report names the keys of the receipt that a file lists as
withdrawn, and the days it cannot tell of ("not yet anchored" when the record's own day has no file, "unknown on <day>" for a day
between with no file, "unknown after <last day>" for later days): when it was given a file and a day that matters has none, the exit
code is 4, and the report names the days in its first lines. Given no --day-file at all, a day with no file does not make it 4, and
the report of a receipt with an active key or of a challenge says that it did not look for a withdrawn key. --ots gives the .ots proof of a daily file, which this program matches to
the file by its SHA-256; it does not read the Bitcoin attestation: that is what the ots client's verify command does.

exit code 0: accepted, and everything that was asked for was checked; 1: refused, with the reason on standard error; 2: the command
was not understood or could not be done; 3: the record is genuine and is not a pass: a signed answer that records a check that was
refused, a receipt with an active signing key that a daily file shows withdrawn by the day of the action, or an answer to a challenge
whose key a daily file shows withdrawn by then; 4: the record is genuine, and not everything was checked: an answer of a check that
passed that was not compared with the nonce and the address of your check, or day files given that lack the file of the record's day
or, for a receipt with an active key or a challenge, of a day after it up to the day of the action. 3 wins over 4.
`

// say writes formatted text to a writer. A report that cannot be written, to a closed pipe say, has nowhere to be
// reported to, and the exit code is what the caller reads.
func say(out io.Writer, format string, arguments ...any) {
	_, _ = fmt.Fprintf(out, format, arguments...)
}

// usage prints a problem with the command line and the usage text, and returns exitUsage.
func usage(stderr io.Writer, problem string) int {
	say(stderr, "whoisagent-check: %s\n\n%s", problem, usageText)
	return exitUsage
}

// fail prints why a command could not be done, and returns exitUsage.
func fail(stderr io.Writer, format string, arguments ...any) int {
	say(stderr, "whoisagent-check: "+format+"\n", arguments...)
	return exitUsage
}

// refuse prints why a record is refused, and returns exitRefused.
func refuse(stderr io.Writer, reason error) int {
	say(stderr, "REFUSED: %v\n", reason)
	return exitRefused
}

// stringList is a flag that may be given more than once.
type stringList []string

// String returns the values joined.
func (list *stringList) String() string { return strings.Join(*list, ",") }

// Set adds one value.
func (list *stringList) Set(value string) error {
	*list = append(*list, value)
	return nil
}

// newFlagSet makes the flag set of a command, which reports its own errors on stderr.
func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	return flags
}

// parseFlags parses the arguments of a command that may start with one positional value, the file (written first
// in the usage), and returns it. It returns false when the arguments are not understood; flag has already said why.
func parseFlags(flags *flag.FlagSet, args []string, positional bool) (string, bool) {
	file := ""
	if positional && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		file, args = args[0], args[1:]
	}
	if err := flags.Parse(args); err != nil {
		return "", false
	}
	if positional && file == "" && flags.NArg() == 1 {
		file = flags.Arg(0)
	} else if flags.NArg() != 0 {
		say(flags.Output(), "whoisagent-check: unexpected argument %q\n", flags.Arg(0))
		return "", false
	}
	return file, true
}

// readFile reads a file the tool is given, at most maxFileBytes.
func readFile(name string) ([]byte, error) {
	file, err := os.Open(name) //nolint:gosec // the file is the one the user named on the command line
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileBytes {
		return nil, fmt.Errorf("%s is more than %d bytes", name, maxFileBytes)
	}
	return data, nil
}

// ---------------------------------------------------------------------------------------------
// The receipt.
// ---------------------------------------------------------------------------------------------

// receiptPayload is the payload of a receipt of version 1, as the checker reads it.
type receiptPayload struct {
	Version   int    `json:"v"`
	Issuer    string `json:"iss"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
	ID        string `json:"jti"`
	Host      string `json:"host"`
	Domain    struct {
		Methods []string `json:"methods"`
	} `json:"domain"`
	VerifiedAt    string       `json:"verified_at"`
	LastCheckedAt string       `json:"last_checked_at"`
	OrgID         string       `json:"org_id"`
	AgentID       string       `json:"agent_id"`
	SigningKeys   []receiptKey `json:"signing_keys"`
	Statement     string       `json:"statement"`
}

// receiptKey is one signing key of the agent as a receipt lists it.
type receiptKey struct {
	Algorithm    string `json:"alg"`
	Thumbprint   string `json:"thumbprint"`
	Status       string `json:"status"`
	RegisteredAt string `json:"registered_at"`
	RetiredAt    string `json:"retired_at"`
	RevokedAt    string `json:"revoked_at"`
}

// checkedReceipt is a receipt that passed every check.
type checkedReceipt struct {
	payload  receiptPayload
	verified verifiedRecord
	at       time.Time
}

// hasActiveKey says whether a receipt lists a signing key as active.
func hasActiveKey(keys []receiptKey) bool {
	return slices.ContainsFunc(keys, func(key receiptKey) bool { return key.Status == "active" })
}

// activeKeys returns the thumbprints the receipt lists as active.
func (receipt checkedReceipt) activeKeys() []string {
	var active []string
	for _, key := range receipt.payload.SigningKeys {
		if key.Status == "active" {
			active = append(active, key.Thumbprint)
		}
	}
	return active
}

// checkReceipt checks a receipt as the format and the policy of version 1 say, in this order: the key set is read
// strictly and every key in it is pinned (to the fingerprints built in, or the ones given); the record is a JWS with exactly one
// Ed25519 and one ML-DSA-65 signature of the type of a receipt, by keys of the set, with no header rule that is not
// understood, both verifying, and each key valid when the receipt was made; the payload names each member once, as readPayload says; it is a
// receipt of version 1 from the service that lists at least one place where the proof of the domain was found; it ends after
// it was made, and not later than the service makes a receipt last (30 days, or 1 hour when it lists no active key); it was
// not made after the time of the check (by more than a few minutes) and has not expired.
// The first rule that fails is the error.
func checkReceipt(record, keySetFile []byte, pins pinSet, at time.Time) (checkedReceipt, error) {
	verified, err := verifyRecord(record, keySetFile, pins, receiptType, "receipt")
	if err != nil {
		return checkedReceipt{}, err
	}
	var payload receiptPayload
	if err := readPayload(verified.Payload, &payload); err != nil {
		return checkedReceipt{}, fmt.Errorf("the payload is not a receipt: %w", err)
	}
	// readPayload leaves one iat, the one internal/signing judged the keys at. This holds the two readings to each other.
	if payload.IssuedAt != verified.IssuedAt.Unix() {
		return checkedReceipt{}, errors.New("the payload is not a receipt: it names its time of issue more than once")
	}
	switch {
	case payload.Version != receiptVersion:
		return checkedReceipt{}, fmt.Errorf("this checker reads version %d of the receipt and this one is version %d: use a checker that knows it", receiptVersion, payload.Version)
	case payload.Issuer != issuerURL:
		return checkedReceipt{}, fmt.Errorf("the receipt names the issuer %s, and whoisAgent.io's is %s", safe(payload.Issuer), issuerURL)
	case len(payload.Domain.Methods) == 0:
		// A receipt says that the organization controls the host, which it proved in one of its four places, so it lists at least one. The service makes
		// no receipt while the latest check of the domain found the proof in none, so a record whose list is empty (or null, or missing) is not
		// one of its receipts, whatever its signatures say.
		return checkedReceipt{}, errors.New("the payload is not a receipt: it lists no place where the proof of the domain was found (domain.methods is empty), and whoisAgent.io makes no receipt without one")
	case payload.ExpiresAt <= payload.IssuedAt:
		return checkedReceipt{}, errors.New("the receipt ends before it was made")
	case payload.ExpiresAt-payload.IssuedAt > receiptMaxLife:
		return checkedReceipt{}, fmt.Errorf("the receipt lasts %s, and a receipt of whoisAgent.io lasts 30 days at most: it was not made as the service makes them",
			lifeWords(payload.ExpiresAt-payload.IssuedAt))
	case payload.ExpiresAt-payload.IssuedAt > receiptMaxLifeWithoutActiveKey && !hasActiveKey(payload.SigningKeys):
		return checkedReceipt{}, fmt.Errorf("the receipt lasts %s and lists no active signing key, and such a receipt lasts 1 hour at most: it was not made as the service makes them",
			lifeWords(payload.ExpiresAt-payload.IssuedAt))
	case time.Unix(payload.IssuedAt, 0).After(at.Add(clockSkew)):
		return checkedReceipt{}, fmt.Errorf("the receipt says it was made at %s, which is after the time of the check, %s", formatTime(time.Unix(payload.IssuedAt, 0)), formatTime(at))
	case !time.Unix(payload.ExpiresAt, 0).After(at):
		return checkedReceipt{}, fmt.Errorf("the receipt has expired: it was good from %s until %s, and the time of the check is %s",
			formatTime(time.Unix(payload.IssuedAt, 0)), formatTime(time.Unix(payload.ExpiresAt, 0)), formatTime(at))
	}
	return checkedReceipt{payload: payload, verified: verified, at: at}, nil
}

// readPayload reads the payload of a record, whose signatures verified, into a struct, and refuses what encoding/json alone would
// let through: an object, at any depth, that names a member twice (the decoder keeps the last), and a member of an object the
// program reads whose name is one it knows in another letter case (the decoder takes it for that member). Another checker could
// read such a payload in another way, and the service signs none like it.
func readPayload(payload []byte, target any) error {
	if err := json.Unmarshal(payload, target); err != nil {
		return err
	}
	return checkNames(json.NewDecoder(bytes.NewReader(payload)), reflect.TypeOf(target))
}

// checkNames reads the next JSON value and checks the names of every object in it. The type is the one the value is read into, or
// nil for a value that the program ignores, in which no name is known.
func checkNames(decoder *json.Decoder, read reflect.Type) error {
	for read != nil && read.Kind() == reflect.Pointer {
		read = read.Elem()
	}
	opening, err := decoder.Token()
	if err != nil {
		return err
	}
	switch opening {
	case json.Delim('['):
		var element reflect.Type
		if read != nil && read.Kind() == reflect.Slice {
			element = read.Elem()
		}
		for decoder.More() {
			if err := checkNames(decoder, element); err != nil {
				return err
			}
		}
	case json.Delim('{'):
		known := membersOf(read)
		seen := map[string]struct{}{}
		for decoder.More() {
			token, err := decoder.Token()
			if err != nil {
				return err
			}
			name, _ := token.(string)
			if _, isRepeated := seen[name]; isRepeated {
				return fmt.Errorf("an object in it names the member %s twice", safe(name))
			}
			seen[name] = struct{}{}
			for member := range known {
				if name != member && strings.EqualFold(name, member) {
					return fmt.Errorf("it has the member %s, which is %s in another letter case", safe(name), member)
				}
			}
			if err := checkNames(decoder, known[name]); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = decoder.Token()
	return err
}

// membersOf returns the JSON names of the members of a struct with the type of each, and none for any other type.
func membersOf(read reflect.Type) map[string]reflect.Type {
	members := map[string]reflect.Type{}
	if read == nil || read.Kind() != reflect.Struct {
		return members
	}
	for index := range read.NumField() {
		field := read.Field(index)
		members[field.Tag.Get("json")] = field.Type
	}
	return members
}

// lifeWords writes the life of a receipt, a number of seconds, as a duration, or as the number of seconds when it is longer
// than a duration can hold (about 292 years), which a receipt that was not made by the service can claim.
func lifeWords(seconds int64) string {
	if seconds > (1<<63-1)/int64(time.Second) {
		return strconv.FormatInt(seconds, 10) + " seconds"
	}
	return (time.Duration(seconds) * time.Second).String()
}

// verifiedRecord is a record whose signatures verified, with the keys that signed it and that the key set marks as compromised since
// a later time than the record gives (one that is dated at or after that time is refused).
type verifiedRecord struct {
	signing.Verified
	compromised []signing.Key
}

// printCompromised says of each key that signed the record and is marked as compromised that it is, and what follows: whoever holds a
// stolen key can write any time into a record, so the time alone does not show that it was made before the theft. It prints nothing
// when no key is marked.
func printCompromised(out io.Writer, record verifiedRecord, noun string, anchored *anchorReport) {
	if len(record.compromised) == 0 {
		return
	}
	for _, key := range record.compromised {
		say(out, "- MARKED COMPROMISED: the key set marks the key %s, which signed this %s, as compromised since %s. The %s is not refused, since the time it gives, %s, is before that.\n",
			key.KeyID, noun, key.CompromisedSince.UTC().Format(time.RFC3339Nano), noun, formatTime(record.IssuedAt))
	}
	day := record.IssuedAt.UTC().Format(dayLayout)
	if anchored != nil && anchored.file != nil {
		say(out, "- Whoever holds a stolen key can sign with it under any time, so that time alone shows nothing. The daily file of %s that you gave lists this %s, which shows that it was made then only if that file was published before the key was stolen: run `ots verify` on its proof to see when it was stamped.\n", day, noun)
		return
	}
	say(out, "- Whoever holds a stolen key can sign with it under any time, so that time alone shows nothing. Do not rely on this %s until the daily file of its day lists it: fetch the file of %s from %s and run the check again with it (--day-file).\n", noun, day, dayFileURL(day))
}

// verifyRecord checks a record of a type, which the noun names in the reasons it gives ("receipt", "signed answer"): the
// key set is read strictly and every key in it is pinned, then the record is a JWS of the type with exactly one Ed25519
// and one ML-DSA-65 signature, by keys of the set, with no header rule that is not understood, both verifying, and each
// key valid when the record was made. It returns what internal/signing verified, and the first rule that fails as the
// error.
func verifyRecord(record, keySetFile []byte, pins pinSet, typ, noun string) (verifiedRecord, error) {
	keySet, err := signing.ParseKeySet(keySetFile)
	if err != nil {
		return verifiedRecord{}, fmt.Errorf("the key set file is not a key set: %w", err)
	}
	if len(pins.fingerprints) == 0 {
		return verifiedRecord{}, errors.New("no key fingerprint is pinned, so the key set cannot be checked")
	}
	for _, key := range keySet.Keys {
		if !slices.Contains(pins.fingerprints, key.Fingerprint) {
			return verifiedRecord{}, notPinned(key, pins)
		}
	}
	verified, err := signing.Verify(bytes.TrimSpace(record), keySet, signing.PolicyV1(typ))
	if err != nil {
		return verifiedRecord{}, explain(err, typ, noun)
	}
	checked := verifiedRecord{Verified: verified}
	for _, keyID := range verified.KeyIDs {
		if key, found := keySet.Lookup(keyID); found && key.Status == signing.StatusCompromised {
			checked.compromised = append(checked.compromised, key)
		}
	}
	return checked, nil
}

// explain says in words which rule of the format a record of a type broke, with the package's own message after it.
func explain(err error, typ, noun string) error {
	reasons := []struct {
		sentinel error
		text     string
	}{
		{signing.ErrBadSignature, "a signature does not verify: the " + noun + " was changed after it was signed, or it was not signed by the keys of this key set"},
		{signing.ErrUnknownKeyID, "the " + noun + " names a key that is not in the key set you gave: this is not the key set of the keys that signed it"},
		{signing.ErrUnknownCrit, "the " + noun + " asks for a header rule that this checker does not understand, so it cannot be checked"},
		{signing.ErrPolicy, "the signatures are not the two the " + noun + " format requires: one Ed25519 and one ML-DSA-65, by different keys, and no other"},
		{signing.ErrTypeMismatch, "the record is not a " + noun + ": its type is not " + typ},
		{signing.ErrAlgorithmMismatch, "a signature names an algorithm that is not the algorithm of its key"},
		{signing.ErrDuplicateKeyID, "the same key signed twice"},
		{signing.ErrKeyNotValid, "a key that signed the " + noun + " was not valid, by the dates of the key set, when the " + noun + " was made"},
		{signing.ErrNoIssuedAt, "the " + noun + " has no time of issue"},
		{signing.ErrMalformed, "the record is not a well-formed " + noun},
	}
	for _, reason := range reasons {
		if errors.Is(err, reason.sentinel) {
			return fmt.Errorf("%s (%w)", reason.text, err)
		}
	}
	return err
}

// notPinned says that a key of the key set is not pinned, and what to do about it, which depends on the pins.
func notPinned(key signing.Key, pins pinSet) error {
	if pins.builtIn {
		return fmt.Errorf("the key set holds the key %s with the fingerprint %s, which is not pinned: it is not one of the %d fingerprints built into this program. "+
			"Either it is not whoisAgent.io's key, or whoisAgent.io added it after this program was built: build a newer checker from the repository, "+
			"or give the fingerprints that whoisAgent.io published in its trust repository with --key-fingerprint", key.KeyID, key.Fingerprint, len(pins.fingerprints))
	}
	return fmt.Errorf("the key set holds the key %s with the fingerprint %s, which is not pinned: it is not one of the %d fingerprints you gave with --key-fingerprint, "+
		"which replace the built-in ones, so give one for each key of the key set", key.KeyID, key.Fingerprint, len(pins.fingerprints))
}

// checkPins refuses a --key-fingerprint that is not a fingerprint as internal/signing writes one: sha256: and 64
// lowercase hex digits. A pin of another shape could never match a key, and the check would then say that a key of
// whoisagent may not be its own.
func checkPins(pins []string) error {
	for _, pin := range pins {
		digits, found := strings.CutPrefix(pin, "sha256:")
		if !found || len(digits) != 64 || strings.Trim(digits, "0123456789abcdef") != "" {
			return fmt.Errorf("--key-fingerprint %q is not a key fingerprint: it is sha256: and 64 lowercase hex digits", pin)
		}
	}
	return nil
}

// runReceipt checks a receipt file and prints what it says and what it does not.
func runReceipt(args []string, stdout, stderr io.Writer, now func() time.Time) int {
	flags := newFlagSet("receipt", stderr)
	keysFile := flags.String("keys", "", "the key set file, as served at /.well-known/whoisagent-keys.json")
	atText := flags.String("at", "", "the time of the check, and of the action the daily files' withdrawals are read up to, RFC 3339; now when left out")
	var dayFiles, proofs stringList
	flags.Var(&dayFiles, "day-file", "a daily file of the anchor, https://whoisagent.io/anchor/<yyyy-mm-dd>.json; give it once for each day")
	flags.Var(&proofs, "ots", "the OpenTimestamps proof (.ots) of a daily file; give it once for each file")
	var pins stringList
	flags.Var(&pins, "key-fingerprint", "a fingerprint a key of the key set may have, sha256:<hex>; give it once for each key; the ones given replace the built-in ones")
	file, ok := parseFlags(flags, args, true)
	if !ok {
		return exitUsage
	}
	if file == "" || *keysFile == "" {
		return usage(stderr, "receipt needs the receipt file and --keys")
	}
	if len(proofs) > 0 && len(dayFiles) == 0 {
		return usage(stderr, "--ots is the proof of a daily file, and there is no --day-file")
	}
	if err := checkPins(pins); err != nil {
		return fail(stderr, "%v", err)
	}
	at, err := timeOfCheck(*atText, now)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	record, err := readFile(file)
	if err != nil {
		return fail(stderr, "read the receipt: %v", err)
	}
	keySetFile, err := readFile(*keysFile)
	if err != nil {
		return fail(stderr, "read the key set: %v", err)
	}
	checked := pinsFor(pins)
	receipt, err := checkReceipt(record, keySetFile, checked, at)
	if err != nil {
		return refuse(stderr, err)
	}
	var anchored *anchorReport
	if len(dayFiles) > 0 {
		report, err := readAnchor(dayFiles, proofs, record, time.Unix(receipt.payload.IssuedAt, 0), at, true, receipt.activeKeys())
		if err != nil {
			return anchorFailure(stderr, err)
		}
		anchored = &report
	}
	printReceipt(stdout, receipt, checked, anchored)
	switch {
	case anchored != nil && len(anchored.withdrawn) > 0:
		return exitNotPassed
	case anchored != nil && len(anchored.notChecked()) > 0:
		return exitIncomplete
	}
	return exitAccepted
}

// anchorFailure says why the daily files could not be used: a file that could not be read at all is a command that could
// not be done, and one that was read and is not what it must be, or does not list the record, is a record that is refused.
func anchorFailure(stderr io.Writer, err error) int {
	var cannot *unreadable
	if errors.As(err, &cannot) {
		return fail(stderr, "%v", err)
	}
	return refuse(stderr, err)
}

// timeOfCheck reads --at, or takes the clock.
func timeOfCheck(text string, now func() time.Time) (time.Time, error) {
	if text == "" {
		return now().UTC().Truncate(time.Second), nil
	}
	at, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return time.Time{}, fmt.Errorf("--at is %q, which is not a time like 2026-12-21T09:30:00Z", text)
	}
	return at.UTC(), nil
}

// formatTime writes a time as RFC 3339 in UTC.
func formatTime(moment time.Time) string {
	return moment.UTC().Format(time.RFC3339)
}

// safe returns text with every character that is not printable replaced, so that nothing in a receipt can write to
// the reviewer's terminal. The payload is signed by whoisagent and holds nothing an organization wrote, but the
// checker does not rely on it.
func safe(text string) string {
	return strings.Map(func(character rune) rune {
		if unicode.IsPrint(character) {
			return character
		}
		return '?'
	}, text)
}

// printReceipt says what a receipt that was accepted records and every limit of it, in words. anchored is what the daily
// files say of it, or nil when none was given.
func printReceipt(out io.Writer, receipt checkedReceipt, pins pinSet, anchored *anchorReport) {
	payload := receipt.payload
	issuedAt, expiresAt := time.Unix(payload.IssuedAt, 0), time.Unix(payload.ExpiresAt, 0)
	switch {
	case anchored != nil && len(anchored.withdrawn) > 0 && pins.builtIn:
		say(out, "GENUINE, BUT A KEY IT LISTS AS ACTIVE WAS WITHDRAWN: this is a receipt that whoisAgent.io signed, and it has not changed since, and a daily file shows a signing key that it lists as active withdrawn by the day of the action.\n\n")
	case anchored != nil && len(anchored.withdrawn) > 0:
		say(out, "GENUINE, BUT A KEY IT LISTS AS ACTIVE WAS WITHDRAWN: this receipt is signed by keys with the fingerprints you gave, and it has not changed since. It is whoisAgent.io's only if those are the fingerprints that whoisAgent.io published. A daily file shows a signing key that it lists as active withdrawn by the day of the action.\n\n")
	case anchored != nil && len(anchored.notChecked()) > 0 && pins.builtIn:
		printIncomplete(out, "this is a receipt that whoisAgent.io signed, and it has not changed since.", anchored.notChecked())
		say(out, "\n")
	case anchored != nil && len(anchored.notChecked()) > 0:
		printIncomplete(out, "this receipt is signed by keys with the fingerprints you gave, and it has not changed since. It is whoisAgent.io's only if those are the fingerprints that whoisAgent.io published.", anchored.notChecked())
		say(out, "\n")
	case pins.builtIn:
		say(out, "ACCEPTED: this is a receipt that whoisAgent.io signed, and it has not changed since.\n\n")
	default:
		say(out, "ACCEPTED: this receipt is signed by keys with the fingerprints you gave, and it has not changed since. It is whoisAgent.io's only if those are the fingerprints that whoisAgent.io published.\n\n")
	}
	say(out, "What was checked, at %s:\n", formatTime(receipt.at))
	say(out, "- It is signed twice, once with Ed25519 and once with ML-DSA-65, by the keys %s, and both signatures verify.\n", strings.Join(receipt.verified.KeyIDs, " and "))
	say(out, "- Its type is %s, and both keys were valid, by the dates of the key set, when it was made.\n", receipt.verified.Typ)
	printCompromised(out, receipt.verified, "receipt", anchored)
	say(out, "- It is version %d from %s, it was not made in the future, and it has not expired.\n", payload.Version, payload.Issuer)
	if pins.builtIn {
		say(out, "- Every key of the key set has a fingerprint that is built into this program: one of the %d that whoisAgent.io had published when it was built.\n", len(pins.fingerprints))
		say(out, "\nWhat the receipt says (whoisAgent.io's own record, signed by it):\n")
	} else {
		say(out, "- Every key of the key set has a fingerprint that you gave with --key-fingerprint, which replaced the ones built into this program.\n")
		say(out, "\nWhat the receipt says (signed by the keys you pinned):\n")
	}
	say(out, "- Made at %s, and good until %s. Its id is %s.\n", formatTime(issuedAt), formatTime(expiresAt), safe(payload.ID))
	say(out, "- The organization %s controls the host %s. It proved this when it signed up, at %s.\n", safe(payload.OrgID), safe(payload.Host), safe(payload.VerifiedAt))
	say(out, "- whoisAgent.io last checked the proof of the host at %s, and found it in these places: %s.\n", safe(payload.LastCheckedAt), listOrNone(payload.Domain.Methods))
	say(out, "- The agent is %s, an agent of that organization.\n", safe(payload.AgentID))
	if len(payload.SigningKeys) == 0 {
		say(out, "- The agent had no signing key.\n")
	} else {
		say(out, "- The agent's signing keys, each named by its thumbprint:\n")
	}
	for _, key := range payload.SigningKeys {
		say(out, "  - %s (%s): %s", safe(key.Thumbprint), safe(key.Algorithm), safe(key.Status))
		for _, event := range []struct{ name, at string }{{"registered", key.RegisteredAt}, {"retired", key.RetiredAt}, {"revoked", key.RevokedAt}} {
			if event.at != "" {
				say(out, ", %s %s", event.name, safe(event.at))
			}
		}
		say(out, "\n")
	}
	say(out, "- Its statement reads: %s\n", safe(payload.Statement))
	if anchored != nil {
		printAnchor(out, *anchored)
	}
	say(out, "\nWhat this receipt does not prove:\n")
	printLimits(out, receipt, pins, anchored)
}

// listOrNone writes a list of words, or "none".
func listOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return safe(strings.Join(items, ", "))
}

// printLimits prints every limit of a receipt, each as a sentence.
func printLimits(out io.Writer, receipt checkedReceipt, pins pinSet, anchored *anchorReport) {
	payload := receipt.payload
	// A key that a daily file shows withdrawn can still sign a challenge, and challenge verify accepts it unless it is given
	// the same daily files: the advice names only the keys no file shows withdrawn, and says to give challenge verify the files.
	active := receipt.activeKeys()
	usable := active
	if anchored != nil {
		usable = keysNotWithdrawn(active, anchored.withdrawn)
	}
	switch {
	case len(active) == 0:
		say(out, "- It does not prove who presents it. The agent listed no active signing key, so it cannot answer a challenge, and anyone who holds a copy can present this receipt as their own until it ends, at %s.\n", formatTime(time.Unix(payload.ExpiresAt, 0)))
	case len(usable) == 0:
		say(out, "- It does not prove who presents it. A receipt can be copied, and every signing key it lists as active is withdrawn in the daily files you gave, so a challenge signed with one of them shows nothing of who presents it: whoisagent-check challenge verify accepts it unless you give it the same daily files and --at, and then it does not (exit 3).\n")
	case len(usable) < len(active):
		say(out, "- It does not prove who presents it. A receipt can be copied. Ask the one who gives it to you to sign a challenge of your own, at least %d random bytes that you have never used, with one of the active signing keys above that no daily file you gave shows withdrawn, and check the answer against this receipt with the same daily files and --at: whoisagent-check challenge verify, which accepts a key that one shows withdrawn when it is not given them.\n", minChallengeBytes)
	case anchored != nil:
		say(out, "- It does not prove who presents it. A receipt can be copied. Ask the one who gives it to you to sign a challenge of your own, at least %d random bytes that you have never used, with one of the active signing keys above, and check the answer against this receipt with the same daily files and --at: whoisagent-check challenge verify.\n", minChallengeBytes)
	default:
		say(out, "- It does not prove who presents it. A receipt can be copied. Ask the one who gives it to you to sign a challenge of your own, at least %d random bytes that you have never used, with one of the active signing keys above, and check the answer against this receipt: whoisagent-check challenge verify.\n", minChallengeBytes)
	}
	say(out, "- It does not prove that the domain is still controlled. It records the check of %s; the domain may have been lost since, and a later change is not in the receipt.\n", safe(payload.LastCheckedAt))
	// A receipt that lists no active key has no key whose withdrawal matters, so it has no limit of one: the first limit says why.
	if len(active) > 0 {
		say(out, "%s", anchorLimitWithdrawn(anchored))
	}
	say(out, "%s", anchorLimitTime(time.Unix(payload.IssuedAt, 0), anchored, "receipt"))
	say(out, "%s", anchorLimitSource(anchored))
	if pins.builtIn {
		say(out, "- It does not prove that the keys belong to whoisAgent.io beyond the fingerprints built into this program, which whoisAgent.io had published when it was built: a copy of this program that you did not build yourself from the source is only as good as the place you got it, and a key that whoisAgent.io adds later is refused by this build.\n")
	} else {
		say(out, "- It does not prove that the keys belong to whoisAgent.io beyond the fingerprints you gave: they are only as good as the place you took them from.\n")
	}
	say(out, "- It does not prove the organization's name, the agent's intentions, or its authority to act. whoisAgent.io did not verify them.\n")
}

// ---------------------------------------------------------------------------------------------
// Key files, the proof of a registration and the answer to a challenge.
// ---------------------------------------------------------------------------------------------

// keyFile is the file `signing-key new` writes: the seed of a private key, and the public key it makes.
type keyFile struct {
	Version    int    `json:"v"`
	Algorithm  string `json:"alg"`
	Seed       string `json:"seed"`
	PublicKey  string `json:"public_key"`
	Thumbprint string `json:"thumbprint"`
	Note       string `json:"note"`
}

// keySigner is a signer that can say its public key: both signers of internal/signing are.
type keySigner interface {
	signing.Signer
	PublicKey() []byte
}

// newSigner makes the signer of an algorithm from a seed.
func newSigner(algorithm signing.Algorithm, seed []byte) (keySigner, error) {
	switch algorithm {
	case signing.AlgorithmEd25519:
		return signing.NewEd25519Signer(signerKeyID, seed)
	case signing.AlgorithmMLDSA65:
		return signing.NewMLDSA65Signer(signerKeyID, seed)
	}
	return nil, fmt.Errorf("the algorithm %q is not Ed25519 or ML-DSA-65", algorithm)
}

// runSigningKeyNew makes a key pair, writes it to a new file that only its owner can read where the system keeps
// such permissions, and prints the public key and its thumbprint. It never prints the private key, and it refuses
// to overwrite a file.
func runSigningKeyNew(args []string, stdout, stderr io.Writer) int {
	flags := newFlagSet("signing-key new", stderr)
	algorithm := flags.String("alg", "", "Ed25519 or ML-DSA-65")
	out := flags.String("out", "", "the file to write the key to; it must not exist")
	if _, ok := parseFlags(flags, args, false); !ok {
		return exitUsage
	}
	if *algorithm == "" || *out == "" {
		return usage(stderr, "signing-key new needs --alg and --out")
	}
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return fail(stderr, "make a key: %v", err)
	}
	defer clear(seed)
	signer, err := newSigner(signing.Algorithm(*algorithm), seed)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	publicKey := signer.PublicKey()
	if _, err := signing.ParsePublicKey(signing.Algorithm(*algorithm), signing.EncodeBase64URL(publicKey)); err != nil {
		return fail(stderr, "the key made is not one the service takes (run the command again): %v", err)
	}
	content, err := json.MarshalIndent(keyFile{
		Version: keyFileVersion, Algorithm: *algorithm, Seed: signing.EncodeBase64URL(seed), PublicKey: signing.EncodeBase64URL(publicKey),
		Thumbprint: signing.Fingerprint(publicKey), Note: "This file holds a private key. Keep it secret, and never send it to anyone, whoisAgent.io included.",
	}, "", "  ")
	if err != nil {
		return fail(stderr, "write the key: %v", err)
	}
	file, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fail(stderr, "%s exists already, and the tool never overwrites a key: name a new file", *out)
		}
		return fail(stderr, "create %s: %v", *out, err)
	}
	_, writeErr := file.Write(append(content, '\n'))
	if closeErr := file.Close(); writeErr == nil {
		writeErr = closeErr
	}
	clear(content)
	if writeErr != nil {
		_ = os.Remove(*out)
		return fail(stderr, "write %s: %v", *out, writeErr)
	}
	say(stdout, "Wrote a new %s key to %s. The file holds the private key: keep it secret.\n", *algorithm, *out)
	say(stdout, "Its public key is %s\nIts thumbprint is %s\n", signing.EncodeBase64URL(publicKey), signing.Fingerprint(publicKey))
	say(stdout, "Next: whoisagent-check signing-key prove --key %s --agent <agent id>\n", *out)
	return exitAccepted
}

// loadKey reads a key file `signing-key new` wrote and makes its signer, refusing a file whose public key is not
// the one its seed makes.
func loadKey(name string) (keySigner, keyFile, error) {
	data, err := readFile(name)
	if err != nil {
		return nil, keyFile{}, err
	}
	var stored keyFile
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&stored); err != nil {
		return nil, keyFile{}, fmt.Errorf("%s is not a key file of this tool: %w", name, err)
	}
	if stored.Version != keyFileVersion {
		return nil, keyFile{}, fmt.Errorf("%s is a key file of version %d, and this tool reads version %d", name, stored.Version, keyFileVersion)
	}
	seed, err := signing.DecodeBase64URL(stored.Seed)
	if err != nil {
		return nil, keyFile{}, fmt.Errorf("the seed of %s is not base64url", name)
	}
	defer clear(seed)
	signer, err := newSigner(signing.Algorithm(stored.Algorithm), seed)
	if err != nil {
		return nil, keyFile{}, fmt.Errorf("%s: %w", name, err)
	}
	if signing.EncodeBase64URL(signer.PublicKey()) != stored.PublicKey {
		return nil, keyFile{}, fmt.Errorf("the public key of %s is not the one its seed makes", name)
	}
	// The thumbprint goes into the messages the key signs, so it must be the key's own.
	if stored.Thumbprint != signing.Fingerprint(signer.PublicKey()) {
		return nil, keyFile{}, fmt.Errorf("the thumbprint of %s is not the one of its public key", name)
	}
	return signer, stored, nil
}

// validAgentID reports whether text is an agent id as the service writes one: wia_ and 43 letters and digits.
func validAgentID(text string) bool {
	body, found := strings.CutPrefix(text, agentIDPrefix)
	if !found || len(body) != agentIDBodyLength {
		return false
	}
	for _, character := range body {
		if !isLetterOrDigit(character) {
			return false
		}
	}
	return true
}

// isLetterOrDigit reports whether a character is one of 0-9, a-z and A-Z: the characters of the body of an id.
func isLetterOrDigit(character rune) bool {
	return character >= '0' && character <= '9' || character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z'
}

// proofMessage is the message the proof of a registration signs: the label, the agent's id, the key's thumbprint and
// the time as decimal digits of Unix seconds, each after a zero byte, as the service reads it.
func proofMessage(agentID, thumbprint string, signedAt int64) []byte {
	return joinParts([]byte(fmt.Sprintf("%d", signedAt)), proofLabel, agentID, thumbprint)
}

// challengeMessage is the message an agent signs to answer a reviewer's challenge: the label, the agent's id, the
// key's thumbprint and the audience, each after a zero byte, and then the challenge, which is last and may be any bytes.
// The four before it hold no zero byte (an id, a fingerprint and a host name checked by validAudience never do), so one
// message is made from one set of parts only. The audience is the reviewer's own host name: an answer made for one
// reviewer is no answer for another.
func challengeMessage(agentID, thumbprint, audience string, challenge []byte) []byte {
	return joinParts(challenge, challengeLabel, agentID, thumbprint, audience)
}

// validAudience reports whether text is the audience of a challenge in its one form: a host name in lower case, as an A-label
// (letters outside ASCII are written as the xn-- form), of labels of 1 to 63 letters, digits and hyphens that neither start nor
// end with a hyphen, with a hyphen in the third and fourth place only in an xn-- label, at most 253 characters, and with no
// scheme, port, path, user information, space or trailing dot, and no last label that is a number or 0x and hex digits, which
// is the shape of an address. These are the rules the service writes a host by, as far as they can be checked without the
// tables of Unicode: a name that is not already in this form is refused and never corrected, so that one name has one spelling
// and two spellings never make two messages. It does not decode an xn-- label.
func validAudience(text string) bool {
	if text == "" || len(text) > maxHostLength {
		return false
	}
	labels := strings.Split(text, ".")
	for _, label := range labels {
		if label == "" || len(label) > maxLabelLength || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for index := range len(label) {
			character := label[index]
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return false
			}
		}
		if len(label) >= 4 && label[2:4] == "--" && !strings.HasPrefix(label, "xn--") {
			return false
		}
		if label == "xn--" {
			return false
		}
	}
	last := labels[len(labels)-1]
	if strings.Trim(last, "0123456789") == "" {
		return false
	}
	if digits, found := strings.CutPrefix(last, "0x"); found && strings.Trim(digits, "0123456789abcdef") == "" {
		return false
	}
	return true
}

// audienceFlagText says what an audience is, for the messages of a command that was not given one in its form.
const audienceFlagText = "the audience is the reviewer's own host name: lower case, as an A-label (xn-- for letters outside ASCII), with no scheme, port, path or trailing dot, and not an address"

// joinParts writes each of the parts, then last, with a zero byte after each part.
func joinParts(last []byte, parts ...string) []byte {
	var message bytes.Buffer
	for _, part := range parts {
		message.WriteString(part)
		message.WriteByte(0)
	}
	message.Write(last)
	return message.Bytes()
}

// registrationBody is what POST /v1/agents/{id}/signing-keys takes.
type registrationBody struct {
	Algorithm string `json:"alg"`
	PublicKey string `json:"public_key"`
	SignedAt  int64  `json:"signed_at"`
	Proof     string `json:"proof"`
}

// runSigningKeyProve prints the body of the registration of a key for an agent, with the proof that the key's holder
// made. The proof is good for 5 minutes, so it is made when the command runs; send the body at once.
func runSigningKeyProve(args []string, stdout, stderr io.Writer, now func() time.Time) int {
	flags := newFlagSet("signing-key prove", stderr)
	keyName := flags.String("key", "", "the key file `signing-key new` wrote")
	agentID := flags.String("agent", "", "the id of the agent, wia_ and 43 letters and digits")
	signedAtText := flags.String("signed-at", "", "the time of the proof as Unix seconds; now when left out (the service takes 5 minutes either way)")
	if _, ok := parseFlags(flags, args, false); !ok {
		return exitUsage
	}
	if *keyName == "" || *agentID == "" {
		return usage(stderr, "signing-key prove needs --key and --agent")
	}
	if !validAgentID(*agentID) {
		return fail(stderr, "--agent is not an agent id: it is wia_ and 43 letters and digits")
	}
	signedAt := now().Unix()
	if *signedAtText != "" {
		parsed, err := strconv.ParseInt(*signedAtText, 10, 64)
		if err != nil {
			return fail(stderr, "--signed-at is not a number of Unix seconds")
		}
		signedAt = parsed
	}
	signer, stored, err := loadKey(*keyName)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	proof, err := signer.Sign(proofMessage(*agentID, stored.Thumbprint, signedAt))
	if err != nil {
		return fail(stderr, "make the proof: %v", err)
	}
	body, err := json.Marshal(registrationBody{Algorithm: stored.Algorithm, PublicKey: stored.PublicKey, SignedAt: signedAt, Proof: signing.EncodeBase64URL(proof)})
	if err != nil {
		return fail(stderr, "write the body: %v", err)
	}
	say(stdout, "%s\n", body)
	return exitAccepted
}

// decodeChallenge reads a challenge written as hex and refuses one shorter than minChallengeBytes.
func decodeChallenge(text string) ([]byte, error) {
	challenge, err := hex.DecodeString(text)
	if err != nil {
		return nil, errors.New("--challenge is not hex")
	}
	if len(challenge) < minChallengeBytes {
		return nil, fmt.Errorf("--challenge is %d bytes, and a challenge needs at least %d random bytes that were never used before", len(challenge), minChallengeBytes)
	}
	return challenge, nil
}

// runChallengeSign answers a reviewer's challenge as the agent: it prints the signature, in base64url.
func runChallengeSign(args []string, stdout, stderr io.Writer) int {
	flags := newFlagSet("challenge sign", stderr)
	keyName := flags.String("key", "", "the key file `signing-key new` wrote")
	agentID := flags.String("agent", "", "the id of the agent")
	audience := flags.String("audience", "", "the reviewer's own host name, which the agent signs with the challenge")
	challengeText := flags.String("challenge", "", "the reviewer's challenge, in hex")
	if _, ok := parseFlags(flags, args, false); !ok {
		return exitUsage
	}
	if *keyName == "" || *agentID == "" || *audience == "" || *challengeText == "" {
		return usage(stderr, "challenge sign needs --key, --agent, --audience and --challenge")
	}
	if !validAgentID(*agentID) {
		return fail(stderr, "--agent is not an agent id: it is wia_ and 43 letters and digits")
	}
	if !validAudience(*audience) {
		return fail(stderr, "--audience %q is not in its one form: %s", *audience, audienceFlagText)
	}
	challenge, err := decodeChallenge(*challengeText)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	signer, stored, err := loadKey(*keyName)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	answer, err := signer.Sign(challengeMessage(*agentID, stored.Thumbprint, *audience, challenge))
	if err != nil {
		return fail(stderr, "sign the challenge: %v", err)
	}
	say(stdout, "%s\n", signing.EncodeBase64URL(answer))
	say(stderr, "This answer is for the audience %s alone. You should sign only when that is the party you are really talking to, and this program cannot see whether it is: an agent that signs whatever it is asked to sign, for any name, still signs for a go-between.\n", *audience)
	return exitAccepted
}

// runChallengeVerify checks a receipt, then that the key a presenter shows is one of the agent's active keys the receipt
// lists, and that it signed the reviewer's challenge for the reviewer's own audience. With daily files (--day-file) it also
// reads them as `receipt` does, and a key that a file lists as withdrawn by the day of the action (--at) is not accepted: the
// answer is genuine, and the exit code is 3.
func runChallengeVerify(args []string, stdout, stderr io.Writer, now func() time.Time) int {
	flags := newFlagSet("challenge verify", stderr)
	receiptName := flags.String("receipt", "", "the receipt file")
	keysName := flags.String("keys", "", "the key set file")
	algorithm := flags.String("alg", "", "the algorithm of the key the presenter shows")
	publicKeyText := flags.String("public-key", "", "the public key the presenter shows, in base64url")
	audience := flags.String("audience", "", "your own host name, which the agent signed with your challenge")
	challengeText := flags.String("challenge", "", "the challenge you gave, in hex")
	answerText := flags.String("answer", "", "the signature the presenter gave, in base64url")
	atText := flags.String("at", "", "the time of the check and of the action, RFC 3339; now when left out")
	var dayFiles, proofs, pins stringList
	flags.Var(&dayFiles, "day-file", "a daily file of the anchor, https://whoisagent.io/anchor/<yyyy-mm-dd>.json; give it once for each day")
	flags.Var(&proofs, "ots", "the OpenTimestamps proof (.ots) of a daily file; give it once for each file")
	flags.Var(&pins, "key-fingerprint", "a fingerprint a key of the key set may have, sha256:<hex>; give it once for each key; the ones given replace the built-in ones")
	if _, ok := parseFlags(flags, args, false); !ok {
		return exitUsage
	}
	// In the order of the usage, so that the same command line always names the same missing flag.
	for _, required := range []struct{ name, value string }{
		{"--receipt", *receiptName}, {"--keys", *keysName}, {"--alg", *algorithm}, {"--public-key", *publicKeyText}, {"--audience", *audience},
		{"--challenge", *challengeText}, {"--answer", *answerText},
	} {
		if required.value == "" {
			return usage(stderr, "challenge verify needs "+required.name)
		}
	}
	if len(proofs) > 0 && len(dayFiles) == 0 {
		return usage(stderr, "--ots is the proof of a daily file, and there is no --day-file")
	}
	if !validAudience(*audience) {
		return fail(stderr, "--audience %q is not in its one form: %s", *audience, audienceFlagText)
	}
	if err := checkPins(pins); err != nil {
		return fail(stderr, "%v", err)
	}
	at, err := timeOfCheck(*atText, now)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	challenge, err := decodeChallenge(*challengeText)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	record, err := readFile(*receiptName)
	if err != nil {
		return fail(stderr, "read the receipt: %v", err)
	}
	keySetFile, err := readFile(*keysName)
	if err != nil {
		return fail(stderr, "read the key set: %v", err)
	}
	checked := pinsFor(pins)
	receipt, err := checkReceipt(record, keySetFile, checked, at)
	if err != nil {
		return refuse(stderr, err)
	}
	if !validAgentID(receipt.payload.AgentID) {
		return refuse(stderr, errors.New("the receipt names an agent that is not an agent id as the service writes one, so no challenge can be answered for it"))
	}
	publicKey, err := signing.ParsePublicKey(signing.Algorithm(*algorithm), *publicKeyText)
	if err != nil {
		return refuse(stderr, fmt.Errorf("the public key shown is not a key of %q: %w", *algorithm, err))
	}
	answer, err := signing.DecodeBase64URL(*answerText)
	if err != nil {
		return refuse(stderr, errors.New("the answer is not base64url"))
	}
	thumbprint := signing.Fingerprint(publicKey)
	if !slices.Contains(receipt.activeKeys(), thumbprint) {
		return refuse(stderr, fmt.Errorf("the key shown, %s, is not one of the active signing keys that the receipt lists: the presenter has not shown that it is the agent of this receipt", thumbprint))
	}
	if err := signing.VerifyDetached(signing.Algorithm(*algorithm), publicKey, challengeMessage(receipt.payload.AgentID, thumbprint, *audience, challenge), answer); err != nil {
		return refuse(stderr, fmt.Errorf("the answer is not a signature of this challenge, for this agent, for the audience %s, by the key shown: it may be an answer made for another audience, which is no answer for you (%w)", *audience, err))
	}
	var anchored *anchorReport
	if len(dayFiles) > 0 {
		report, err := readAnchor(dayFiles, proofs, record, time.Unix(receipt.payload.IssuedAt, 0), at, true, []string{thumbprint})
		if err != nil {
			return anchorFailure(stderr, err)
		}
		report.shownKey = true
		anchored = &report
	}
	withdrawn := anchored != nil && len(anchored.withdrawn) > 0
	incomplete := anchored != nil && len(anchored.notChecked()) > 0
	switch {
	case withdrawn:
		say(stdout, "GENUINE, BUT THE KEY WAS WITHDRAWN: your challenge was signed, for the agent %s and for the audience %s, with the private key of the signing key %s, and a daily file shows that key withdrawn by the day of the action. It is not accepted as the agent's key.\n",
			safe(receipt.payload.AgentID), *audience, thumbprint)
	case incomplete:
		printIncomplete(stdout, fmt.Sprintf("your challenge was signed, for the agent %s and for the audience %s (your own name), with the private key of the signing key %s, which the receipt lists as active for that agent.",
			safe(receipt.payload.AgentID), *audience, thumbprint), anchored.notChecked())
	default:
		say(stdout, "ACCEPTED: your challenge was signed, for the agent %s and for the audience %s (your own name), with the private key of the signing key %s, which the receipt lists as active for that agent.\n",
			safe(receipt.payload.AgentID), *audience, thumbprint)
	}
	if anchored != nil {
		printAnchor(stdout, *anchored)
		say(stdout, "\n")
	}
	if len(receipt.verified.compromised) > 0 {
		say(stdout, "The receipt that this answer was checked against:\n")
		printCompromised(stdout, receipt.verified, "receipt", anchored)
		say(stdout, "\n")
	}
	say(stdout, "It does not prove that the one who gave you the answer is the agent. The audience is in the bytes the agent signed, so an answer that was made for another audience is refused, and one made for you cannot be shown as made for someone else. That narrows a relay and does not remove it. An agent should sign only when the audience is the party it is really talking to, and this program cannot see whether it did: one that signs whatever it is asked to sign, with whatever audience it is given, can still be asked by a go-between to sign your name and pass its answer back to you. An agent that only answers calls usually cannot tell who the caller is, and a signature made there proves less.\n")
	if anchored == nil {
		say(stdout, "You gave no daily file (--day-file), so this program did not look for a withdrawal of the key, and the exit code 0 does not say that it was not withdrawn since the receipt was made: give the files of the days from the receipt's day to the day of the action, and the time of the action with --at.\n")
	} else {
		// The limits of this report are lines of their own, not points of a list: the limit of the files is written as they are.
		say(stdout, "%s", strings.TrimPrefix(anchorLimitSource(anchored), "- "))
	}
	if !checked.builtIn {
		say(stdout, "The key set was checked against the fingerprints you gave, which replaced the ones built into this program: the receipt is whoisAgent.io's only if they are the ones whoisAgent.io published.\n")
	}
	say(stdout, "This is only as good as the challenge: it must be random, at least %d bytes, and never used before. It does not prove anything the receipt does not (run whoisagent-check receipt to read its limits).\n", minChallengeBytes)
	switch {
	case withdrawn:
		return exitNotPassed
	case incomplete:
		return exitIncomplete
	}
	return exitAccepted
}
