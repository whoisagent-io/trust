package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/whoisagent-io/trust/checker/internal/signing"
)

// checkIDBytes is how many random bytes the id of a check has.
const checkIDBytes = 16

// answerPayload is the payload of a signed answer of POST /v1/verify, as the checker reads it: the members
// of every check (v, iss, iat, check_id, checked_at, nonce and the address that was named), and then the members of the
// answer itself, a passed check's identity and domain, or verified false and the error of a refusal.
type answerPayload struct {
	Version    int     `json:"v"`
	Issuer     string  `json:"iss"`
	IssuedAt   int64   `json:"iat"`
	CheckID    string  `json:"check_id"`
	CheckedAt  string  `json:"checked_at"`
	Nonce      string  `json:"nonce"`
	Called     *string `json:"called"`
	OwnAddress *string `json:"own_address"`

	Verified         *bool  `json:"verified"`
	CredentialStatus string `json:"credential_status"`
	RelayProtection  string `json:"relay_protection"`
	Agent            struct {
		ID   string `json:"id"`
		Slug string `json:"slug"`
	} `json:"agent"`
	Organization struct {
		ID string `json:"id"`
	} `json:"organization"`
	Endpoint               string   `json:"endpoint"`
	EndpointOnVerifiedHost *bool    `json:"endpoint_on_verified_host"`
	Audience               string   `json:"audience"`
	Endpoints              []string `json:"endpoints"`
	NextStep               string   `json:"next_step"`
	Domain                 struct {
		Host           string   `json:"host"`
		Unicode        string   `json:"unicode"`
		Methods        []string `json:"methods"`
		Status         string   `json:"status"`
		VerifiedAt     string   `json:"verified_at"`
		LastCheckedAt  string   `json:"last_checked_at"`
		SharedPlatform bool     `json:"shared_platform"`
		MixedScript    bool     `json:"mixed_script"`
	} `json:"domain"`
	CredentialIssuedAt  string `json:"issued_at"`
	CredentialExpiresAt string `json:"expires_at"`
	Statement           string `json:"statement"`
	Error               *struct {
		Code     string `json:"code"`
		Message  string `json:"message"`
		NextStep string `json:"next_step"`
	} `json:"error"`
}

// checkedAnswer is a signed answer that passed every check of the record: it is genuine, and says that a check passed
// or that it was refused.
type checkedAnswer struct {
	payload  answerPayload
	verified signing.Verified
	at       time.Time
}

// passed reports whether the answer records a check that passed.
func (answer checkedAnswer) passed() bool {
	return answer.payload.Verified != nil && *answer.payload.Verified
}

// checkAnswer checks a signed answer: the record as verifyRecord says, then its payload is version 1 from the service,
// made at the time it names (checked_at is its iat), not after the time of the check by more than a few minutes, with an
// id of 16 bytes, and the shape of a passed check or of a refusal. It has no life: it says what a check found when it was
// made, and the report says how long ago that was. The first rule that fails is the error.
func checkAnswer(record, keySetFile []byte, pins pinSet, at time.Time) (checkedAnswer, error) {
	verified, err := verifyRecord(record, keySetFile, pins, answerType, "signed answer")
	if err != nil {
		return checkedAnswer{}, err
	}
	var payload answerPayload
	if err := json.Unmarshal(verified.Payload, &payload); err != nil {
		return checkedAnswer{}, fmt.Errorf("the payload is not a signed answer: %w", err)
	}
	// The keys were judged at the iat internal/signing read, by its exact name: the decoder also takes a member whose name
	// differs only in case and keeps the last, so the time below must be the one the keys were judged at.
	if payload.IssuedAt != verified.IssuedAt.Unix() {
		return checkedAnswer{}, errors.New("the payload is not a signed answer: it names its time of issue more than once")
	}
	madeAt := time.Unix(payload.IssuedAt, 0).UTC()
	idBytes, idErr := signing.DecodeBase64URL(payload.CheckID)
	switch {
	case payload.Version != receiptVersion:
		return checkedAnswer{}, fmt.Errorf("this checker reads version %d of the signed answer and this one is version %d: use a checker that knows it", receiptVersion, payload.Version)
	case payload.Issuer != issuerURL:
		return checkedAnswer{}, fmt.Errorf("the signed answer names the issuer %s, and whoisAgent.io's is %s", safe(payload.Issuer), issuerURL)
	case payload.CheckedAt != formatTime(madeAt):
		return checkedAnswer{}, errors.New("the signed answer names two different times for the check")
	case madeAt.After(at.Add(clockSkew)):
		return checkedAnswer{}, fmt.Errorf("the signed answer says the check was made at %s, which is after the time of the check, %s", formatTime(madeAt), formatTime(at))
	case idErr != nil || len(idBytes) != checkIDBytes:
		return checkedAnswer{}, errors.New("the signed answer has no check id of 16 bytes")
	case payload.Called != nil && payload.OwnAddress != nil:
		return checkedAnswer{}, errors.New("the signed answer names both an address that was called and an own address")
	case payload.Verified == nil:
		return checkedAnswer{}, errors.New("the payload is not a signed answer: it does not say whether the check passed")
	case *payload.Verified && (payload.CredentialStatus != "valid" || !slices.Contains([]string{"full", "partial", "none"}, payload.RelayProtection) ||
		payload.Agent.ID == "" || payload.Organization.ID == "" || payload.Domain.Host == ""):
		return checkedAnswer{}, errors.New("the payload is not a signed answer: a check that passed has no valid credential, relay protection, agent, organization or host")
	case *payload.Verified && len(payload.Domain.Methods) == 0:
		// A signed answer of a check that passed says that the domain was proven: a check made while the latest check of the domain found
		// no proof is answered with no receipt, so a signed answer that lists no place is not one the service signs.
		return checkedAnswer{}, errors.New("the payload is not a signed answer: a check that passed lists no place where the proof of the domain was found (domain.methods is empty), and whoisAgent.io signs no such answer")
	case !*payload.Verified && (payload.Error == nil || payload.Error.Code == ""):
		return checkedAnswer{}, errors.New("the payload is not a signed answer: a check that was refused has no error code")
	}
	return checkedAnswer{payload: payload, verified: verified, at: at}, nil
}

// runAnswer checks a file that holds a signed answer and prints what it says and what it does not: exit 0 for a check
// that passed and was compared with the reviewer's nonce and address (and, with day files, is in the file of its day), 4 for one
// that passed and was not, 3 for a genuine record of a check that was refused, 1 for a record that is not accepted.
func runAnswer(args []string, stdout, stderr io.Writer, now func() time.Time) int {
	flags := newFlagSet("answer", stderr)
	keysFile := flags.String("keys", "", "the key set file, as served at /.well-known/whoisagent-keys.json")
	atText := flags.String("at", "", "the time of the check, RFC 3339; now when left out")
	nonce := flags.String("nonce", "", "the nonce you sent with your check: the answer must hold it, or it is the answer to another check")
	called := flags.String("called", "", "the address you called, as whoisAgent.io writes it, or none: the answer must hold it (give it, or --own-address, not both)")
	ownAddress := flags.String("own-address", "", "your own address, as whoisAgent.io writes it: the answer must hold it (give it, or --called, not both)")
	var dayFiles, proofs stringList
	flags.Var(&dayFiles, "day-file", "the daily file of the anchor of the day of the signed answer, https://whoisagent.io/anchor/<yyyy-mm-dd>.json")
	flags.Var(&proofs, "ots", "the OpenTimestamps proof (.ots) of a daily file; give it once for each file")
	var pins stringList
	flags.Var(&pins, "key-fingerprint", "a fingerprint a key of the key set may have, sha256:<hex>; give it once for each key; the ones given replace the built-in ones")
	file, ok := parseFlags(flags, args, true)
	if !ok {
		return exitUsage
	}
	if file == "" || *keysFile == "" {
		return usage(stderr, "answer needs the file of the signed answer and --keys")
	}
	if len(proofs) > 0 && len(dayFiles) == 0 {
		return usage(stderr, "--ots is the proof of a daily file, and there is no --day-file")
	}
	given := givenFlags(flags)
	if given["called"] && given["own-address"] {
		return usage(stderr, "a check names one of called and own_address: give --called or --own-address, not both")
	}
	expected := expectedCheck{nonce: optionalFlag(given["nonce"], *nonce), called: optionalFlag(given["called"], *called), ownAddress: optionalFlag(given["own-address"], *ownAddress)}
	if err := checkPins(pins); err != nil {
		return fail(stderr, "%v", err)
	}
	at, err := timeOfCheck(*atText, now)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	record, err := readFile(file)
	if err != nil {
		return fail(stderr, "read the signed answer: %v", err)
	}
	keySetFile, err := readFile(*keysFile)
	if err != nil {
		return fail(stderr, "read the key set: %v", err)
	}
	checked := pinsFor(pins)
	answer, err := checkAnswer(record, keySetFile, checked, at)
	if err != nil {
		return refuse(stderr, err)
	}
	if err := expected.matches(answer.payload); err != nil {
		return refuse(stderr, err)
	}
	var anchored *anchorReport
	if len(dayFiles) > 0 {
		report, err := readAnchor(dayFiles, proofs, record, time.Unix(answer.payload.IssuedAt, 0), at, false, nil)
		if err != nil {
			return anchorFailure(stderr, err)
		}
		anchored = &report
	}
	printAnswer(stdout, answer, checked, anchored, expected)
	switch {
	case !answer.passed():
		return exitNotPassed
	case len(answerNotChecked(expected, anchored)) > 0:
		return exitIncomplete
	}
	return exitAccepted
}

// relayProtectionWords says in words what the relay protection of a passed check means.
func relayProtectionWords(level string) string {
	switch level {
	case "full":
		return "full: the credential names the endpoint the checker called, so a go-between that is not the agent could not have been given it for that address"
	case "partial":
		return "partial: the agent named the checker's own address itself; if a go-between tricked it, the proof may have been passed on"
	default:
		return "none: the checker named no address, so the proof may have been passed on by another agent, and shows only that an agent of the organization created it"
	}
}

// printAnswer says what a signed answer that was accepted records, and every limit of it, in words.
func printAnswer(out io.Writer, answer checkedAnswer, pins pinSet, anchored *anchorReport, expected expectedCheck) {
	payload := answer.payload
	madeAt := time.Unix(payload.IssuedAt, 0).UTC()
	// As for a receipt, the report says whoisagent signed the answer only when the pins are the ones built in: with pins the
	// reviewer gave, it is signed by the keys of those fingerprints, which are whoisagent's only if whoisagent published them.
	gaps := answerNotChecked(expected, anchored)
	switch {
	case answer.passed() && len(gaps) > 0 && pins.builtIn:
		printIncomplete(out, "this is a signed answer of whoisAgent.io to a check that passed, and it has not changed since.", gaps)
		say(out, "\n")
	case answer.passed() && len(gaps) > 0:
		printIncomplete(out, "this is a signed answer to a check that passed, signed by keys with the fingerprints you gave, and it has not changed since. It is whoisAgent.io's only if those are the fingerprints that whoisAgent.io published.", gaps)
		say(out, "\n")
	case answer.passed() && pins.builtIn:
		say(out, "ACCEPTED: this is a signed answer of whoisAgent.io to a check that passed, and it has not changed since.\n\n")
	case answer.passed():
		say(out, "ACCEPTED: this is a signed answer to a check that passed, signed by keys with the fingerprints you gave, and it has not changed since. It is whoisAgent.io's only if those are the fingerprints that whoisAgent.io published.\n\n")
	case pins.builtIn:
		say(out, "GENUINE, BUT THE CHECK DID NOT PASS: this is a signed answer of whoisAgent.io, and it has not changed since, and it records a check that was refused.\n\n")
	default:
		say(out, "GENUINE, BUT THE CHECK DID NOT PASS: this is a signed answer, signed by keys with the fingerprints you gave, and it has not changed since, and it records a check that was refused. It is whoisAgent.io's only if those are the fingerprints that whoisAgent.io published.\n\n")
	}
	if !answer.passed() && len(gaps) > 0 {
		// A refused check ends in the exit code 3, which does not say that the answer is to the reviewer's check either, or that
		// the file of its day was not given.
		say(out, "Also not checked, which the exit code 3 does not say:\n")
		for _, gap := range gaps {
			say(out, "- %s.\n", gap)
		}
		say(out, "\n")
	}
	say(out, "What was checked, at %s:\n", formatTime(answer.at))
	say(out, "- It is signed twice, once with Ed25519 and once with ML-DSA-65, by the keys %s, and both signatures verify.\n", strings.Join(answer.verified.KeyIDs, " and "))
	say(out, "- Its type is %s, and both keys were valid, by the dates of the key set, when it was made.\n", answer.verified.Typ)
	say(out, "- It is version %d from %s, it was not made in the future, and it holds a check id of 16 bytes.\n", payload.Version, payload.Issuer)
	if pins.builtIn {
		say(out, "- Every key of the key set has a fingerprint that is built into this program: one of the %d that whoisAgent.io had published when it was built.\n", len(pins.fingerprints))
		say(out, "\nWhat the answer says (whoisAgent.io's own record, signed by it):\n")
	} else {
		say(out, "- Every key of the key set has a fingerprint that you gave with --key-fingerprint, which replaced the ones built into this program.\n")
		say(out, "\nWhat the answer says (signed by the keys you pinned):\n")
	}
	// The check may be made up to the clock skew after the time of the check, which is then said as after, not before.
	if age := answer.at.Sub(madeAt).Truncate(time.Second); age >= 0 {
		say(out, "- The check %s was made at %s, %s before the time of the check.\n", safe(payload.CheckID), formatTime(madeAt), age)
	} else {
		say(out, "- The check %s was made at %s, %s after the time of the check, which is within the difference of clocks this checker allows.\n", safe(payload.CheckID), formatTime(madeAt), -age)
	}
	say(out, "- The checker sent the nonce %s and %s.\n", quotedOrNone(payload.Nonce), addressWords(payload))
	if expected.any() {
		say(out, "- %s\n", expected.words(payload))
	}
	if answer.passed() {
		printPassedAnswer(out, payload)
	} else {
		say(out, "- The check was refused with the code %s: %s\n", safe(payload.Error.Code), safe(payload.Error.Message))
		if payload.Error.NextStep != "" {
			say(out, "- The next step it gave: %s\n", safe(payload.Error.NextStep))
		}
	}
	if anchored != nil {
		printAnchor(out, *anchored)
	}
	say(out, "\nWhat this signed answer does not prove:\n")
	printAnswerLimits(out, answer, pins, anchored, expected)
}

// quotedOrNone writes a text between quotes, or says that there is none.
func quotedOrNone(text string) string {
	if text == "" {
		return "(none: the check was refused before the nonce was read)"
	}
	return `"` + safe(text) + `"`
}

// addressWords says which address the check named.
func addressWords(payload answerPayload) string {
	switch {
	case payload.Called != nil && *payload.Called == "none":
		return "said that it could name no address it called"
	case payload.Called != nil:
		return "said that it called " + safe(*payload.Called)
	case payload.OwnAddress != nil:
		return "named its own address, " + safe(*payload.OwnAddress) + ", as the agent called it"
	default:
		return "no address was read, since the check was refused before"
	}
}

// printPassedAnswer says what a check that passed found.
func printPassedAnswer(out io.Writer, payload answerPayload) {
	say(out, "- The credential is valid, and the relay protection is %s.\n", relayProtectionWords(payload.RelayProtection))
	say(out, "- The agent is %s (slug %s), an agent of the organization %s.\n", safe(payload.Agent.ID), safe(payload.Agent.Slug), safe(payload.Organization.ID))
	switch {
	case payload.Endpoint != "":
		say(out, "- The credential names the endpoint %s", safe(payload.Endpoint))
		if payload.EndpointOnVerifiedHost != nil && !*payload.EndpointOnVerifiedHost {
			say(out, ", which is not on the verified host")
		}
		say(out, ".\n")
	case payload.Audience != "":
		say(out, "- The credential names the audience %s.\n", safe(payload.Audience))
	}
	say(out, "- The organization controls the host %s, whose proof has the status %s; it was found in these places at the last check: %s. The organization became its verified holder at %s, and whoisAgent.io last checked the proof at %s.\n",
		safe(payload.Domain.Host), safe(payload.Domain.Status), listOrNone(payload.Domain.Methods), safe(payload.Domain.VerifiedAt), safe(payload.Domain.LastCheckedAt))
	if payload.Domain.SharedPlatform {
		say(out, "- The host is a name on a shared platform, where anyone can get one.\n")
	}
	if payload.Domain.MixedScript {
		say(out, "- The host mixes scripts, which can make it look like another name.\n")
	}
	say(out, "- The credential was issued at %s and ends at %s.\n", safe(payload.CredentialIssuedAt), safe(payload.CredentialExpiresAt))
	say(out, "- Its statement reads: %s\n", safe(payload.Statement))
	if len(payload.Endpoints) > 0 {
		say(out, "- The endpoints at which the agent can be called for full protection: %s.\n", listOrNone(payload.Endpoints))
	}
}

// printAnswerLimits prints every limit of a signed answer, each as a sentence.
func printAnswerLimits(out io.Writer, answer checkedAnswer, pins pinSet, anchored *anchorReport, expected expectedCheck) {
	payload := answer.payload
	say(out, "- It says what this check found at %s, and nothing later. A credential can be revoked, an agent disabled and a domain lost after that moment, and a later change is not in the answer.\n", formatTime(time.Unix(payload.IssuedAt, 0)))
	say(out, "%s", expected.limit())
	if answer.passed() {
		say(out, "- It does not prove who presents the credential to you beyond what its relay protection says, which is the level above. It does not prove that the agent you are talking to is the agent it names.\n")
	} else {
		say(out, "- A refusal says only that this check, with this nonce and address, was refused for this reason. It does not say anything of the agent, the organization or the credential beyond that, and it is not a verification.\n")
	}
	say(out, "%s", anchorLimitTime(time.Unix(payload.IssuedAt, 0), anchored, "signed answer"))
	say(out, "%s", anchorLimitSource(anchored))
	if pins.builtIn {
		say(out, "- It does not prove that the keys belong to whoisAgent.io beyond the fingerprints built into this program, which whoisAgent.io had published when it was built: a copy of this program that you did not build yourself from the source is only as good as the place you got it, and a key that whoisAgent.io adds later is refused by this build.\n")
	} else {
		say(out, "- It does not prove that the keys belong to whoisAgent.io beyond the fingerprints you gave: they are only as good as the place you took them from.\n")
	}
	say(out, "- It does not prove the organization's name, the agent's intentions, or its authority to act. whoisAgent.io did not verify them.\n")
}

// expectedCheck is what the reviewer says of the check it made, with --nonce and --called or --own-address, named as the
// members of the answer are. A member that is not given is nil and is not compared.
type expectedCheck struct {
	nonce, called, ownAddress *string
}

// optionalFlag returns the value of a flag when it was given, and nil when it was not: an empty value that was given is a value.
func optionalFlag(given bool, value string) *string {
	if !given {
		return nil
	}
	return &value
}

// givenFlags returns the names of the flags that the command line set, so that a flag set to an empty value is told from one that
// was left out.
func givenFlags(flags *flag.FlagSet) map[string]bool {
	given := map[string]bool{}
	flags.Visit(func(set *flag.Flag) { given[set.Name] = true })
	return given
}

// any says whether the reviewer gave any of the three.
func (expected expectedCheck) any() bool {
	return expected.nonce != nil || expected.called != nil || expected.ownAddress != nil
}

// matches checks what was given against what the answer holds: the nonce, and the address, as the answer writes it. A check
// names an address in called or in own_address, never both, so an address given as the other kind is another answer. The first
// that differs is the error, which says what the answer holds, since that is what a reviewer needs to read.
func (expected expectedCheck) matches(payload answerPayload) error {
	if expected.nonce != nil && *expected.nonce != payload.Nonce {
		// What the reviewer gave is quoted as it is, an empty nonce as "": quotedOrNone speaks of the answer's own nonce.
		return fmt.Errorf("the answer holds the nonce %s, and you gave %s: it is the answer to another check, or to a check of yours with another nonce", quotedOrNone(payload.Nonce), `"`+safe(*expected.nonce)+`"`)
	}
	switch {
	case expected.called != nil && payload.Called == nil:
		return fmt.Errorf("you gave the address you called, %s, and the answer holds %s: it is the answer to another check", safe(*expected.called), heldAddress(payload))
	case expected.called != nil && *expected.called != *payload.Called:
		return fmt.Errorf("the answer holds the address you called %s, and you gave %s: it is the answer to another check, or the address is not in the form whoisAgent.io compares (the scheme and the host in lower case, the host as an A-label, no :443, one slash at the end taken off)",
			safe(*payload.Called), safe(*expected.called))
	case expected.ownAddress != nil && payload.OwnAddress == nil:
		return fmt.Errorf("you gave your own address, %s, and the answer holds %s: it is the answer to another check", safe(*expected.ownAddress), heldAddress(payload))
	case expected.ownAddress != nil && *expected.ownAddress != *payload.OwnAddress:
		return fmt.Errorf("the answer holds the own address %s, and you gave %s: it is the answer to another check, or the address is not in the form whoisAgent.io compares (the scheme and the host in lower case, the host as an A-label, no :443, one slash at the end taken off)",
			safe(*payload.OwnAddress), safe(*expected.ownAddress))
	}
	return nil
}

// heldAddress says which address an answer holds, for the message of one that does not match.
func heldAddress(payload answerPayload) string {
	switch {
	case payload.Called != nil:
		return "the address called " + safe(*payload.Called)
	case payload.OwnAddress != nil:
		return "the own address " + safe(*payload.OwnAddress)
	default:
		return "no address"
	}
}

// words says in the report what was compared with what, and what was not, naming only the flags that were given.
func (expected expectedCheck) words(_ answerPayload) string {
	var given, held []string
	if expected.nonce != nil {
		given, held = append(given, "--nonce"), append(held, "the same nonce")
	}
	switch {
	case expected.called != nil:
		given, held = append(given, "--called"), append(held, "the same address")
	case expected.ownAddress != nil:
		given, held = append(given, "--own-address"), append(held, "the same address")
	}
	text := "You gave " + strings.Join(given, " and ") + ", and the answer holds " + strings.Join(held, " and ") + "."
	if expected.nonce == nil {
		text += " You gave no --nonce, so the nonce of the answer was not compared with the one you sent."
	}
	if expected.called == nil && expected.ownAddress == nil {
		text += " You gave neither --called nor --own-address, so the address of the answer was not compared with the one you named."
	}
	return text
}

// flagsGiven names the flags of the check that were given, for the sentence of the limits.
func (expected expectedCheck) flagsGiven() string {
	var given []string
	if expected.nonce != nil {
		given = append(given, "--nonce")
	}
	switch {
	case expected.called != nil:
		given = append(given, "--called")
	case expected.ownAddress != nil:
		given = append(given, "--own-address")
	}
	return strings.Join(given, " and ")
}

// notChecked says, one sentence for each, what of the reviewer's check this program did not compare with the answer: the nonce
// when there is no --nonce, and the address when there is neither --called nor --own-address. A passed answer with any of them
// ends in the exit code 4.
func (expected expectedCheck) notChecked() []string {
	var gaps []string
	if expected.nonce == nil {
		gaps = append(gaps, "whether the answer is to your check, by its nonce: you gave no --nonce, so the nonce in the answer was not compared with the one you sent")
	}
	if expected.called == nil && expected.ownAddress == nil {
		gaps = append(gaps, "whether the answer is to your check, by its address: you gave neither --called nor --own-address, so the address in the answer was not compared with the one you named")
	}
	return gaps
}

// answerNotChecked is everything this program did not check of a signed answer: what of the reviewer's check it was not given to
// compare, and, with day files, the file of the answer's day when none was given for it.
func answerNotChecked(expected expectedCheck, anchored *anchorReport) []string {
	gaps := expected.notChecked()
	if anchored != nil {
		gaps = append(gaps, anchored.notChecked()...)
	}
	return gaps
}

// limit is the sentence of the limits that speaks of whose check the answer is, which depends on what was compared with what.
func (expected expectedCheck) limit() string {
	const form = "The address is in the form whoisAgent.io compares: the scheme and the host in lower case, the host as an A-label, no :443, and one slash at the end taken off (a bare host ends in /). "
	const another = "An answer to another check, with another nonce or address, is no answer to yours.\n"
	switch {
	case expected.nonce != nil && (expected.called != nil || expected.ownAddress != nil):
		return "- It is the answer to a check with the nonce and the address you gave with " + expected.flagsGiven() + ": this program compared them with the nonce and the address in the answer, and they are the same. It does not say that your check was the only one with them: a nonce that you used again, or one that was guessed, is no nonce.\n"
	case expected.nonce != nil:
		return "- It is the answer to the check you described only as far as you gave it: you gave --nonce, so this program compared the nonce in the answer with it, and did not compare the address in the answer with the one you named: compare it yourself. " + form + another
	case expected.any():
		return "- It is the answer to the check you described only as far as you gave it: you gave " + expected.flagsGiven() + ", so this program compared the address in the answer with it, and did not compare the nonce in the answer with the one you sent: compare it yourself. " + another
	}
	return "- It does not prove that it answers the check you made: you gave neither --nonce nor --called or --own-address, so this program did not compare the nonce and the address in the answer with the nonce and the address you sent. Compare them yourself. " + form + another
}
