// Package signing signs and checks whoisagent's signed records: the receipt
// and the signed check answer.
//
// A signed record is a JWS in the JSON serialization (RFC 7515, section 7.2.1) whose payload is
// signed twice, once with Ed25519 and once with ML-DSA-65, so that a checker keeps a valid record
// if either algorithm is broken. Sign makes one from signers, Verify checks one against a key set
// and a policy, and KeySet is the published list of public keys that a checker takes each key's
// algorithm and validity from. ML-DSA-65 is the standard library's public `crypto/mldsa` package
// (Go 1.27); the package adds no third-party cryptography.
//
// The package knows nothing of receipts: what a payload says, and which typ a caller expects, is
// the caller's. It reads one member of the payload, iat, because a key is judged at the time the
// record was issued.
package signing
