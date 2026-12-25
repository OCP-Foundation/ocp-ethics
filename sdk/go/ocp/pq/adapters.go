//go:build go1.27

package pq

import (
	"encoding/json"

	"github.com/opencognitionprotocol/ocp-protocol/sdk/go/ocp"
)

// Signer signs EAL entries, consent tokens and PUR updates; it implements ocp.EALSigner and its Sign method
// can be passed to ConsentManager.Issue.
type Signer struct {
	key   *KeyPair
	phase Phase
}

// NewSigner returns a Signer for key. The phase only labels signatures (transitionMode).
func NewSigner(key *KeyPair, phase Phase) *Signer { return &Signer{key: key, phase: phase} }

// Sign implements ocp.EALSigner.
func (s *Signer) Sign(data []byte) (string, error) { return Sign(data, s.key, s.phase) }

// String redacts the key.
func (s *Signer) String() string { return "pq.Signer{" + s.key.String() + "}" }

// Verifier verifies with a public key and a policy only (no secrets); it implements ocp.EALVerifier.
type Verifier struct {
	key    PublicKey
	policy Policy
}

// NewVerifier returns a Verifier. Pass DefaultPolicy() (strict, phase 3) unless you deliberately choose otherwise:
// the zero Policy is hybrid (phase 1, legacy Ed25519-only accepted), ML-DSA-65.
func NewVerifier(key PublicKey, policy Policy) *Verifier { return &Verifier{key: key, policy: policy} }

// Verify implements ocp.EALVerifier.
func (v *Verifier) Verify(data []byte, signature string) bool {
	return Verify(data, signature, v.key, v.policy)
}

// ConsentVerifier adapts the Verifier to ocp.ConsentVerifier (one trusted issuer key).
func (v *Verifier) ConsentVerifier() ocp.ConsentVerifier {
	return ocp.ConsentVerifierFunc(func(t *ocp.ConsentToken) bool {
		if t == nil {
			return false
		}
		data, err := t.SigningBytes()
		return err == nil && v.Verify(data, t.Signature)
	})
}

// PURVerifier returns an ocp.PURVerifier mapping each issuer id to the keys it may sign with.
//
// PUR patterns carry no signed timestamp, so a rotated issuer key cannot be bounded by time: list every
// accepted key and REMOVE a retired one. Unknown issuers verify as false.
func PURVerifier(policy Policy, keysByIssuer map[string][]PublicKey) ocp.PURVerifier {
	keys := make(map[string][]PublicKey, len(keysByIssuer))
	for issuer, ks := range keysByIssuer {
		keys[issuer] = append([]PublicKey(nil), ks...)
	}
	return ocp.PURVerifierFunc(func(issuedBy string, data []byte, signature string) bool {
		for _, k := range keys[issuedBy] {
			if Verify(data, signature, k, policy) {
				return true
			}
		}
		return false
	})
}

// ApprovalVerifier returns an ocp.ApprovalVerifier mapping each approver id to its key. It also requires the
// approver id inside the signed bytes to equal the id it is asked about, so a signature cannot be presented
// under another approver's name.
func ApprovalVerifier(policy Policy, keysByApprover map[string]PublicKey) ocp.ApprovalVerifier {
	keys := make(map[string]PublicKey, len(keysByApprover))
	for approver, k := range keysByApprover {
		keys[approver] = k
	}
	return ocp.ApprovalVerifierFunc(func(data []byte, signature, approverID string) bool {
		var signed map[string]interface{}
		if json.Unmarshal(data, &signed) != nil {
			return false
		}
		if id, _ := signed["approver_id"].(string); id != approverID {
			return false
		}
		k, ok := keys[approverID]
		return ok && Verify(data, signature, k, policy)
	})
}
