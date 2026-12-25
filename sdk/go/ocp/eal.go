package ocp

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/sha3"
)

// GenesisHash is the prev_hash of the first entry in a chain.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// EntryFields is the fixed field set of a canonical EAL entry (specs/CANONICAL.md 3.1).
var EntryFields = []string{
	"eal_id", "prev_hash", "timestamp", "message_id", "message_type",
	"sender", "receiver", "evl_checks_performed", "evl_result", "evl_code",
	"evl_reason", "remediation_hint", "warnings", "node_id",
	"cascade_event", "sanctions_check", "power_dynamics_flag",
	"notification_required", "generation_count_observed", "signature",
}

// ErrEALIntegrity is wrapped by every chain verification failure.
var ErrEALIntegrity = errors.New("EAL integrity violation")

func integrityErr(format string, args ...interface{}) error {
	return fmt.Errorf("%w: %s", ErrEALIntegrity, fmt.Sprintf(format, args...))
}

// ---------------------------------------------------------------------------
// Canonical serialisation (specs/CANONICAL.md section 1)
// ---------------------------------------------------------------------------

// CanonicalJSON serialises v per specs/CANONICAL.md: object members whose
// value is nil are dropped (nil array elements are kept), keys sorted by code
// point, no whitespace, every character outside U+0020..U+007E escaped as
// \uXXXX (lowercase hex, surrogate pairs above U+FFFF), integers in plain
// decimal. Floating point numbers are rejected.
//
// Supported value types: nil, bool, string, int, int32, int64, json.Number
// (integer text only), []string, []interface{}, map[string]string and
// map[string]interface{}.
func CanonicalJSON(v interface{}) (string, error) {
	var sb strings.Builder
	if err := writeCanonical(&sb, v, true); err != nil {
		return "", err
	}
	return sb.String(), nil
}

// CanonicalHash is lowercase hex SHA3-256 over the UTF-8 canonical JSON of v.
func CanonicalHash(v interface{}) (string, error) {
	s, err := CanonicalJSON(v)
	if err != nil {
		return "", err
	}
	return sha3Hex([]byte(s)), nil
}

func sha3Hex(data []byte) string {
	sum := sha3.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func writeCanonical(sb *strings.Builder, v interface{}, dropNull bool) error {
	switch t := v.(type) {
	case nil:
		sb.WriteString("null")
	case bool:
		if t {
			sb.WriteString("true")
		} else {
			sb.WriteString("false")
		}
	case string:
		return writeCanonicalString(sb, t)
	case int:
		sb.WriteString(strconv.FormatInt(int64(t), 10))
	case int32:
		sb.WriteString(strconv.FormatInt(int64(t), 10))
	case int64:
		sb.WriteString(strconv.FormatInt(t, 10))
	case json.Number:
		i, err := strconv.ParseInt(string(t), 10, 64)
		if err != nil {
			return fmt.Errorf("canonical JSON: number %q is not an integer", string(t))
		}
		sb.WriteString(strconv.FormatInt(i, 10))
	case float32, float64:
		return errors.New("canonical JSON: floating point numbers are not permitted")
	case []string:
		sb.WriteByte('[')
		for i, s := range t {
			if i > 0 {
				sb.WriteByte(',')
			}
			if err := writeCanonicalString(sb, s); err != nil {
				return err
			}
		}
		sb.WriteByte(']')
	case []interface{}:
		sb.WriteByte('[')
		for i, x := range t {
			if i > 0 {
				sb.WriteByte(',')
			}
			if err := writeCanonical(sb, x, dropNull); err != nil {
				return err
			}
		}
		sb.WriteByte(']')
	case map[string]string:
		conv := make(map[string]interface{}, len(t))
		for k, s := range t {
			conv[k] = s
		}
		return writeCanonical(sb, conv, dropNull)
	case map[string]interface{}:
		keys := make([]string, 0, len(t))
		for k, val := range t {
			if val == nil && dropNull {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys) // byte order of UTF-8 == code point order
		sb.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				sb.WriteByte(',')
			}
			if err := writeCanonicalString(sb, k); err != nil {
				return err
			}
			sb.WriteByte(':')
			if err := writeCanonical(sb, t[k], dropNull); err != nil {
				return err
			}
		}
		sb.WriteByte('}')
	default:
		return fmt.Errorf("canonical JSON: unsupported type %T", v)
	}
	return nil
}

func writeUnicodeEscape(sb *strings.Builder, u uint32) {
	sb.WriteString(fmt.Sprintf("\\u%04x", u))
}

func writeCanonicalString(sb *strings.Builder, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("canonical JSON: string is not valid UTF-8")
	}
	sb.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			sb.WriteString(`\"`)
		case r == '\\':
			sb.WriteString(`\\`)
		case r == '\b':
			sb.WriteString(`\b`)
		case r == '\f':
			sb.WriteString(`\f`)
		case r == '\n':
			sb.WriteString(`\n`)
		case r == '\r':
			sb.WriteString(`\r`)
		case r == '\t':
			sb.WriteString(`\t`)
		case r >= 0x20 && r <= 0x7e:
			sb.WriteByte(byte(r))
		case r <= 0xFFFF:
			writeUnicodeEscape(sb, uint32(r))
		default:
			x := uint32(r) - 0x10000
			writeUnicodeEscape(sb, 0xD800+(x>>10))
			writeUnicodeEscape(sb, 0xDC00+(x&0x3FF))
		}
	}
	sb.WriteByte('"')
	return nil
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// ---------------------------------------------------------------------------
// Entries
// ---------------------------------------------------------------------------

// EALEntry is a single entry of the Ethics Audit Log. Optional fields that the
// spec says are "omitted when null" are pointers/nil maps; Signature is
// omitted when empty.
type EALEntry struct {
	EALID                   string
	PrevHash                string
	Timestamp               string
	MessageID               string
	MessageType             string
	Sender                  string
	Receiver                string
	EVLChecksPerformed      []string
	EVLResult               string // "PASS" or "REJECT"
	EVLCode                 *string
	EVLReason               *string
	RemediationHint         *string
	Warnings                []string
	NodeID                  string
	CascadeEvent            map[string]interface{}
	SanctionsCheck          map[string]interface{}
	PowerDynamicsFlag       bool
	NotificationRequired    bool
	GenerationCountObserved *int64
	Signature               string
}

// ToMap returns the entry as a canonical-JSON-ready map (nil optionals omitted,
// signature included when set).
func (e *EALEntry) ToMap() map[string]interface{} {
	checks := e.EVLChecksPerformed
	if checks == nil {
		checks = []string{}
	}
	warnings := e.Warnings
	if warnings == nil {
		warnings = []string{}
	}
	m := map[string]interface{}{
		"eal_id":                e.EALID,
		"prev_hash":             e.PrevHash,
		"timestamp":             e.Timestamp,
		"message_id":            e.MessageID,
		"message_type":          e.MessageType,
		"sender":                e.Sender,
		"receiver":              e.Receiver,
		"evl_checks_performed":  checks,
		"evl_result":            e.EVLResult,
		"warnings":              warnings,
		"node_id":               e.NodeID,
		"power_dynamics_flag":   e.PowerDynamicsFlag,
		"notification_required": e.NotificationRequired,
	}
	if e.EVLCode != nil {
		m["evl_code"] = *e.EVLCode
	}
	if e.EVLReason != nil {
		m["evl_reason"] = *e.EVLReason
	}
	if e.RemediationHint != nil {
		m["remediation_hint"] = *e.RemediationHint
	}
	if e.CascadeEvent != nil {
		m["cascade_event"] = e.CascadeEvent
	}
	if e.SanctionsCheck != nil {
		m["sanctions_check"] = e.SanctionsCheck
	}
	if e.GenerationCountObserved != nil {
		m["generation_count_observed"] = *e.GenerationCountObserved
	}
	if e.Signature != "" {
		m["signature"] = e.Signature
	}
	return m
}

// CanonicalJSON is the canonical JSON of the whole entry (including signature).
func (e *EALEntry) CanonicalJSON() (string, error) {
	return CanonicalJSON(e.ToMap())
}

// SigningBytes are the bytes covered by Signature: canonical JSON without it.
func (e *EALEntry) SigningBytes() ([]byte, error) {
	m := e.ToMap()
	delete(m, "signature")
	s, err := CanonicalJSON(m)
	if err != nil {
		return nil, err
	}
	return []byte(s), nil
}

// ComputeHash is the entry hash (chain link), covering the signature.
func (e *EALEntry) ComputeHash() (string, error) {
	return CanonicalHash(e.ToMap())
}

// Clone returns a deep copy.
func (e *EALEntry) Clone() *EALEntry {
	c := *e
	c.EVLChecksPerformed = append([]string(nil), e.EVLChecksPerformed...)
	c.Warnings = append([]string(nil), e.Warnings...)
	c.EVLCode = copyStrPtr(e.EVLCode)
	c.EVLReason = copyStrPtr(e.EVLReason)
	c.RemediationHint = copyStrPtr(e.RemediationHint)
	c.CascadeEvent = deepCopyMap(e.CascadeEvent)
	c.SanctionsCheck = deepCopyMap(e.SanctionsCheck)
	if e.GenerationCountObserved != nil {
		g := *e.GenerationCountObserved
		c.GenerationCountObserved = &g
	}
	return &c
}

func copyStrPtr(p *string) *string {
	if p == nil {
		return nil
	}
	s := *p
	return &s
}

func deepCopyValue(v interface{}) interface{} {
	switch t := v.(type) {
	case map[string]interface{}:
		return deepCopyMap(t)
	case []interface{}:
		out := make([]interface{}, len(t))
		for i, x := range t {
			out[i] = deepCopyValue(x)
		}
		return out
	case []string:
		return append([]string(nil), t...)
	case map[string]string:
		out := make(map[string]string, len(t))
		for k, s := range t {
			out[k] = s
		}
		return out
	}
	return v
}

func deepCopyMap(m map[string]interface{}) map[string]interface{} {
	if m == nil {
		return nil
	}
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		out[k] = deepCopyValue(v)
	}
	return out
}

// EntryFromMap builds an entry from a decoded JSON object (decode with
// json.Decoder.UseNumber so integers stay exact). Unknown fields are an error.
// A parseable timestamp is normalised to the canonical millisecond form.
func EntryFromMap(m map[string]interface{}) (*EALEntry, error) {
	known := map[string]struct{}{}
	for _, f := range EntryFields {
		known[f] = struct{}{}
	}
	for k := range m {
		if _, ok := known[k]; !ok {
			return nil, fmt.Errorf("unknown EAL entry field %q", k)
		}
	}
	e := &EALEntry{}
	var firstErr error
	fail := func(format string, args ...interface{}) {
		if firstErr == nil {
			firstErr = fmt.Errorf(format, args...)
		}
	}
	strField := func(key string, dst *string) {
		v := m[key]
		if v == nil {
			return
		}
		s, ok := v.(string)
		if !ok {
			fail("field %q must be a string", key)
			return
		}
		*dst = s
	}
	optStrField := func(key string, dst **string) {
		v := m[key]
		if v == nil {
			return
		}
		s, ok := v.(string)
		if !ok {
			fail("field %q must be a string", key)
			return
		}
		*dst = &s
	}
	listField := func(key string, dst *[]string) {
		v := m[key]
		if v == nil {
			return
		}
		switch t := v.(type) {
		case []string:
			*dst = append([]string(nil), t...)
		case []interface{}:
			out := make([]string, 0, len(t))
			for _, x := range t {
				s, ok := x.(string)
				if !ok {
					fail("field %q must be a list of strings", key)
					return
				}
				out = append(out, s)
			}
			*dst = out
		default:
			fail("field %q must be a list of strings", key)
		}
	}
	mapField := func(key string, dst *map[string]interface{}) {
		v := m[key]
		if v == nil {
			return
		}
		mm, ok := v.(map[string]interface{})
		if !ok {
			fail("field %q must be an object", key)
			return
		}
		*dst = deepCopyMap(mm)
	}
	boolField := func(key string, dst *bool) {
		v := m[key]
		if v == nil {
			return
		}
		b, ok := v.(bool)
		if !ok {
			fail("field %q must be a boolean", key)
			return
		}
		*dst = b
	}

	strField("eal_id", &e.EALID)
	strField("prev_hash", &e.PrevHash)
	strField("timestamp", &e.Timestamp)
	strField("message_id", &e.MessageID)
	strField("message_type", &e.MessageType)
	strField("sender", &e.Sender)
	strField("receiver", &e.Receiver)
	listField("evl_checks_performed", &e.EVLChecksPerformed)
	strField("evl_result", &e.EVLResult)
	optStrField("evl_code", &e.EVLCode)
	optStrField("evl_reason", &e.EVLReason)
	optStrField("remediation_hint", &e.RemediationHint)
	listField("warnings", &e.Warnings)
	strField("node_id", &e.NodeID)
	mapField("cascade_event", &e.CascadeEvent)
	mapField("sanctions_check", &e.SanctionsCheck)
	boolField("power_dynamics_flag", &e.PowerDynamicsFlag)
	boolField("notification_required", &e.NotificationRequired)
	strField("signature", &e.Signature)
	if v := m["generation_count_observed"]; v != nil {
		n, ok := toInt64(v)
		if !ok {
			fail("field %q must be an integer", "generation_count_observed")
		} else {
			e.GenerationCountObserved = &n
		}
	}
	if firstErr != nil {
		return nil, firstErr
	}
	if t, err := ParseTimestamp(e.Timestamp); err == nil {
		e.Timestamp = FormatTimestamp(t)
	}
	return e, nil
}

// ---------------------------------------------------------------------------
// Signer / verifier interfaces
// ---------------------------------------------------------------------------

// EALSigner signs the canonical signing bytes of an entry.
type EALSigner interface {
	Sign(data []byte) (string, error)
}

// EALVerifier verifies a signature over the canonical signing bytes.
type EALVerifier interface {
	Verify(data []byte, signature string) bool
}

// EALSignerFunc adapts a function to EALSigner.
type EALSignerFunc func(data []byte) (string, error)

// Sign implements EALSigner.
func (f EALSignerFunc) Sign(data []byte) (string, error) { return f(data) }

// EALVerifierFunc adapts a function to EALVerifier.
type EALVerifierFunc func(data []byte, signature string) bool

// Verify implements EALVerifier.
func (f EALVerifierFunc) Verify(data []byte, signature string) bool { return f(data, signature) }

// ---------------------------------------------------------------------------
// Log
// ---------------------------------------------------------------------------

// EALAnchor is the pinned chain head and length. Pin it externally to detect
// tail truncation and modification of the last entry.
type EALAnchor struct {
	Head   string `json:"head"`
	Length int    `json:"length"`
}

// EALRecord is what a caller supplies to EAL.Log. Empty Code/Reason/Remediation
// are logged as absent.
type EALRecord struct {
	MessageID               string
	MessageType             string
	Sender                  string
	Receiver                string
	ChecksPerformed         []string
	Result                  string // "PASS" or "REJECT"
	Code                    string
	Reason                  string
	Remediation             string
	Warnings                []string
	CascadeEvent            map[string]interface{}
	SanctionsCheck          map[string]interface{}
	PowerDynamicsFlag       bool
	NotificationRequired    bool
	GenerationCountObserved *int64
}

// EAL is the Ethics Audit Log: append-only, SHA3-256 chained, optionally signed.
// All methods are safe for concurrent use.
type EAL struct {
	NodeID string

	mu       sync.Mutex
	signer   EALSigner
	verifier EALVerifier
	chain    []*EALEntry
	lastHash string
	anchor   EALAnchor
	now      func() time.Time
}

// NewEAL creates a log. signer and verifier may be nil; when verifier is set
// VerifyChain requires every entry to carry a valid signature.
func NewEAL(nodeID string, signer EALSigner, verifier EALVerifier) *EAL {
	return &EAL{
		NodeID:   nodeID,
		signer:   signer,
		verifier: verifier,
		lastHash: GenesisHash,
		anchor:   EALAnchor{Head: GenesisHash, Length: 0},
		now:      time.Now,
	}
}

// Log appends an entry. Appends are serialised by a mutex so the chain cannot
// fork. If signing or hashing fails nothing is appended and an error returned.
func (l *EAL) Log(rec EALRecord) (*EALEntry, error) {
	if rec.Result != "PASS" && rec.Result != "REJECT" {
		return nil, fmt.Errorf("EAL: result must be PASS or REJECT, got %q", rec.Result)
	}
	id, err := newUUID()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	entry := &EALEntry{
		EALID:                   "eal-" + id,
		PrevHash:                l.lastHash,
		Timestamp:               FormatTimestamp(l.now()),
		MessageID:               rec.MessageID,
		MessageType:             rec.MessageType,
		Sender:                  rec.Sender,
		Receiver:                rec.Receiver,
		EVLChecksPerformed:      append([]string{}, rec.ChecksPerformed...),
		EVLResult:               rec.Result,
		Warnings:                append([]string{}, rec.Warnings...),
		NodeID:                  l.NodeID,
		CascadeEvent:            deepCopyMap(rec.CascadeEvent),
		SanctionsCheck:          deepCopyMap(rec.SanctionsCheck),
		PowerDynamicsFlag:       rec.PowerDynamicsFlag,
		NotificationRequired:    rec.NotificationRequired,
	}
	if rec.GenerationCountObserved != nil {
		// Copy the value: never alias the caller's pointer inside the log.
		g := *rec.GenerationCountObserved
		entry.GenerationCountObserved = &g
	}
	if rec.Code != "" {
		c := rec.Code
		entry.EVLCode = &c
	}
	if rec.Reason != "" {
		r := rec.Reason
		entry.EVLReason = &r
	}
	if rec.Remediation != "" {
		h := rec.Remediation
		entry.RemediationHint = &h
	}
	if l.signer != nil {
		data, serr := entry.SigningBytes()
		if serr != nil {
			return nil, serr
		}
		sig, serr := l.signer.Sign(data)
		if serr != nil {
			return nil, serr
		}
		if sig == "" {
			// A signer that "succeeds" with nothing must not silently produce an unsigned entry.
			return nil, errors.New("EAL signer returned an empty signature; entry not written")
		}
		entry.Signature = sig
	}
	newHash, herr := entry.ComputeHash()
	if herr != nil {
		return nil, herr
	}
	l.chain = append(l.chain, entry)
	l.lastHash = newHash
	l.anchor = EALAnchor{Head: newHash, Length: len(l.chain)}
	return entry.Clone(), nil
}

// Anchor returns the current (head, length) to pin externally.
func (l *EAL) Anchor() EALAnchor {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.anchor
}

// Length is the number of entries.
func (l *EAL) Length() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.chain)
}

// Entries returns deep copies of all entries, oldest first.
func (l *EAL) Entries() []*EALEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]*EALEntry, 0, len(l.chain))
	for _, e := range l.chain {
		out = append(out, e.Clone())
	}
	return out
}

// Query returns copies of matching entries, newest first. Empty filters match
// everything; limit <= 0 returns nothing.
func (l *EAL) Query(sender, receiver, result string, limit int) []*EALEntry {
	if limit <= 0 {
		return []*EALEntry{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []*EALEntry{}
	for i := len(l.chain) - 1; i >= 0; i-- {
		e := l.chain[i]
		if sender != "" && e.Sender != sender {
			continue
		}
		if receiver != "" && e.Receiver != receiver {
			continue
		}
		if result != "" && e.EVLResult != result {
			continue
		}
		out = append(out, e.Clone())
		if len(out) >= limit {
			break
		}
	}
	return out
}

// VerifyChain verifies linkage, signatures (when a verifier is configured), the
// recomputed head against the tracked head and the tracked anchor.
func (l *EAL) VerifyChain() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.verifyLocked(l.anchor)
}

// VerifyChainAgainst is VerifyChain with an externally pinned anchor, which is
// what detects truncation/tampering by someone who can also rewrite the
// in-memory state.
func (l *EAL) VerifyChainAgainst(anchor EALAnchor) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.verifyLocked(anchor)
}

func (l *EAL) verifyLocked(anchor EALAnchor) error {
	head, err := VerifyEntries(l.chain, l.verifier, &anchor)
	if err != nil {
		return err
	}
	if head != l.lastHash {
		return integrityErr("chain head mismatch: last entry altered or tail truncated")
	}
	return nil
}

// VerifyEntries verifies a chain of entries and returns the recomputed head
// hash. Every prev_hash must equal the recomputed hash of the previous entry
// (genesis for the first). When verifier is non-nil every entry must carry a
// valid signature. When anchor is non-nil the chain must not be shorter than
// anchor.Length, must have the anchored head at that length, and may only
// extend it by entries linking to the anchored head.
func VerifyEntries(entries []*EALEntry, verifier EALVerifier, anchor *EALAnchor) (string, error) {
	prev := GenesisHash
	for i, entry := range entries {
		if entry == nil {
			return "", integrityErr("nil entry at index %d", i)
		}
		if entry.PrevHash != prev {
			return "", integrityErr("chain break at %s: expected prev_hash %s, got %s",
				entry.EALID, prev, entry.PrevHash)
		}
		if verifier != nil {
			if entry.Signature == "" {
				return "", integrityErr("missing signature at %s", entry.EALID)
			}
			data, err := entry.SigningBytes()
			if err != nil {
				return "", integrityErr("cannot canonicalise %s: %v", entry.EALID, err)
			}
			if !verifier.Verify(data, entry.Signature) {
				return "", integrityErr("invalid signature at %s", entry.EALID)
			}
		}
		h, err := entry.ComputeHash()
		if err != nil {
			return "", integrityErr("cannot hash %s: %v", entry.EALID, err)
		}
		prev = h
	}
	if anchor != nil {
		if anchor.Length < 0 || anchor.Head == "" {
			return "", integrityErr("malformed anchor")
		}
		switch {
		case len(entries) < anchor.Length:
			return "", integrityErr("chain truncated: %d entries, anchor expects %d",
				len(entries), anchor.Length)
		case len(entries) == anchor.Length:
			if prev != anchor.Head {
				return "", integrityErr("chain head does not match anchor (last entry altered)")
			}
		default:
			if entries[anchor.Length].PrevHash != anchor.Head {
				return "", integrityErr("chain does not extend anchored head")
			}
		}
	}
	return prev, nil
}
