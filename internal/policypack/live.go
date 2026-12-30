package policypack

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"unicode/utf8"

	"github.com/auditscan-sh/mcpproof/internal/jcs"
)

// CanonicalizationSortedUTF8 is the AuditScan production signing
// canonicalization: object keys sorted by UTF-8 bytes, compact separators,
// literal UTF-8 strings, and the top-level "signature" member removed.
const CanonicalizationSortedUTF8 = "json-sorted-utf8-v1"

// AuditScanKeyID derives the production AuditScan key id from an Ed25519
// public key: the first 16 bytes of SHA-256(raw public key) as 32 lowercase
// hex characters. Legacy MCPProof fixtures used evidence.KeyID ("k_" + first
// 8 bytes); TrustedKeySet indexes both forms.
func AuditScanKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:16])
}

// canonicalJSONSortedUTF8NoSignature returns the json-sorted-utf8-v1 encoding
// of v with the top-level "signature" member removed. It is used to verify
// production AuditScan reports and policy packs.
func canonicalJSONSortedUTF8NoSignature(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("policypack: canonical JSON is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("policypack: trailing data in canonical JSON input")
	}
	obj, ok := doc.(map[string]any)
	if !ok {
		return nil, errors.New("policypack: signed document must be a JSON object")
	}
	delete(obj, "signature")
	var buf bytes.Buffer
	if err := encodeSortedUTF8(&buf, obj); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// encodeSortedUTF8 recursively encodes a decoded JSON value with keys sorted
// in UTF-8 byte order (which matches Unicode code point order for valid
// UTF-8). Primitive values reuse the JCS string/number encoder, which
// matches Python-style compact UTF-8 JSON for the values this protocol uses.
func encodeSortedUTF8(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			encodedKey, err := jcs.Canonicalize(k)
			if err != nil {
				return err
			}
			buf.Write(encodedKey)
			buf.WriteByte(':')
			if err := encodeSortedUTF8(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeSortedUTF8(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case nil, bool, string, json.Number, float64:
		encoded, err := jcs.Canonicalize(x)
		if err != nil {
			return fmt.Errorf("policypack: canonical JSON value: %w", err)
		}
		buf.Write(encoded)
		return nil
	default:
		return fmt.Errorf("policypack: unsupported canonical JSON type %T", v)
	}
}
