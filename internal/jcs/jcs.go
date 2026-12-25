// Package jcs implements the JSON Canonicalization Scheme (RFC 8785).
//
// Canonical output is deterministic for a given JSON value: object keys are
// ordered by UTF-16 code units, strings use ES6 JSON.stringify escaping, and
// numbers use the ES6 Number::toString form. Digests of canonical bytes are
// therefore stable across encoders, which is what the lock file relies on.
//
// Duplicate object keys are collapsed with the last value winning, matching
// encoding/json; canonicalization does not try to detect them.
//
// Numbers are IEEE-754 doubles, as RFC 8785 requires: integers outside the
// exactly representable range round to the nearest double, and values that
// overflow to infinity are rejected.
package jcs

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// CanonicalizeJSON decodes raw JSON and returns its RFC 8785 canonical form.
//
// Input must be valid UTF-8. encoding/json would otherwise replace invalid
// bytes with U+FFFD silently, letting two different inputs share a digest.
// Trailing content after the first JSON value is rejected.
//
// Unpaired UTF-16 surrogate escapes, which RFC 8785 does not allow, are
// decoded as U+FFFD by encoding/json and canonicalized as that character;
// callers that must reject them have to inspect the raw JSON first.
func CanonicalizeJSON(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("jcs: empty input")
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("jcs: input is not valid UTF-8")
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("jcs: invalid JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			err = errors.New("unexpected second value")
		}
		return nil, fmt.Errorf("jcs: trailing data after JSON value: %w", err)
	}
	return Canonicalize(v)
}

// Canonicalize returns the RFC 8785 canonical encoding of v. Supported values
// are nil, bool, string, json.Number, float64, []any and map[string]any: the
// set produced by decoding into any with UseNumber. Anything else is rejected
// rather than guessed at, and non-finite numbers are errors.
func Canonicalize(v any) ([]byte, error) {
	return canonicalize(v, false)
}

// CanonicalizeExactIntegers is like Canonicalize except that json.Number
// values that are integer literals within the int64 range are emitted as their
// exact decimal digits instead of being rounded through float64. This is for
// hash preimages whose integer fields (for example receipt sequence numbers)
// must stay distinguishable above 2^53. Non-integer and out-of-range numbers
// follow the RFC 8785 float64 rules.
func CanonicalizeExactIntegers(v any) ([]byte, error) {
	return canonicalize(v, true)
}

func canonicalize(v any, exactInts bool) ([]byte, error) {
	var buf bytes.Buffer
	if err := encodeValue(&buf, v, exactInts); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeValue(buf *bytes.Buffer, v any, exactInts bool) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		encodeString(buf, x)
	case json.Number:
		if exactInts {
			if i, ok := exactIntLiteral(string(x)); ok {
				buf.WriteString(strconv.FormatInt(i, 10))
				return nil
			}
		}
		f, err := parseNumber(string(x))
		if err != nil {
			return err
		}
		encodeNumber(buf, f)
	case float64:
		if err := checkFinite(x); err != nil {
			return err
		}
		encodeNumber(buf, x)
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeValue(buf, elem, exactInts); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := sortedKeysUTF16(x)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			encodeString(buf, k)
			buf.WriteByte(':')
			if err := encodeValue(buf, x[k], exactInts); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("jcs: unsupported type %T", v)
	}
	return nil
}

// exactIntLiteral reports whether s is a valid JSON integer literal (no
// fraction or exponent) that fits in int64, returning its exact value.
func exactIntLiteral(s string) (int64, bool) {
	if !isJSONNumber(s) {
		return 0, false
	}
	if strings.ContainsAny(s, ".eE") {
		return 0, false
	}
	i, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return i, true
}

// sortedKeysUTF16 orders keys by UTF-16 code units as RFC 8785 requires. Go's
// usual byte order differs for supplementary characters: U+10000 (surrogate
// pair D800 DC00) sorts before U+E000 in UTF-16 even though its code point is
// larger.
func sortedKeysUTF16(m map[string]any) []string {
	type key struct {
		s   string
		u16 []uint16
	}
	keys := make([]key, 0, len(m))
	for k := range m {
		keys = append(keys, key{s: k, u16: utf16.Encode([]rune(k))})
	}
	slices.SortFunc(keys, func(a, b key) int {
		if c := slices.Compare(a.u16, b.u16); c != 0 {
			return c
		}
		// Distinct raw strings can encode to the same UTF-16 sequence (invalid
		// bytes and U+FFFD both become U+FFFD); tie-break on the raw string so
		// the output order does not depend on map iteration order.
		return cmp.Compare(a.s, b.s)
	})
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = k.s
	}
	return out
}

const hexDigits = "0123456789abcdef"

// encodeString writes s as an ES6 JSON.stringify string literal. Only the
// characters ES6 escapes are escaped: /, <, >, &, U+2028, U+2029 and U+007F
// stay literal. Ranging over the string yields U+FFFD for each invalid byte,
// so malformed UTF-8 is emitted as the replacement character.
func encodeString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				buf.WriteString(`\u00`)
				buf.WriteByte(hexDigits[r>>4])
				buf.WriteByte(hexDigits[r&0x0f])
				continue
			}
			buf.WriteRune(r)
		}
	}
	buf.WriteByte('"')
}

func parseNumber(s string) (float64, error) {
	if !isJSONNumber(s) {
		return 0, fmt.Errorf("jcs: invalid number %q", s)
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, fmt.Errorf("jcs: number %q is not representable as a float64: %w", s, err)
	}
	if err := checkFinite(f); err != nil {
		return 0, fmt.Errorf("jcs: invalid number %q: %w", s, err)
	}
	return f, nil
}

// isJSONNumber reports whether s matches the JSON number grammar. ParseFloat
// alone is too permissive for json.Number values built by hand rather than by
// a decoder: it also accepts hex floats, underscores and leading or trailing
// decimal points.
func isJSONNumber(s string) bool {
	i := 0
	if i < len(s) && s[i] == '-' {
		i++
	}
	switch {
	case i == len(s):
		return false
	case s[i] == '0':
		i++
	case '1' <= s[i] && s[i] <= '9':
		for i < len(s) && '0' <= s[i] && s[i] <= '9' {
			i++
		}
	default:
		return false
	}
	if i < len(s) && s[i] == '.' {
		i++
		start := i
		for i < len(s) && '0' <= s[i] && s[i] <= '9' {
			i++
		}
		if i == start {
			return false
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		start := i
		for i < len(s) && '0' <= s[i] && s[i] <= '9' {
			i++
		}
		if i == start {
			return false
		}
	}
	return i == len(s)
}

func checkFinite(f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return errors.New("jcs: non-finite number")
	}
	return nil
}

// encodeNumber applies ES6 Number::toString to a finite float64. Go's shortest
// round-trip formatting supplies the decimal digits; the switch below only
// decides between fixed and exponential notation using the ES6 thresholds
// 1e-6 and 1e21.
func encodeNumber(buf *bytes.Buffer, f float64) {
	// Both zeroes serialize as "0"; the sign of -0 is not representable in JSON.
	if f == 0 {
		buf.WriteByte('0')
		return
	}
	if math.Signbit(f) {
		buf.WriteByte('-')
		f = -f
	}

	// Shortest round-trip mantissa and base-10 exponent, e.g. "1.5e-07".
	mant, expPart, _ := strings.Cut(strconv.FormatFloat(f, 'e', -1, 64), "e")
	exp, _ := strconv.Atoi(expPart)
	digits := strings.Replace(mant, ".", "", 1)
	k := len(digits)
	n := exp + 1 // value = 0.<digits> × 10^n, in ES6 notation

	switch {
	case k <= n && n <= 21:
		// Integer, padded with trailing zeros: 1e20 -> "100000000000000000000".
		buf.WriteString(digits)
		buf.WriteString(strings.Repeat("0", n-k))
	case 0 < n && n <= 21:
		buf.WriteString(digits[:n])
		buf.WriteByte('.')
		buf.WriteString(digits[n:])
	case -6 < n && n <= 0:
		// 1e-6 -> "0.000001".
		buf.WriteString("0.")
		buf.WriteString(strings.Repeat("0", -n))
		buf.WriteString(digits)
	default:
		buf.WriteByte(digits[0])
		if k > 1 {
			buf.WriteByte('.')
			buf.WriteString(digits[1:])
		}
		buf.WriteByte('e')
		if exp >= 0 {
			buf.WriteByte('+')
		} else {
			buf.WriteByte('-')
			exp = -exp
		}
		buf.WriteString(strconv.Itoa(exp))
	}
}
