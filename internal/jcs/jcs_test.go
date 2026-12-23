package jcs

import (
	"encoding/json"
	"math"
	"reflect"
	"testing"
)

func mustCanonicalizeJSON(t *testing.T, raw string) string {
	t.Helper()
	got, err := CanonicalizeJSON([]byte(raw))
	if err != nil {
		t.Fatalf("CanonicalizeJSON(%q): %v", raw, err)
	}
	return string(got)
}

func TestCanonicalizeJSONKeyOrder(t *testing.T) {
	raw := `{ "b" : 1 , "a" : [ 2 , { "z" : null , "y" : true } ] , "A" : "x" }`
	want := `{"A":"x","a":[2,{"y":true,"z":null}],"b":1}`
	if got := mustCanonicalizeJSON(t, raw); got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestCanonicalizeUTF16KeyOrder(t *testing.T) {
	// U+10000 is encoded as the surrogate pair D800 DC00, which sorts before
	// U+E000 as UTF-16 code units even though its code point is larger.
	t.Run("supplementary before private use", func(t *testing.T) {
		// Raw JSON uses escapes so the surrogate pair is unambiguous.
		raw := `{"\uE000":1,"\uD800\uDC00":2}`
		want := "{\"\U00010000\":2,\"\uE000\":1}"
		if got := mustCanonicalizeJSON(t, raw); got != want {
			t.Errorf("got %s, want %s", got, want)
		}

		fromMap, err := Canonicalize(map[string]any{
			"\uE000":     json.Number("1"),
			"\U00010000": json.Number("2"),
		})
		if err != nil {
			t.Fatal(err)
		}
		if string(fromMap) != want {
			t.Errorf("from map: got %s, want %s", fromMap, want)
		}
	})

	t.Run("supplementary before replacement char", func(t *testing.T) {
		raw := `{"\uFFFD":1,"\uD800\uDC00":2}`
		want := "{\"\U00010000\":2,\"\uFFFD\":1}"
		if got := mustCanonicalizeJSON(t, raw); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	})

	t.Run("BMP and supplementary mixed", func(t *testing.T) {
		// UTF-16 order: Z(005A) a(0061) z(007A) é(00E9) 😀(D83D DE00) U+FFFF.
		// Code point order would put U+FFFF before U+1F600; UTF-16 does not.
		raw := `{"\uFFFF":6,"\uD83D\uDE00":5,"é":1,"z":2,"a":3,"Z":4}`
		want := "{\"Z\":4,\"a\":3,\"z\":2,\"é\":1,\"😀\":5,\"\uFFFF\":6}"
		if got := mustCanonicalizeJSON(t, raw); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	})
}

func TestCanonicalizeStringEscaping(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "hello", `"hello"`},
		{"empty", "", `""`},
		{"quote", `a"b`, `"a\"b"`},
		{"backslash", `a\b`, `"a\\b"`},
		{"slash untouched", "a/b", `"a/b"`},
		{"html characters untouched", "<>&", `"<>&"`},
		{"short escapes", "\b\t\n\f\r", `"\b\t\n\f\r"`},
		{"other controls", "\x00\x01\x07\x0b\x1f", `"\u0000\u0001\u0007\u000b\u001f"`},
		{"line separators literal", "\u2028\u2029", "\"\u2028\u2029\""},
		{"non-ascii literal", "café", "\"café\""},
		{"emoji literal", "😀", "\"😀\""},
		{"delete not escaped", "\x7f", "\"\x7f\""},
		{"invalid utf8 becomes replacement char", "a\xffb", "\"a\ufffdb\""},
		{"replacement char stays replacement char", "\ufffd", "\"\ufffd\""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Canonicalize(tc.in)
			if err != nil {
				t.Fatalf("Canonicalize: %v", err)
			}
			if string(got) != tc.want {
				t.Errorf("Canonicalize(%q) = %s, want %s", tc.in, got, tc.want)
			}

			// The same string arriving through JSON must canonicalize identically.
			encoded, err := json.Marshal(tc.in)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			if got, err := CanonicalizeJSON(encoded); err != nil {
				t.Fatalf("CanonicalizeJSON(%s): %v", encoded, err)
			} else if string(got) != tc.want {
				t.Errorf("CanonicalizeJSON(%s) = %s, want %s", encoded, got, tc.want)
			}
		})
	}
}

func TestCanonicalizeNumbers(t *testing.T) {
	negZero := math.Copysign(0, -1)
	tests := []struct {
		name string
		in   any
		want string
	}{
		{"zero", json.Number("0"), "0"},
		{"negative zero literal", json.Number("-0"), "0"},
		{"negative zero decimal", json.Number("-0.0"), "0"},
		{"negative zero float", negZero, "0"},
		{"float zero", float64(0), "0"},
		{"one", json.Number("1"), "1"},
		{"one point five", json.Number("1.5"), "1.5"},
		{"float one point five", 1.5, "1.5"},
		{"negative half", json.Number("-0.5"), "-0.5"},
		{"hundred", json.Number("100"), "100"},
		{"fraction", json.Number("123.456"), "123.456"},
		{"upper fixed bound", json.Number("1e20"), "100000000000000000000"},
		{"float upper fixed bound", 1e20, "100000000000000000000"},
		{"1e20 literal", json.Number("100000000000000000000"), "100000000000000000000"},
		{"lower exponential bound", json.Number("1e21"), "1e+21"},
		{"negative lower exponential bound", json.Number("-1e+21"), "-1e+21"},
		{"float 1e21", 1e21, "1e+21"},
		{"upper exponential with digits", json.Number("1.2345678901234567e20"), "123456789012345670000"},
		{"below 1e21 in fixed form", json.Number("99999999999999990000"), "99999999999999980000"},
		{"upper 1e-6 fixed bound", json.Number("1e-6"), "0.000001"},
		{"upper 1e-6 from decimal", json.Number("0.000001"), "0.000001"},
		{"negative 1e-6", json.Number("-1e-6"), "-0.000001"},
		{"1e-5", json.Number("1e-5"), "0.00001"},
		{"1.5e-6", json.Number("0.0000015"), "0.0000015"},
		{"below 1e-6 exponent", json.Number("1e-7"), "1e-7"},
		{"negative 1e-7", json.Number("-1e-7"), "-1e-7"},
		{"float 1e-7", 1e-7, "1e-7"},
		{"1.5e-7", json.Number("1.5e-7"), "1.5e-7"},
		{"1e-10", json.Number("1e-10"), "1e-10"},
		{"1.2345e-7", json.Number("1.2345e-7"), "1.2345e-7"},
		{"1e30", json.Number("1e+30"), "1e+30"},
		{"1.2345e21", json.Number("1.2345e21"), "1.2345e+21"},
		{"classic mantissa rounding", json.Number("333333333.33333329"), "333333333.3333333"},
		{"fifteen digit fraction", json.Number("123456789.123456789"), "123456789.12345679"},
		{"max float64", json.Number("1.7976931348623157e308"), "1.7976931348623157e+308"},
		{"large negative", json.Number("-1.2345678901234567e+300"), "-1.2345678901234567e+300"},
		{"smallest subnormal", json.Number("5e-324"), "5e-324"},
		{"1e-323", json.Number("1e-323"), "1e-323"},
		{"min normal", json.Number("2.2250738585072014e-308"), "2.2250738585072014e-308"},
		{"1e23 rounds to exponent", json.Number("1e23"), "1e+23"},
		{"point one", json.Number("0.1"), "0.1"},
		{"integer beyond 2^53", json.Number("9007199254740993"), "9007199254740992"},
		{"double rounding", json.Number("1000000000000000128"), "1000000000000000100"},
		{"uppercase exponent", json.Number("-1.5E-7"), "-1.5e-7"},
		{"uppercase positive exponent", json.Number("1E2"), "100"},
		{"negative zero with exponent", json.Number("-0e0"), "0"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Canonicalize(tc.in)
			if err != nil {
				t.Fatalf("Canonicalize(%v): %v", tc.in, err)
			}
			if string(got) != tc.want {
				t.Errorf("Canonicalize(%v) = %s, want %s", tc.in, got, tc.want)
			}
		})
	}
}

func TestCanonicalizeRejectsBadNumbers(t *testing.T) {
	tests := []struct {
		name string
		in   any
	}{
		{"NaN float", math.NaN()},
		{"positive infinity", math.Inf(1)},
		{"negative infinity", math.Inf(-1)},
		{"NaN string", json.Number("NaN")},
		{"Infinity string", json.Number("Infinity")},
		{"negative Infinity string", json.Number("-Infinity")},
		{"plus Inf string", json.Number("+Inf")},
		{"overflowing exponent", json.Number("1e400")},
		{"overflowing negative exponent", json.Number("-1e400")},
		{"not a number", json.Number("abc")},
		{"empty number", json.Number("")},
		{"two dots", json.Number("1.2.3")},
		{"hex float", json.Number("0x1p2")},
		{"underscore", json.Number("1_000")},
		{"leading dot", json.Number(".5")},
		{"trailing dot", json.Number("5.")},
		{"leading zero", json.Number("01")},
		{"explicit plus", json.Number("+1")},
		{"leading space", json.Number(" 1")},
		{"trailing space", json.Number("1 ")},
		{"empty exponent", json.Number("1e")},
		{"lowercase nan", json.Number("nan")},
		{"lowercase infinity", json.Number("infinity")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Canonicalize(tc.in)
			if err == nil {
				t.Fatalf("Canonicalize(%v) = %s, want error", tc.in, got)
			}
			if got != nil {
				t.Errorf("expected nil output on error, got %q", got)
			}
		})
	}
}

func TestCanonicalizeRejectsUnsupportedTypes(t *testing.T) {
	tests := []any{
		int(1),
		int64(1),
		uint(1),
		float32(1.5),
		[]string{"a"},
		[]byte("a"),
		map[string]string{"a": "b"},
		map[string]any{"a": 1},
		map[any]any{},
		struct{}{},
		json.RawMessage(`{}`),
		make(chan int),
		complex(1, 2),
	}
	for _, in := range tests {
		got, err := Canonicalize(in)
		if err == nil {
			t.Errorf("Canonicalize(%T) = %s, want error", in, got)
		}
		if got != nil {
			t.Errorf("Canonicalize(%T): expected nil output on error, got %q", in, got)
		}
	}
}

func TestCanonicalizeJSONInvalidInput(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"whitespace only", "  \n\t "},
		{"unterminated object", `{"a":1`},
		{"unterminated string", `"abc`},
		{"trailing comma", `[1,]`},
		{"unquoted key", `{a:1}`},
		{"single quotes", `{'a':1}`},
		{"lone closing brace", `}`},
		{"two objects", `{} {}`},
		{"two values", `1 2`},
		{"null twice", `null null`},
		{"trailing word", `{} x`},
		{"trailing garbage", `{"a":1}garbage`},
		{"trailing comma after null", `{"a":null},`},
		{"overflowing number", `1e400`},
		{"overflowing negative number", `-1e400`},
		{"invalid utf8 in string", "\"\xff\""},
		{"invalid utf8 between tokens", "{}\xff"},
		{"truncated utf8 string", "\"\xc3\""},
		{"byte order mark", "\xef\xbb\xbf{}"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CanonicalizeJSON([]byte(tc.raw))
			if err == nil {
				t.Fatalf("CanonicalizeJSON(%q) = %s, want error", tc.raw, got)
			}
			if got != nil {
				t.Errorf("expected nil output on error, got %q", got)
			}
		})
	}
}

func TestCanonicalizeJSONDuplicateKeysLastWins(t *testing.T) {
	raw := `{"a":1,"b":{"x":1,"x":2},"a":2}`
	want := `{"a":2,"b":{"x":2}}`
	if got := mustCanonicalizeJSON(t, raw); got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestCanonicalizeJSONLoneSurrogateBecomesReplacement(t *testing.T) {
	// encoding/json decodes unpaired surrogate escapes as U+FFFD. That is a
	// documented substitution, not RFC 8785 conformance for such inputs; the
	// test pins it so the behavior is not changed by accident.
	raw := `{"\uD800":1,"\uDC00":2,"\uD83D\uDE00":3}`
	// Both unpaired escapes decode to the same Go string U+FFFD, so the second
	// value wins for that key, and U+1F600 (D83D DE00) sorts before U+FFFD.
	want := "{\"😀\":3,\"\uFFFD\":2}"
	got := mustCanonicalizeJSON(t, raw)
	if got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	for i := 0; i < 50; i++ {
		if again := mustCanonicalizeJSON(t, raw); again != got {
			t.Fatalf("unstable output across runs: %s vs %s", got, again)
		}
	}
}

func TestCanonicalizeJSONNumbersUseDecoderSemantics(t *testing.T) {
	// Numbers must be parsed as json.Number, not float64 or int, and then
	// serialized with ES6 rules.
	raw := `{"n": 1e21, "z": -0.0, "f": 1.50, "neg": -1e-7, "big": 1e20, "int": 9007199254740993}`
	want := `{"big":100000000000000000000,"f":1.5,"int":9007199254740992,"n":1e+21,"neg":-1e-7,"z":0}`
	if got := mustCanonicalizeJSON(t, raw); got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestCanonicalizeTopLevelValues(t *testing.T) {
	tests := []struct {
		in       any
		wantJSON string
	}{
		{nil, "null"},
		{true, "true"},
		{false, "false"},
		{"x", `"x"`},
		{json.Number("1.50"), "1.5"},
		{[]any{}, "[]"},
		{[]any(nil), "[]"},
		{map[string]any{}, "{}"},
		{map[string]any(nil), "{}"},
		{
			map[string]any{
				"b": []any{nil, true, "x", json.Number("1.5")},
				"a": map[string]any{"z": []any{}, "y": map[string]any{}},
			},
			`{"a":{"y":{},"z":[]},"b":[null,true,"x",1.5]}`,
		},
	}
	for _, tc := range tests {
		got, err := Canonicalize(tc.in)
		if err != nil {
			t.Fatalf("Canonicalize(%#v): %v", tc.in, err)
		}
		if string(got) != tc.wantJSON {
			t.Errorf("Canonicalize(%#v) = %s, want %s", tc.in, got, tc.wantJSON)
		}
		if !json.Valid(got) {
			t.Errorf("Canonicalize(%#v) produced invalid JSON %q", tc.in, got)
		}
	}

	fromRaw := mustCanonicalizeJSON(t, " { \"a\" : [ 1 , 2 ] , \"b\" : { } } ")
	if fromRaw != `{"a":[1,2],"b":{}}` {
		t.Errorf("got %s", fromRaw)
	}
}

func TestCanonicalizeJSONIdempotent(t *testing.T) {
	inputs := []string{
		`{ "b" : 1 , "a" : [ 2 , { "z" : null , "y" : true } ] , "A" : "x" }`,
		`{"\uE000":1,"\uD800\uDC00":2,"\uD83D\uDE00":"\u2028\u2029"}`,
		`{"n":1e21,"m":1e-7,"z":-0,"s":"line\nbreak \"quoted\" \\ \u0007 /"} `,
		`[null,true,false,0,-0,1.5,333333333.33333329,"é","😀",{},[]]`,
		`{"nested":{"deep":{"deeper":[{"k":"v"},{"k":"v2"}]}}}`,
	}
	for _, raw := range inputs {
		first, err := CanonicalizeJSON([]byte(raw))
		if err != nil {
			t.Fatalf("CanonicalizeJSON(%s): %v", raw, err)
		}
		if !json.Valid(first) {
			t.Fatalf("canonical output is not valid JSON: %s", first)
		}
		second, err := CanonicalizeJSON(first)
		if err != nil {
			t.Fatalf("second CanonicalizeJSON(%s): %v", first, err)
		}
		if !reflect.DeepEqual(first, second) {
			t.Errorf("not idempotent:\n first: %s\nsecond: %s", first, second)
		}
	}
}
