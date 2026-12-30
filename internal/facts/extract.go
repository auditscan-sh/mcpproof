package facts

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// NamedString is a string found at a protocol-visible field path.
type NamedString struct {
	Path  string
	Value string
}

// CollectArguments walks a JSON value and returns every string reachable from
// it, with dotted/indexed field paths rooted at "arguments".
func CollectArguments(raw json.RawMessage) ([]NamedString, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, errors.New("facts: trailing data after arguments value")
		}
		return nil, err
	}
	var out []NamedString
	walkStrings(v, "arguments", &out)
	return out, nil
}

// CollectValue walks an arbitrary decoded JSON value under a field path.
func CollectValue(v any, root string) []NamedString {
	var out []NamedString
	walkStrings(v, root, &out)
	return out
}

func walkStrings(v any, path string, out *[]NamedString) {
	type node struct {
		value any
		path  string
	}
	stack := []node{{value: v, path: path}}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch x := n.value.(type) {
		case string:
			*out = append(*out, NamedString{Path: n.path, Value: x})
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for i := range keys {
				*out = append(*out, NamedString{Path: n.path + ".<key>", Value: keys[i]})
			}
			for i := len(keys) - 1; i >= 0; i-- {
				k := keys[i]
				stack = append(stack, node{value: x[k], path: n.path + "." + k})
			}
		case []any:
			for i := len(x) - 1; i >= 0; i-- {
				stack = append(stack, node{value: x[i], path: n.path + "[" + itoa(i) + "]"})
			}
		}
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}

var (
	markdownRe = regexp.MustCompile(`(!?)\[([^\]]*)\]\(([^)\s]+)(?:[ \t]+"[^"]*")?\)`)
	urlRe      = regexp.MustCompile(`(?i)https?://[^\s<>"'\)\]]+`)
	mailtoRe   = regexp.MustCompile(`(?i)mailto:[^\s<>"'\)\]]+`)
	emailRe    = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+`)
	shellRe    = regexp.MustCompile(`(>>?)\s*("[^"]*"|'[^']*'|[^\s;|&<>]+)`)
)

// ExtractEgress parses inspected strings for v1 destination forms, de-duplicates
// and sorts them by (source_field, kind, scheme, host).
func ExtractEgress(stringsIn []NamedString) []EgressExtraction {
	seen := make(map[EgressExtraction]struct{})
	for _, s := range stringsIn {
		for _, e := range EgressFromString(s.Path, s.Value) {
			seen[e] = struct{}{}
		}
	}
	out := make([]EgressExtraction, 0, len(seen))
	for e := range seen {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.SourceField != b.SourceField {
			return a.SourceField < b.SourceField
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Scheme != b.Scheme {
			return a.Scheme < b.Scheme
		}
		return a.Host < b.Host
	})
	return out
}

// EgressFromString extracts destinations from one string. Markdown spans are
// parsed first and blanked before plain URL/email scanning so a markdown image
// URL does not also yield a plain url extraction (docs/FACTS.md section 5).
func EgressFromString(sourceField, s string) []EgressExtraction {
	var out []EgressExtraction
	blank := []byte(s)

	for _, m := range markdownRe.FindAllStringSubmatchIndex(s, -1) {
		fullStart, fullEnd := m[0], m[1]
		// Blank the whole span so nested URLs are not re-parsed.
		for i := fullStart; i < fullEnd && i < len(blank); i++ {
			blank[i] = ' '
		}
		dest := strings.TrimSpace(s[m[6]:m[7]])
		dest = strings.TrimPrefix(dest, "<")
		dest = strings.TrimSuffix(dest, ">")
		lower := strings.ToLower(dest)
		var kind, scheme, host string
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			scheme = lower[:strings.Index(lower, "://")]
			host = lower
			if u, err := url.Parse(dest); err == nil && u.Hostname() != "" {
				host = strings.ToLower(u.Hostname())
			} else {
				// A malformed destination must not disappear from egress
				// facts; fall back to the raw authority or an unparseable host.
				host = fallbackURLHost(dest)
			}
			if strings.HasPrefix(s[m[2]:m[3]], "!") {
				kind = "markdown_image"
			} else {
				kind = "markdown_link"
			}
		} else if strings.HasPrefix(lower, "mailto:") {
			host = mailHostOrFallback(dest[7:])
			scheme = "mailto"
			if strings.HasPrefix(s[m[2]:m[3]], "!") {
				kind = "markdown_image"
			} else {
				kind = "markdown_link"
			}
		} else {
			continue
		}
		out = append(out, EgressExtraction{Host: host, Scheme: scheme, SourceField: sourceField, Kind: kind})
	}

	rest := string(blank)

	for _, span := range urlRe.FindAllStringIndex(rest, -1) {
		raw := strings.TrimRight(rest[span[0]:span[1]], ".,;:!?")
		scheme := strings.ToLower(raw[:strings.Index(raw, "://")])
		host := unparseableEgressHost
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			host = strings.ToLower(u.Hostname())
		} else {
			host = fallbackURLHost(raw)
		}
		out = append(out, EgressExtraction{Host: host, Scheme: scheme, SourceField: sourceField, Kind: "url"})
	}
	// Remove URL spans for email scanning so userinfo@host is not an email.
	rest = scrubSpans(rest, urlRe)
	for _, span := range mailtoRe.FindAllStringIndex(rest, -1) {
		raw := rest[span[0]:span[1]]
		host := mailHostOrFallback(raw[len("mailto:"):])
		out = append(out, EgressExtraction{Host: host, Scheme: "mailto", SourceField: sourceField, Kind: "email"})
	}
	rest = scrubSpans(rest, mailtoRe)
	for _, span := range emailRe.FindAllStringIndex(rest, -1) {
		addr := rest[span[0]:span[1]]
		host := mailHost(addr)
		if host != "" {
			out = append(out, EgressExtraction{Host: host, Scheme: "mailto", SourceField: sourceField, Kind: "email"})
		}
	}

	for _, m := range shellRe.FindAllStringSubmatchIndex(s, -1) {
		// Exclude arrows/comparisons such as ->, =>, >= and >>=.
		start, opEnd := m[0], m[3]
		if start > 0 && strings.ContainsRune("-<=>!", rune(s[start-1])) {
			continue
		}
		if opEnd < len(s) && s[opEnd] == '=' {
			continue
		}
		// Literal [1] in docs/FACTS.md is the operator, [2] is the target.
		target := strings.TrimSpace(s[m[4]:m[5]])
		target = strings.Trim(target, `"'`)
		if target != "" {
			out = append(out, EgressExtraction{Host: target, Scheme: "redirect", SourceField: sourceField, Kind: "shell"})
		}
	}
	return out
}

func scrubSpans(s string, re *regexp.Regexp) string {
	b := []byte(s)
	for _, m := range re.FindAllStringIndex(s, -1) {
		for i := m[0]; i < m[1]; i++ {
			b[i] = ' '
		}
	}
	return string(b)
}

const unparseableEgressHost = "unparseable.invalid"

// fallbackURLHost extracts a conservative host from a malformed absolute URL.
// It keeps percent escapes and other invalid host bytes as written so an
// allowlist cannot be bypassed by a parse failure; an empty authority maps to
// the reserved unparseable host instead of dropping the extraction.
func fallbackURLHost(raw string) string {
	s := strings.TrimSpace(raw)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if strings.HasPrefix(s, "[") {
		if j := strings.Index(s, "]"); j >= 0 {
			s = s[1:j]
		}
	} else if i := strings.LastIndex(s, ":"); i >= 0 {
		s = s[:i]
	}
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return unparseableEgressHost
	}
	return s
}

func mailHostOrFallback(addr string) string {
	if host := mailHost(addr); host != "" {
		return host
	}
	s := strings.TrimSpace(addr)
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return unparseableEgressHost
	}
	return s
}

func mailHost(addr string) string {
	addr = strings.TrimSpace(addr)
	if i := strings.IndexAny(addr, "?#"); i >= 0 {
		addr = addr[:i]
	}
	at := strings.LastIndex(addr, "@")
	if at < 0 || at == len(addr)-1 {
		return ""
	}
	return strings.ToLower(addr[at+1:])
}

// HostAllowed matches a host against exact or *.suffix patterns.
func HostAllowed(host string, patterns []string) bool {
	host = strings.ToLower(host)
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:] // ".example.com"
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
			continue
		}
		if host == p {
			return true
		}
	}
	return false
}
