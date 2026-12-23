package facts

import (
	"encoding/json"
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
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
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
	switch x := v.(type) {
	case string:
		*out = append(*out, NamedString{Path: path, Value: x})
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			walkStrings(x[k], path+"."+k, out)
		}
	case []any:
		for i, item := range x {
			walkStrings(item, path+"["+itoa(i)+"]", out)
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
	shellRe    = regexp.MustCompile(`(?:^|[\s])(>>?)[ \t]*("[^"]*"|'[^']*'|[^\s;|&<>]+)`)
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
			u, err := url.Parse(dest)
			if err != nil {
				continue
			}
			host = strings.ToLower(u.Hostname())
			if host == "" {
				continue
			}
			scheme = strings.ToLower(u.Scheme)
			if strings.HasPrefix(s[m[2]:m[3]], "!") {
				kind = "markdown_image"
			} else {
				kind = "markdown_link"
			}
		} else if strings.HasPrefix(lower, "mailto:") {
			host = mailHost(dest[7:])
			if host == "" {
				continue
			}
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
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if host == "" {
			continue
		}
		out = append(out, EgressExtraction{Host: host, Scheme: strings.ToLower(u.Scheme), SourceField: sourceField, Kind: "url"})
	}
	// Remove URL spans for email scanning so userinfo@host is not an email.
	rest = scrubSpans(rest, urlRe)
	for _, span := range mailtoRe.FindAllStringIndex(rest, -1) {
		raw := rest[span[0]:span[1]]
		host := mailHost(raw[len("mailto:"):])
		if host != "" {
			out = append(out, EgressExtraction{Host: host, Scheme: "mailto", SourceField: sourceField, Kind: "email"})
		}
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
