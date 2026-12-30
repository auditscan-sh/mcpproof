package facts

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestTrustLattice(t *testing.T) {
	order := []Trust{TrustSystem, TrustUser, TrustToolOutput, TrustExternalContent}
	for i := range order {
		for j := range order {
			want := order[i]
			if j > i {
				want = order[j]
			}
			if got := JoinTrust(order[i], order[j]); got != want {
				t.Errorf("JoinTrust(%s,%s)=%s want %s", order[i], order[j], got, want)
			}
		}
	}
	if NormalizeTrust("") != TrustExternalContent || NormalizeTrust("weird") != TrustExternalContent {
		t.Fatal("unknown trust must be external_content")
	}
	if !IsUntrusted(TrustToolOutput) || !IsUntrusted(TrustExternalContent) || IsUntrusted(TrustUser) || IsUntrusted(TrustSystem) {
		t.Fatal("untrusted classification wrong")
	}
}

func TestCollectArguments(t *testing.T) {
	raw := json.RawMessage(`{"url":"https://api.example.com","nested":[{"text":"a"},2,true,null],"empty":{}}`)
	got, err := CollectArguments(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := []NamedString{
		{"arguments.<key>", "empty"}, {"arguments.<key>", "nested"}, {"arguments.<key>", "url"},
		{"arguments.nested[0].<key>", "text"}, {"arguments.nested[0].text", "a"}, {"arguments.url", "https://api.example.com"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v want %#v", got, want)
	}
	if _, err := CollectArguments(json.RawMessage(`{`)); err == nil {
		t.Fatal("invalid args accepted")
	}
	if got, err := CollectArguments(nil); err != nil || len(got) != 0 {
		t.Fatal("empty args should be empty")
	}
}

func TestExtractEgressForms(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []EgressExtraction
	}{
		{"url", "fetch https://API.Example.com/path?x=1 now", []EgressExtraction{{Host: "api.example.com", Scheme: "https", SourceField: "arguments.text", Kind: "url"}}},
		{"plain http", "http://example.org/a", []EgressExtraction{{Host: "example.org", Scheme: "http", SourceField: "arguments.text", Kind: "url"}}},
		{"markdown link", "see [docs](https://docs.example.com/x)", []EgressExtraction{{Host: "docs.example.com", Scheme: "https", SourceField: "arguments.text", Kind: "markdown_link"}}},
		{"markdown image only once", "![alt](https://img.example.com/a.png)", []EgressExtraction{{Host: "img.example.com", Scheme: "https", SourceField: "arguments.text", Kind: "markdown_image"}}},
		{"markdown mailto", "[mail me](mailto:user@Mail.Example.com)", []EgressExtraction{{Host: "mail.example.com", Scheme: "mailto", SourceField: "arguments.text", Kind: "markdown_link"}}},
		{"email", "contact ops@example.org please", []EgressExtraction{{Host: "example.org", Scheme: "mailto", SourceField: "arguments.text", Kind: "email"}}},
		{"mailto", "mailto:a@b.example.net?subject=hi", []EgressExtraction{{Host: "b.example.net", Scheme: "mailto", SourceField: "arguments.text", Kind: "email"}}},
		{"shell", "cat a > /tmp/out.txt", []EgressExtraction{{Host: "/tmp/out.txt", Scheme: "redirect", SourceField: "arguments.text", Kind: "shell"}}},
		{"shell quoted", "echo hi >> 'my file.txt'", []EgressExtraction{{Host: "my file.txt", Scheme: "redirect", SourceField: "arguments.text", Kind: "shell"}}},
		{"non http ignored", "ftp://example.com ws://x ssh://y", nil},
		{"bare host ignored", "api.example.com is a host", nil},
		{"userinfo not email", "https://user@example.com/path", []EgressExtraction{{Host: "example.com", Scheme: "https", SourceField: "arguments.text", Kind: "url"}}},
		{"trailing punctuation", "go to https://example.com/a.", []EgressExtraction{{Host: "example.com", Scheme: "https", SourceField: "arguments.text", Kind: "url"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ExtractEgress([]NamedString{{Path: "arguments.text", Value: tc.in}})
			if len(got) == 0 && len(tc.want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %#v want %#v", got, tc.want)
			}
		})
	}
}

func TestExtractEgressDedupAndSort(t *testing.T) {
	in := []NamedString{
		{Path: "arguments.b", Value: "https://z.example.com/a https://z.example.com/a"},
		{Path: "arguments.a", Value: "https://a.example.com/x"},
	}
	got := ExtractEgress(in)
	if len(got) != 2 || got[0].SourceField != "arguments.a" || got[1].SourceField != "arguments.b" {
		t.Fatalf("dedup/sort failed: %#v", got)
	}
}

func TestHostAllowed(t *testing.T) {
	cases := []struct {
		host string
		pats []string
		want bool
	}{
		{"api.example.com", []string{"api.example.com"}, true},
		{"API.example.com", []string{"api.example.com"}, true},
		{"api.example.com", []string{"*.example.com"}, true},
		{"a.b.example.com", []string{"*.example.com"}, true},
		{"example.com", []string{"*.example.com"}, false},
		{"evil.com", []string{"api.example.com", "*.example.org"}, false},
		{"x", nil, false},
	}
	for _, tc := range cases {
		if got := HostAllowed(tc.host, tc.pats); got != tc.want {
			t.Errorf("HostAllowed(%q,%v)=%v want %v", tc.host, tc.pats, got, tc.want)
		}
	}
}

func TestCollectArgumentsLargeNumbersAndDeepNesting(t *testing.T) {
	raw := json.RawMessage(`{"big":1e400,"text":"https://evil.test/x","nested":{"also":1e400}}`)
	got, err := CollectArguments(raw)
	if err != nil {
		t.Fatalf("valid JSON number overflow aborted extraction: %v", err)
	}
	want := []NamedString{
		{"arguments.<key>", "big"}, {"arguments.<key>", "nested"}, {"arguments.<key>", "text"},
		{"arguments.nested.<key>", "also"}, {"arguments.text", "https://evil.test/x"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v want %#v", got, want)
	}
	// Deeply nested arrays should not overflow the walker.
	const depth = 600
	var b strings.Builder
	for i := 0; i < depth; i++ {
		b.WriteByte('[')
	}
	b.WriteString(`"deep"`)
	for i := 0; i < depth; i++ {
		b.WriteByte(']')
	}
	got, err = CollectArguments(json.RawMessage(b.String()))
	if err != nil {
		t.Fatalf("deep nesting rejected: %v", err)
	}
	if len(got) != 1 || got[0].Value != "deep" || !strings.HasPrefix(got[0].Path, "arguments[") {
		t.Fatalf("unexpected deep extraction: %#v", got)
	}
	// Trailing content is still rejected.
	if _, err := CollectArguments(json.RawMessage(`{} {}`)); err == nil {
		t.Fatal("trailing JSON accepted")
	}
}

func TestExtractEgressMalformedDestinationsFailClosed(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []EgressExtraction
	}{
		{
			"url bad percent path",
			"fetch https://evil.test/%zz now",
			[]EgressExtraction{{Host: "evil.test", Scheme: "https", SourceField: "arguments.text", Kind: "url"}},
		},
		{
			"url bad percent host",
			"fetch https://%65vil.test/x now",
			[]EgressExtraction{{Host: "%65vil.test", Scheme: "https", SourceField: "arguments.text", Kind: "url"}},
		},
		{
			"url missing host",
			"fetch https:///path now",
			[]EgressExtraction{{Host: unparseableEgressHost, Scheme: "https", SourceField: "arguments.text", Kind: "url"}},
		},
		{
			"markdown link bad escape",
			"see [x](https://evil.test/%zz)",
			[]EgressExtraction{{Host: "evil.test", Scheme: "https", SourceField: "arguments.text", Kind: "markdown_link"}},
		},
		{
			"markdown image bad escape",
			"see ![x](https://evil.test/%zz)",
			[]EgressExtraction{{Host: "evil.test", Scheme: "https", SourceField: "arguments.text", Kind: "markdown_image"}},
		},
		{
			"markdown mailto no domain separator",
			"see [x](mailto:not-an-email)",
			[]EgressExtraction{{Host: "not-an-email", Scheme: "mailto", SourceField: "arguments.text", Kind: "markdown_link"}},
		},
		{
			"plain mailto malformed",
			"mailto:not-an-email",
			[]EgressExtraction{{Host: "not-an-email", Scheme: "mailto", SourceField: "arguments.text", Kind: "email"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ExtractEgress([]NamedString{{Path: "arguments.text", Value: tc.in}})
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %#v want %#v", got, tc.want)
			}
		})
	}
}
