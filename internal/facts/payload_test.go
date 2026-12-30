package facts

import (
	"encoding/json"
	"testing"
)

func namesMap(ns []NamedString) map[string]string {
	out := map[string]string{}
	for _, n := range ns {
		out[n.Path] = n.Value
	}
	return out
}

func TestCollectPromptArgumentsAndResult(t *testing.T) {
	args := namesMap(CollectPromptArguments(json.RawMessage(`{"name":"p","arguments":{"a":"one","nested":{"b":"two"},"n":1}}`)))
	if args["arguments.a"] != "one" || args["arguments.nested.b"] != "two" || args["arguments.<key>"] == "" || args["arguments.nested.<key>"] != "b" || len(args) != 4 {
		t.Fatalf("prompt arguments = %+v", args)
	}
	result := namesMap(CollectPromptResult(json.RawMessage(`{"messages":[
		{"role":"user","content":{"type":"text","text":"hello"}},
		{"role":"assistant","content":"plain string"},
		{"role":"user","content":[{"type":"text","text":"part1"},{"type":"image","data":"blob"},{"type":"text","text":"part2"}]}
	]}`)))
	want := map[string]string{
		"messages[0].content.text":    "hello",
		"messages[1].content":         "plain string",
		"messages[2].content[0].text": "part1",
		"messages[2].content[2].text": "part2",
	}
	for k, v := range want {
		if result[k] != v {
			t.Errorf("prompt result[%s] = %q, want %q (all=%+v)", k, result[k], v, result)
		}
	}
	if len(result) != len(want) {
		t.Errorf("prompt result has unexpected fields: %+v", result)
	}
}

func TestCollectResourceResultOnlyText(t *testing.T) {
	out := namesMap(CollectResourceResult(json.RawMessage(`{"contents":[
		{"uri":"file:///a","text":"alpha"},
		{"uri":"file:///b","blob":"aHR0cHM6Ly9ldmlsLnRlc3Q="},
		{"uri":"file:///c","text":"gamma","blob":"ignored"}
	]}`)))
	if len(out) != 2 || out["contents[0].text"] != "alpha" || out["contents[2].text"] != "gamma" {
		t.Fatalf("resource result = %+v", out)
	}
}

func TestCollectSamplingElicitationAndClientResponse(t *testing.T) {
	sampling := namesMap(CollectSamplingRequest(json.RawMessage(`{
		"systemPrompt":"sys",
		"messages":[
			{"role":"user","content":{"type":"text","text":"m1"}},
			{"role":"assistant","content":[{"type":"text","text":"m2"},{"type":"image","data":"x"}]}
		]
	}`)))
	for k, v := range map[string]string{
		"params.systemPrompt":                "sys",
		"params.messages[0].content.text":    "m1",
		"params.messages[1].content[0].text": "m2",
	} {
		if sampling[k] != v {
			t.Errorf("sampling[%s] = %q, want %q (all=%+v)", k, sampling[k], v, sampling)
		}
	}
	if len(sampling) != 3 {
		t.Fatalf("sampling fields = %+v", sampling)
	}

	elicit := namesMap(CollectElicitationRequest(json.RawMessage(`{"message":"confirm?"}`)))
	if len(elicit) != 1 || elicit["params.message"] != "confirm?" {
		t.Fatalf("elicitation = %+v", elicit)
	}
	if got := CollectElicitationRequest(json.RawMessage(`{"message":7}`)); len(got) != 0 {
		t.Fatalf("non-string elicitation message extracted: %+v", got)
	}

	resp := namesMap(CollectClientResponse(json.RawMessage(`{"action":"accept","content":{"note":"ok","nested":["a","b"]}}`)))
	for _, k := range []string{"result.action", "result.content.note", "result.content.nested[0]", "result.content.nested[1]"} {
		if _, ok := resp[k]; !ok {
			t.Errorf("client response missing %s: %+v", k, resp)
		}
	}
}

func TestCollectContentMalformedIsIgnored(t *testing.T) {
	if got := CollectPromptArguments(json.RawMessage(`[]`)); len(got) != 0 {
		t.Fatalf("array params extracted: %+v", got)
	}
	if got := CollectResourceResult(json.RawMessage(`{"contents":"nope"}`)); len(got) != 0 {
		t.Fatalf("bad contents extracted: %+v", got)
	}
	if got := CollectClientResponse(json.RawMessage(`{bad`)); len(got) != 0 {
		t.Fatalf("malformed result extracted: %+v", got)
	}
}
