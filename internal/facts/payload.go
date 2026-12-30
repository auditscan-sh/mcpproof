package facts

import (
	"bytes"
	"encoding/json"
	"io"
)

// decodeJSONValue strictly decodes one JSON value with json.Number.
func decodeJSONValue(raw []byte) (any, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return v, true
}

func decodeObject(raw []byte) (map[string]json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

func decodeArray(raw []byte) ([]json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, false
	}
	var a []json.RawMessage
	if err := json.Unmarshal(trimmed, &a); err != nil {
		return nil, false
	}
	return a, true
}

func decodeString(raw []byte) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

// collectContentText extracts text from an MCP content block: a plain string,
// a text object with a "text" field, or an array of content blocks. Non-text
// fields (including resource blobs) are ignored per docs/FACTS.md section 5.
func collectContentText(raw json.RawMessage, fieldPath string, out *[]NamedString) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return
	}
	switch trimmed[0] {
	case '"':
		if s, ok := decodeString(trimmed); ok {
			*out = append(*out, NamedString{Path: fieldPath, Value: s})
		}
	case '{':
		m, ok := decodeObject(trimmed)
		if !ok {
			return
		}
		if t, ok := m["text"]; ok {
			if s, ok := decodeString(t); ok {
				*out = append(*out, NamedString{Path: fieldPath + ".text", Value: s})
			}
		}
	case '[':
		arr, ok := decodeArray(trimmed)
		if !ok {
			return
		}
		for i, item := range arr {
			collectContentText(item, fieldPath+"["+itoa(i)+"]", out)
		}
	}
}

// CollectPromptArguments returns strings in prompts/get params.arguments.
func CollectPromptArguments(params json.RawMessage) []NamedString {
	m, ok := decodeObject(params)
	if !ok {
		return nil
	}
	raw, ok := m["arguments"]
	if !ok {
		return nil
	}
	out, err := CollectArguments(raw)
	if err != nil {
		return nil
	}
	return out
}

// CollectPromptResult returns message text content from a prompts/get result.
func CollectPromptResult(result json.RawMessage) []NamedString {
	m, ok := decodeObject(result)
	if !ok {
		return nil
	}
	rawMessages, ok := m["messages"]
	if !ok {
		return nil
	}
	messages, ok := decodeArray(rawMessages)
	if !ok {
		return nil
	}
	var out []NamedString
	for i, rawMsg := range messages {
		msg, ok := decodeObject(rawMsg)
		if !ok {
			continue
		}
		content, ok := msg["content"]
		if !ok {
			continue
		}
		collectContentText(content, "messages["+itoa(i)+"].content", &out)
	}
	return out
}

// CollectResourceResult returns contents[].text from a resources/read result.
// Resource blob fields are not inspected.
func CollectResourceResult(result json.RawMessage) []NamedString {
	m, ok := decodeObject(result)
	if !ok {
		return nil
	}
	rawContents, ok := m["contents"]
	if !ok {
		return nil
	}
	contents, ok := decodeArray(rawContents)
	if !ok {
		return nil
	}
	var out []NamedString
	for i, rawItem := range contents {
		item, ok := decodeObject(rawItem)
		if !ok {
			continue
		}
		rawText, ok := item["text"]
		if !ok {
			continue
		}
		if s, ok := decodeString(rawText); ok {
			out = append(out, NamedString{Path: "contents[" + itoa(i) + "].text", Value: s})
		}
	}
	return out
}

// CollectSamplingRequest returns params.systemPrompt and message text content
// from a sampling/createMessage request.
func CollectSamplingRequest(params json.RawMessage) []NamedString {
	m, ok := decodeObject(params)
	if !ok {
		return nil
	}
	var out []NamedString
	if rawSystem, ok := m["systemPrompt"]; ok {
		if s, ok := decodeString(rawSystem); ok {
			out = append(out, NamedString{Path: "params.systemPrompt", Value: s})
		}
	}
	rawMessages, ok := m["messages"]
	if !ok {
		return out
	}
	messages, ok := decodeArray(rawMessages)
	if !ok {
		return out
	}
	for i, rawMsg := range messages {
		msg, ok := decodeObject(rawMsg)
		if !ok {
			continue
		}
		content, ok := msg["content"]
		if !ok {
			continue
		}
		collectContentText(content, "params.messages["+itoa(i)+"].content", &out)
	}
	return out
}

// CollectElicitationRequest returns params.message from an elicitation/create
// request.
func CollectElicitationRequest(params json.RawMessage) []NamedString {
	m, ok := decodeObject(params)
	if !ok {
		return nil
	}
	rawMessage, ok := m["message"]
	if !ok {
		return nil
	}
	s, ok := decodeString(rawMessage)
	if !ok {
		return nil
	}
	return []NamedString{{Path: "params.message", Value: s}}
}

// CollectClientResponse returns every string reachable in a client result
// response to a server-initiated sampling or elicitation request.
func CollectClientResponse(result json.RawMessage) []NamedString {
	v, ok := decodeJSONValue(result)
	if !ok {
		return nil
	}
	return CollectValue(v, "result")
}

// IsInputRequiredResult reports whether a result object is a 2026-07-28
// Multi Round-Trip Requests result (resultType == "input_required").
func IsInputRequiredResult(result json.RawMessage) bool {
	m, ok := decodeObject(result)
	if !ok {
		return false
	}
	raw, ok := m["resultType"]
	if !ok {
		return false
	}
	s, ok := decodeString(raw)
	return ok && s == "input_required"
}

// CollectInputRequiredResult returns every string reachable in
// result.inputRequests of an InputRequiredResult. requestState is an opaque
// blob and is not inspected.
func CollectInputRequiredResult(result json.RawMessage) []NamedString {
	m, ok := decodeObject(result)
	if !ok {
		return nil
	}
	raw, ok := m["inputRequests"]
	if !ok {
		return nil
	}
	v, ok := decodeJSONValue(raw)
	if !ok {
		return nil
	}
	return CollectValue(v, "result.inputRequests")
}

// CollectInputResponses returns strings in params.inputResponses of an MRTR
// retry request. The bool is false when params.inputResponses exists but is not
// valid JSON; callers fail closed in enforce mode.
func CollectInputResponses(params json.RawMessage) ([]NamedString, bool) {
	m, ok := decodeObject(params)
	if !ok {
		return nil, len(params) == 0
	}
	raw, ok := m["inputResponses"]
	if !ok {
		return nil, true
	}
	v, ok := decodeJSONValue(raw)
	if !ok {
		return nil, false
	}
	return CollectValue(v, "inputResponses"), true
}

// HasInputResponses reports whether params carries an inputResponses member.
func HasInputResponses(params json.RawMessage) bool {
	m, ok := decodeObject(params)
	if !ok {
		return false
	}
	_, ok = m["inputResponses"]
	return ok
}
