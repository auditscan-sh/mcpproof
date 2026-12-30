package protocol

import (
	"encoding/json"
	"fmt"
	"os"
)

// Transcript is a recorded series of JSON-RPC exchanges for one MCP revision.
// Client and Server hold single-line JSON text; Server is empty when the
// client exchange is a notification and no response is expected.
type Transcript struct {
	Revision  string     `json:"revision"`
	Exchanges []Exchange `json:"exchanges"`
}

// Exchange is one client message and the server message, if any, it produced.
type Exchange struct {
	Note   string `json:"note"`
	Client string `json:"client"`
	Server string `json:"server"`
}

// LoadTranscript reads and validates the envelope of a transcript file. It
// does not parse the individual JSON-RPC lines; callers do that with
// wire.Parse so malformed exchanges can be reported in context.
func LoadTranscript(path string) (*Transcript, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("protocol: read transcript: %w", err)
	}
	var t Transcript
	if err := json.Unmarshal(data, &t); err != nil {
		return nil, fmt.Errorf("protocol: parse transcript %s: %w", path, err)
	}
	if !IsSupported(t.Revision) {
		return nil, fmt.Errorf("protocol: transcript %s has unsupported revision %q", path, t.Revision)
	}
	if len(t.Exchanges) == 0 {
		return nil, fmt.Errorf("protocol: transcript %s has no exchanges", path)
	}
	return &t, nil
}
