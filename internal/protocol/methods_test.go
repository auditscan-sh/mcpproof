package protocol

import (
	"sort"
	"testing"
)

func TestLookupCoversRegistry(t *testing.T) {
	want := []Method{
		// Client-to-server requests.
		{Name: "initialize", Direction: ClientToServer, Kind: Request},
		{Name: "server/discover", Direction: ClientToServer, Kind: Request},
		{Name: "subscriptions/listen", Direction: ClientToServer, Kind: Request},
		{Name: "ping", Direction: ClientToServer, Kind: Request},
		{Name: "tools/list", Direction: ClientToServer, Kind: Request},
		{Name: "tools/call", Direction: ClientToServer, Kind: Request},
		{Name: "resources/list", Direction: ClientToServer, Kind: Request},
		{Name: "resources/templates/list", Direction: ClientToServer, Kind: Request},
		{Name: "resources/read", Direction: ClientToServer, Kind: Request},
		{Name: "resources/subscribe", Direction: ClientToServer, Kind: Request},
		{Name: "resources/unsubscribe", Direction: ClientToServer, Kind: Request},
		{Name: "prompts/list", Direction: ClientToServer, Kind: Request},
		{Name: "prompts/get", Direction: ClientToServer, Kind: Request},
		{Name: "completion/complete", Direction: ClientToServer, Kind: Request},
		{Name: "logging/setLevel", Direction: ClientToServer, Kind: Request},

		// Client-to-server notifications.
		{Name: "notifications/initialized", Direction: ClientToServer, Kind: Notification},
		{Name: "notifications/cancelled", Direction: ClientToServer, Kind: Notification},
		{Name: "notifications/progress", Direction: ClientToServer, Kind: Notification},
		{Name: "notifications/message", Direction: ClientToServer, Kind: Notification},
		{Name: "notifications/resources/updated", Direction: ClientToServer, Kind: Notification},
		{Name: "notifications/resources/list_changed", Direction: ClientToServer, Kind: Notification},
		{Name: "notifications/tools/list_changed", Direction: ClientToServer, Kind: Notification},
		{Name: "notifications/prompts/list_changed", Direction: ClientToServer, Kind: Notification},
		{Name: "notifications/roots/list_changed", Direction: ClientToServer, Kind: Notification},

		// Server-to-client requests.
		{Name: "sampling/createMessage", Direction: ServerToClient, Kind: Request},
		{Name: "roots/list", Direction: ServerToClient, Kind: Request},
		{Name: "elicitation/create", Direction: ServerToClient, Kind: Request},
	}

	for _, w := range want {
		got, ok := Lookup(w.Name)
		if !ok {
			t.Errorf("Lookup(%q) not found; want %+v", w.Name, w)
			continue
		}
		if got != w {
			t.Errorf("Lookup(%q) = %+v, want %+v", w.Name, got, w)
		}
	}

	got := Methods()
	if len(got) != len(want) {
		t.Fatalf("Methods() returned %d entries, want %d", len(got), len(want))
	}
	wantSorted := append([]Method(nil), want...)
	sort.Slice(wantSorted, func(i, j int) bool { return wantSorted[i].Name < wantSorted[j].Name })
	for i := range wantSorted {
		if got[i] != wantSorted[i] {
			t.Errorf("Methods()[%d] = %+v, want %+v", i, got[i], wantSorted[i])
		}
	}
}

func TestLookupUnknown(t *testing.T) {
	for _, name := range []string{
		"",
		" ",
		"Ping",
		"ping ",
		" ping",
		"tools/call/extra",
		"notifications/unknown",
		"notifications/elicitation/complete",
		"sampling/create_message",
		"roots/list_changed",
		"no/such/method",
	} {
		got, ok := Lookup(name)
		if ok {
			t.Errorf("Lookup(%q) = %+v, true; want not found", name, got)
		}
		if got != (Method{}) {
			t.Errorf("Lookup(%q) returned %+v with ok=false, want zero Method", name, got)
		}
	}
}

func TestMethodsSortedAndDefensiveCopy(t *testing.T) {
	got := Methods()
	if len(got) == 0 {
		t.Fatal("Methods() is empty")
	}
	if !sort.SliceIsSorted(got, func(i, j int) bool { return got[i].Name < got[j].Name }) {
		t.Fatalf("Methods() is not sorted by name: %v", got)
	}

	seen := make(map[string]bool, len(got))
	for _, m := range got {
		if m.Name == "" {
			t.Errorf("registry contains an entry with an empty name: %+v", m)
		}
		if seen[m.Name] {
			t.Errorf("registry contains duplicate method %q", m.Name)
		}
		seen[m.Name] = true

		switch m.Direction {
		case ClientToServer, ServerToClient:
		default:
			t.Errorf("method %q has invalid direction %q", m.Name, m.Direction)
		}
		switch m.Kind {
		case Request, Notification:
		default:
			t.Errorf("method %q has invalid kind %q", m.Name, m.Kind)
		}
		if looked, ok := Lookup(m.Name); !ok || looked != m {
			t.Errorf("Lookup(%q) = (%+v, %v), disagreeing with Methods() entry %+v", m.Name, looked, ok, m)
		}
	}

	// Mutating the returned slice must not affect later calls.
	originalFirst := got[0]
	got[0] = Method{Name: "mutated", Direction: ServerToClient, Kind: Notification}
	again := Methods()
	if len(again) != len(got) {
		t.Fatalf("Methods() length changed from %d to %d", len(got), len(again))
	}
	if again[0] != originalFirst {
		t.Fatalf("Methods()[0] = %+v after mutating a previous result, want %+v", again[0], originalFirst)
	}
	if _, ok := Lookup("mutated"); ok {
		t.Fatal("mutating the Methods() result changed the registry")
	}
}
