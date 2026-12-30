package protocol

import "sort"

// Direction says which peer sends a method.
type Direction string

const (
	ClientToServer Direction = "client_to_server"
	ServerToClient Direction = "server_to_client"
)

// MethodKind separates requests, which expect a response, from notifications,
// which do not.
type MethodKind string

const (
	Request      MethodKind = "request"
	Notification MethodKind = "notification"
)

// Method describes one entry in the MCP method registry.
type Method struct {
	Name      string
	Direction Direction
	Kind      MethodKind
}

// registry is the v1 surface: the methods a relay is expected to recognise
// when labelling traffic. Notifications are grouped by their usual sender;
// progress, cancellation, and log messages are treated as client-originated
// even though the specification also allows servers to send them.
var registry = map[string]Method{
	// Client-to-server requests.
	"initialize":               {Name: "initialize", Direction: ClientToServer, Kind: Request},
	"server/discover":          {Name: "server/discover", Direction: ClientToServer, Kind: Request},
	"subscriptions/listen":     {Name: "subscriptions/listen", Direction: ClientToServer, Kind: Request},
	"ping":                     {Name: "ping", Direction: ClientToServer, Kind: Request},
	"tools/list":               {Name: "tools/list", Direction: ClientToServer, Kind: Request},
	"tools/call":               {Name: "tools/call", Direction: ClientToServer, Kind: Request},
	"resources/list":           {Name: "resources/list", Direction: ClientToServer, Kind: Request},
	"resources/templates/list": {Name: "resources/templates/list", Direction: ClientToServer, Kind: Request},
	"resources/read":           {Name: "resources/read", Direction: ClientToServer, Kind: Request},
	"resources/subscribe":      {Name: "resources/subscribe", Direction: ClientToServer, Kind: Request},
	"resources/unsubscribe":    {Name: "resources/unsubscribe", Direction: ClientToServer, Kind: Request},
	"prompts/list":             {Name: "prompts/list", Direction: ClientToServer, Kind: Request},
	"prompts/get":              {Name: "prompts/get", Direction: ClientToServer, Kind: Request},
	"completion/complete":      {Name: "completion/complete", Direction: ClientToServer, Kind: Request},
	"logging/setLevel":         {Name: "logging/setLevel", Direction: ClientToServer, Kind: Request},

	// Client-to-server notifications.
	"notifications/initialized":            {Name: "notifications/initialized", Direction: ClientToServer, Kind: Notification},
	"notifications/cancelled":              {Name: "notifications/cancelled", Direction: ClientToServer, Kind: Notification},
	"notifications/progress":               {Name: "notifications/progress", Direction: ClientToServer, Kind: Notification},
	"notifications/message":                {Name: "notifications/message", Direction: ClientToServer, Kind: Notification},
	"notifications/resources/updated":      {Name: "notifications/resources/updated", Direction: ClientToServer, Kind: Notification},
	"notifications/resources/list_changed": {Name: "notifications/resources/list_changed", Direction: ClientToServer, Kind: Notification},
	"notifications/tools/list_changed":     {Name: "notifications/tools/list_changed", Direction: ClientToServer, Kind: Notification},
	"notifications/prompts/list_changed":   {Name: "notifications/prompts/list_changed", Direction: ClientToServer, Kind: Notification},
	"notifications/roots/list_changed":     {Name: "notifications/roots/list_changed", Direction: ClientToServer, Kind: Notification},

	// Server-to-client requests.
	"sampling/createMessage": {Name: "sampling/createMessage", Direction: ServerToClient, Kind: Request},
	"roots/list":             {Name: "roots/list", Direction: ServerToClient, Kind: Request},
	"elicitation/create":     {Name: "elicitation/create", Direction: ServerToClient, Kind: Request},
}

// Lookup finds a method by its exact JSON-RPC method name.
func Lookup(name string) (Method, bool) {
	m, ok := registry[name]
	return m, ok
}

// Methods returns every registered method sorted by name. The result is a
// fresh slice so callers cannot alter the registry.
func Methods() []Method {
	out := make([]Method, 0, len(registry))
	for _, m := range registry {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
