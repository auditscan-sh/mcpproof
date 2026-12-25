package main

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"strings"

	"github.com/auditscan-sh/mcpproof/internal/httpwrap"
)

func runGateHTTP(opts wrapOptions, stdout, stderr io.Writer) int {
	rawURL := strings.TrimSpace(opts.upstreamURL)
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		fmt.Fprintf(stderr, "mcpproof: wrap: invalid --upstream URL %q (want http:// or https://)\n", opts.upstreamURL)
		return exitUsage
	}
	rt, code := buildGateRuntime(opts, stderr)
	if code != exitSuccess {
		return code
	}
	defer rt.Close()
	httpToken := strings.TrimSpace(opts.httpToken)
	if httpToken == "" {
		httpToken = strings.TrimSpace(os.Getenv("MCPPROOF_HTTP_TOKEN"))
	}
	srv, err := httpwrap.New(httpwrap.Config{
		Gate:             rt.gate,
		Upstream:         u,
		ListenAddr:       opts.httpListen,
		MaxMessageBytes:  opts.maxBytes,
		Logger:           rt.errOut,
		AllowNonLoopback: opts.httpAllowRemote,
		Token:            httpToken,
		GateFactory:      rt.gate.Fork,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: %v\n", err)
		return exitFailure
	}
	ln, err := srv.Listen()
	if err != nil {
		fmt.Fprintf(stderr, "mcpproof: wrap: listen: %v\n", err)
		return exitFailure
	}
	fmt.Fprintf(stderr, "mcpproof: mode=%s server=%s state=%s http=http://%s/mcp upstream=%s\n",
		rt.mode, rt.serverID, opts.stateDir, ln.Addr(), u.String())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := srv.Serve(ctx, ln); err != nil {
		fmt.Fprintf(stderr, "mcpproof: http: %v\n", err)
		return exitFailure
	}
	return exitSuccess
}
