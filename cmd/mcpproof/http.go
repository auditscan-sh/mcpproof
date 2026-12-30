package main

import (
	"context"
	"fmt"
	"io"
	neturl "net/url"
	"os"
	"os/signal"
	"strings"

	"github.com/auditscan-sh/mcpproof/internal/httpwrap"
)

func runGateHTTP(opts wrapOptions, stdout, stderr io.Writer) int {
	rawURL := strings.TrimSpace(opts.upstreamURL)
	u, err := neturl.Parse(rawURL)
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
	upstreamBearer := ""
	if envName := strings.TrimSpace(opts.upstreamBearerEnv); envName != "" {
		upstreamBearer = strings.TrimSpace(os.Getenv(envName))
		if upstreamBearer == "" {
			fmt.Fprintf(stderr, "mcpproof: wrap: --upstream-bearer-env %s is empty or unset\n", envName)
			return exitUsage
		}
	}
	srv, err := httpwrap.New(httpwrap.Config{
		Gate:                rt.gate,
		Upstream:            u,
		ListenAddr:          opts.httpListen,
		MaxMessageBytes:     opts.maxBytes,
		Logger:              rt.errOut,
		AllowNonLoopback:    opts.httpAllowRemote,
		Token:               httpToken,
		UpstreamBearerToken: upstreamBearer,
		GateFactory:         rt.gate.Fork,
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
	upstreamDisplay := *u
	if upstreamDisplay.User != nil {
		upstreamDisplay.User = neturl.User("REDACTED")
	}
	fmt.Fprintf(stderr, "mcpproof: mode=%s server=%s state=%s http=http://%s/mcp upstream=%s\n",
		rt.mode, rt.serverID, opts.stateDir, ln.Addr(), upstreamDisplay.String())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := srv.Serve(ctx, ln); err != nil {
		fmt.Fprintf(stderr, "mcpproof: http: %v\n", err)
		return exitFailure
	}
	return exitSuccess
}
