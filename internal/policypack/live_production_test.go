package policypack

import (
	"context"
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"
)

// helloSkillArchiveBase64 is the tiny public benign skill archive from the
// AuditScan live smoke test. It contains only SKILL.md metadata and is not a
// secret.
const helloSkillArchiveBase64 = "UEsDBBQAAAAIANuqmV1vVQEmPQAAADwAAAAIAAAAU0tJTEwubWQFwcENgDAIBdA7U7DAJ/Xau4M0hrREhKQY5/c9ABTj0c5L3RN1mzt9ussyOh/SpBEAOq+VWjx4btXXYgr9UEsBAhQAFAAAAAgA26qZXW9VASY9AAAAPAAAAAgAAAAAAAAAAAAAAIABAAAAAFNLSUxMLm1kUEsFBgAAAAABAAEANgAAAGMAAAAAAA=="

// TestLiveAuditScanProduction is an opt-in production conformance check. It
// is skipped unless AUDITSCAN_LIVE_TEST=1 and uses the caller's
// AUDITSCAN_INSPECT_URL / AUDITSCAN_INSPECT_KEY environment variables (the key
// is never logged or stored).
func TestLiveAuditScanProduction(t *testing.T) {
	if strings.TrimSpace(os.Getenv("AUDITSCAN_LIVE_TEST")) != "1" {
		t.Skip("set AUDITSCAN_LIVE_TEST=1 to run the opt-in production check")
	}
	url := strings.TrimSpace(os.Getenv("AUDITSCAN_INSPECT_URL"))
	if url == "" {
		url = "https://app.auditscan.sh/v1"
	}
	client, err := NewClient(url, WithNow(time.Now), WithPollInterval(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	keys, err := client.FetchKeys(ctx)
	if err != nil {
		t.Fatalf("production FetchKeys: %v", err)
	}
	if keys.Len() < 2 {
		t.Fatalf("production keys = %d, want current + previous", keys.Len())
	}
	archive, err := base64.StdEncoding.DecodeString(helloSkillArchiveBase64)
	if err != nil {
		t.Fatal(err)
	}
	report, err := client.InspectArchive(ctx, InspectArchiveInfo{
		Kind: "skill", Name: "hello-skill", Filename: "hello-skill.zip", Archive: archive,
	})
	if err != nil {
		t.Fatalf("production InspectArchive: %v", err)
	}
	if report.Risk != "low" || report.Target.EffectiveDigest() == "" || !report.liveSigned() {
		t.Fatalf("production report = risk %q target %+v sig %+v", report.Risk, report.Target, report.SignatureCanonicalization)
	}
	byDigest, err := client.FetchReportByDigest(ctx, report.Target.EffectiveDigest())
	if err != nil {
		t.Fatalf("production FetchReportByDigest: %v", err)
	}
	if byDigest.ReportID != report.ReportID {
		t.Fatalf("digest lookup returned report %q, want %q", byDigest.ReportID, report.ReportID)
	}
	pack, err := client.FetchPolicyPack(ctx, KindSkillPolicy, report.Target.EffectiveDigest())
	if err != nil {
		t.Fatalf("production FetchPolicyPack: %v", err)
	}
	exact, err := client.FetchPolicyPackExact(ctx, pack.PackID, pack.Version)
	if err != nil {
		t.Fatalf("production FetchPolicyPackExact: %v", err)
	}
	if exact.PackID != pack.PackID || exact.Version != pack.Version {
		t.Fatalf("exact pack = %s %s, want %s %s", exact.PackID, exact.Version, pack.PackID, pack.Version)
	}
}
