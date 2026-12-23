package gate

import (
	"github.com/auditscan-sh/mcpproof/internal/evidence"
	"github.com/auditscan-sh/mcpproof/internal/transcript"
)

func (g *Gate) appendTranscript(r *evidence.Receipt, rec transcript.Record) error {
	if g.transcript == nil {
		return nil
	}
	rec.ReceiptID = r.ReceiptID
	rec.Seq = r.Seq
	rec.SessionID = r.SessionID
	return g.transcript.Append(rec)
}
