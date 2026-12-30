package lock

import "strings"

// Severity is the review priority of a drift finding, ordered from the most
// urgent band to the least.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// ClassifiedDrift is a Drift with a severity band and a short summary meant
// for direct display.
type ClassifiedDrift struct {
	Drift
	Severity Severity `json:"severity"`
	Summary  string   `json:"summary,omitempty"`
}

// Classify annotates each drift between before and after, preserving the order
// of Diff. Annotation drift is critical only when one of the four behavior
// hints changed, including a hint appearing or disappearing. A cosmetic
// annotation edit is medium: it moves the annotations hash but not the
// behavior the server declares.
func Classify(before, after Snapshot) []ClassifiedDrift {
	drifts := Diff(before, after)
	if len(drifts) == 0 {
		return nil
	}
	out := make([]ClassifiedDrift, 0, len(drifts))
	for _, drift := range drifts {
		out = append(out, classifyDrift(before, after, drift))
	}
	return out
}

func classifyDrift(before, after Snapshot, drift Drift) ClassifiedDrift {
	out := ClassifiedDrift{Drift: drift}
	switch drift.Kind {
	case DriftServerIdentity:
		out.Severity = SeverityCritical
		out.Summary = drift.Detail
		if out.Summary == "" {
			out.Summary = "server identity changed"
		}
	case DriftDescription:
		out.Severity = SeverityHigh
		out.Summary = "description changed"
	case DriftInputSchema:
		out.Severity = SeverityHigh
		out.Summary = "input schema changed"
	case DriftOutputSchema:
		out.Severity = SeverityHigh
		out.Summary = "output schema changed"
	case DriftAnnotations:
		if changed := changedAnnotationHints(before.Tools[drift.Tool], after.Tools[drift.Tool]); len(changed) > 0 {
			out.Severity = SeverityCritical
			out.Summary = "annotation hint changed: " + strings.Join(changed, ", ")
		} else {
			out.Severity = SeverityMedium
			out.Summary = "annotations changed"
		}
	case DriftToolAdded:
		out.Severity = SeverityHigh
		out.Summary = "new tool"
	case DriftToolRemoved:
		out.Severity = SeverityMedium
		out.Summary = "tool removed"
	case DriftToolMetadata:
		out.Severity = SeverityLow
		out.Summary = "tool metadata changed"
	}
	return out
}

type hintSet struct {
	readOnly    *bool
	destructive *bool
	idempotent  *bool
	openWorld   *bool
}

func hintsOf(observed *AnnotationsObserved) hintSet {
	if observed == nil {
		return hintSet{}
	}
	return hintSet{
		readOnly:    observed.ReadOnlyHint,
		destructive: observed.DestructiveHint,
		idempotent:  observed.IdempotentHint,
		openWorld:   observed.OpenWorldHint,
	}
}

func changedAnnotationHints(before, after ToolHashes) []string {
	was, now := hintsOf(before.AnnotationsObserved), hintsOf(after.AnnotationsObserved)
	hints := []struct {
		name     string
		was, now *bool
	}{
		{"readOnlyHint", was.readOnly, now.readOnly},
		{"destructiveHint", was.destructive, now.destructive},
		{"idempotentHint", was.idempotent, now.idempotent},
		{"openWorldHint", was.openWorld, now.openWorld},
	}
	var changed []string
	for _, hint := range hints {
		if !sameHint(hint.was, hint.now) {
			changed = append(changed, hint.name)
		}
	}
	return changed
}

// sameHint keeps "not advertised" distinct from an explicit false; a server
// asserting a hint for the first time changes how the tool should be treated
// even when the previous effective value was false.
func sameHint(a, b *bool) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
