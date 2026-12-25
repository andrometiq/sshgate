package classify

import (
	"fmt"
)

// Reason names the FIRST write-causing trigger for a KindWrite result. The
// zero value accompanies KindRead / KindUnknown. It carries no secret beyond
// the command text the agent already submitted — it is a friendlier-denial
// aid, NOT a security boundary.
type Reason struct {
	// Trigger is the class of the first write cause:
	// "substitution" | "redirect" | "syntax" | "sudo" | "env-var" |
	// "unknown-head" | "expansion" | "rule".
	Trigger string
	// Segment is the 1-based offending segment index; 0 for whole-command
	// triggers (substitution / redirect / syntax).
	Segment int
	// SegText is the offending segment text (trimmed); "" for whole-command
	// triggers.
	SegText string
	// Head is the offending head / env key / shell syntax / argument; "" otherwise.
	Head string
}

// String renders a one-line, agent-facing reason. For whole-command triggers
// (Segment==0) the `segment N` prefix is omitted.
func (r Reason) String() string {
	switch r.Trigger {
	case "substitution":
		return "command/process substitution ($(...) or backticks) is opaque and always needs approval"
	case "redirect":
		if r.Head == "<" {
			return "the file behind `<` must be a plain path: no variable but $HOME and the like, no pattern, no network path"
		}
		return "writes to a file (redirect >). If you meant a read, drop the redirect or send it to /dev/null / a pipe"
	case "syntax":
		if r.Head == "\\" {
			return "a backslash right behind a letter or sign that is not ASCII always needs approval, even in quotes; put something between them"
		}
		return fmt.Sprintf("the shell syntax `%s` is not read here and always needs approval; quote it if it is plain text, or write the command without it", r.Head)
	case "sudo":
		return "sudo always requires approval"
	case "env-var":
		return fmt.Sprintf("%senv prefix `%s` can smuggle execution", r.segPrefix(), r.Head)
	case "expansion":
		return fmt.Sprintf("%sthe shell builds other text out of `%s`, so the argument cannot be checked; write it out in full or quote it (for files, ./* instead of *)", r.segPrefix(), r.Head)
	case "unknown-head":
		return fmt.Sprintf("%s`%s` is not a recognized read utility", r.segPrefix(), r.Head)
	case "rule":
		return fmt.Sprintf("%sthe `%s` form is a write (a write flag/subcommand, not a recognized read)", r.segPrefix(), r.Head)
	default:
		return ""
	}
}

// segPrefix renders the “segment N `<seg>`: “ prefix for per-segment
// triggers, or "" for a whole-command trigger.
func (r Reason) segPrefix() string {
	if r.Segment == 0 {
		return ""
	}
	return fmt.Sprintf("segment %d `%s`: ", r.Segment, r.SegText)
}

// Explain returns the same Kind as Classify PLUS the first write reason. It is
// one walk: Classify is Explain without the reason, so the gate's decision and
// the reason shown to the agent cannot drift apart (pinned by
// TestExplain_MatchesClassify all the same).
func Explain(cmd string) (Kind, Reason) {
	if !hasPrintable(cmd) {
		return KindUnknown, Reason{}
	}
	segs, bad := parseShell(cmd)
	if bad.Trigger != "" {
		return KindWrite, bad
	}
	kind := KindUnknown
	for idx, seg := range segs {
		switch k, why := classifySegment(seg.words, len(segs) == 1); k {
		case KindWrite:
			why.Segment = idx + 1
			why.SegText = seg.text
			return KindWrite, why
		case KindRead:
			kind = KindRead
		}
	}
	return kind, Reason{}
}
