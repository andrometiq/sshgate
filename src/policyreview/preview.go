package policyreview

import (
	"errors"
	"fmt"
	"strings"

	"github.com/karthikeyan5/sshgate/src/redact"
)

// RedactString is the narrow redaction dependency accepted by LiteralPreview.
// Keeping it as input makes the review model independent of process globals and
// gives callers a deterministic failure seam.
type RedactString func(string, [32]byte, []redact.Rule) (string, bool)

// CheckDisplay refuses a change that adds a command whose hidden part could run
// (redact.ErrHiddenCode). A command without a preview says so and hides nothing
// unnoticed.
func CheckDisplay(changes ChangeSet, rules []redact.Rule) error {
	for i, entry := range changes.AddedEntries {
		if _, err := redact.RedactCommand(string(entry.Identity.Literal), [32]byte{}, rules); errors.Is(err, redact.ErrHiddenCode) {
			return fmt.Errorf("policy review: added command %d: %w", i+1, err)
		}
	}
	return nil
}

// LiteralPreview produces one escaped, bounded display preview. It omits the
// preview on redaction failure, panic, or when redaction changed byte
// cardinality and an exact original hidden-byte count cannot be proven.
func LiteralPreview(literal []byte, maxBytes int, salt [32]byte, rules []redact.Rule, redactString RedactString) (preview string, hidden int, wasRedacted bool, ok bool) {
	if len(literal) == 0 || len(rules) == 0 || maxBytes <= 0 || redactString == nil {
		return "", 0, false, false
	}
	original := string(literal)
	redacted, redactOK := safeRedactString(redactString, original, salt, rules)
	if !redactOK {
		return "", 0, false, false
	}
	if redacted != original {
		if _, exact := redact.ExactRedactedBytes(original, salt, rules, redacted); !exact {
			return "", 0, true, false
		}
		shown, err := redact.RedactCommand(original, salt, rules)
		escaped := EscapeBytes([]byte(shown.Redacted))
		if err != nil || shown.Redacted != original && len(escaped) > maxBytes {
			return "", 0, true, false
		}
		if shown.Redacted != original {
			return escaped, shown.HiddenBytes, true, true
		}
	}
	if escaped := EscapeBytes(literal); len(escaped) <= maxBytes {
		return escaped, 0, false, true
	}
	var builder strings.Builder
	consumed := 0
	for consumed < len(literal) {
		piece := EscapeBytes(literal[consumed : consumed+1])
		if builder.Len()+len(piece) > maxBytes {
			break
		}
		builder.WriteString(piece)
		consumed++
	}
	if consumed == 0 {
		return "", 0, false, false
	}
	return builder.String(), len(literal) - consumed, false, true
}

// EscapeBytes renders display bytes without control characters or ambiguous
// backslashes.
func EscapeBytes(raw []byte) string {
	var builder strings.Builder
	for _, character := range raw {
		switch {
		case character >= 0x20 && character <= 0x7e && character != '\\':
			builder.WriteByte(character)
		case character == '\\':
			builder.WriteString(`\\`)
		default:
			fmt.Fprintf(&builder, `\x%02x`, character)
		}
	}
	return builder.String()
}

func safeRedactString(redactString RedactString, value string, salt [32]byte, rules []redact.Rule) (redacted string, ok bool) {
	defer func() {
		if recover() != nil {
			redacted = ""
			ok = false
		}
	}()
	return redactString(value, salt, rules)
}
