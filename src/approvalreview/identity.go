package approvalreview

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/xfer"
)

// Identity fields cannot be partially hidden without changing what is approved.
func (b *builder) identity(field, value string) string {
	result, ok := b.redact(value)
	if !ok || len(result.Spans) > 0 {
		b.fail(unrenderable(field, "identity cannot be displayed safely"))
		return ""
	}
	return neutralizeToken(value)
}

func (b *builder) fingerprint(field, value string) string {
	if value == "" {
		return ""
	}
	encoded, hasPrefix := strings.CutPrefix(value, "SHA256:")
	raw, err := base64.RawStdEncoding.Strict().DecodeString(encoded)
	if !hasPrefix || err != nil || len(raw) != sha256.Size || base64.RawStdEncoding.EncodeToString(raw) != encoded {
		b.fail(unrenderable(field, "invalid public-key fingerprint"))
		return ""
	}
	return value
}

// publicKeyText is the one form in which genkeys prints the key, so that a
// person can compare them.
func publicKeyText(line string, boxKey bool) (string, error) {
	if boxKey {
		key, err := xfer.ParseBoxPublicText(line)
		if err != nil {
			return "", err
		}
		return xfer.BoxPublicText(key), nil
	}
	key, err := xfer.ParseIDPublicText(line)
	if err != nil {
		return "", err
	}
	return xfer.IDPublicText(key), nil
}

// publicKey shows the parsed key whole; only its comment is redacted.
func (b *builder) publicKey(field, value string, boxKey bool) string {
	fields := strings.SplitN(value, " ", 3)
	if len(fields) < 2 {
		b.fail(unrenderable(field, "invalid public key"))
		return ""
	}
	shown, err := publicKeyText(fields[0]+" "+fields[1], boxKey)
	if err != nil {
		b.fail(unrenderable(field, "invalid transfer public key"))
		return ""
	}
	if len(fields) == 3 {
		shown += " comment="
		for _, segment := range b.display(field+".comment", fields[2], neutralizeToken).Segments {
			if segment.Hidden > 0 {
				shown += NeutralizeText(approvalplan.HiddenMarker(segment.Hidden, segment.RuleIDs))
			} else {
				shown += segment.Text
			}
		}
	}
	return shown
}

// host is an identity without "@". The review writes user@host, and an account
// name may hold an "@": with one in the host too, "root" on "corp@h" would read
// like "root@corp" on "h", while the signature names "root".
func (b *builder) host(field, value string) string {
	if strings.Contains(value, "@") {
		b.fail(unrenderable(field, `a host cannot hold an "@"`))
		return ""
	}
	return b.identity(field, value)
}
