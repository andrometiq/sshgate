package classify

import (
	"testing"
)

// classifier_harden5_test.go covers the 2026-12 audit of the whole read
// allowlist. There is one table per CAUSE, not per command: every write row
// classified READ before the fix, and nearly all of them were run in a sandbox
// and did write a file or run a command there. The read rows are honest
// everyday reads that the fix must not refuse.

func checkKinds(t *testing.T, want Kind, cmds []string) {
	t.Helper()
	for _, cmd := range cmds {
		if got := Classify(cmd); got != want {
			t.Errorf("Classify(%q) = %v, want %v", cmd, got, want)
		}
	}
}

// curl and wget: every option has to be on the list of harmless ones.
func TestHarden5_Curl(t *testing.T) {
	checkKinds(t, KindWrite, []string{
		"curl -sSLo FILE http://a.example",
		"curl -LO http://a.example/f",
		"curl -sOJ http://a.example/f",
		"curl -sXPOST http://a.example",
		"curl -X PURGE http://a.example",
		"curl -sd a=b http://a.example",
		"curl -sF a=b http://a.example",
		"curl -sT f http://a.example",
		"curl -sK f",
		"curl --json '{}' http://a.example",
		"curl --form-string a=b http://a.example",
		"curl --outp FILE http://a.example",
		"curl --output=FILE http://a.example",
		"curl --request=POST http://a.example",
		"curl -G --data-urlencode q=a http://a.example",
		"curl -o /dev/nullx http://a.example",
		"curl -o /dev/../etc/a http://a.example",
		"curl -sD FILE http://a.example",
		"curl -sc FILE http://a.example",
		"curl -c /dev/null http://a.example",
		"curl --hsts - http://a.example",
		"curl -w '%output{FILE}a' http://a.example",
		"curl -w @FILE http://a.example",
		"curl -sw%output{FILE}a http://a.example",
		"curl --no-such-option http://a.example",
		"curl gopher://a.example:6379/_SET",
		"curl telnet://a.example:25",
		"curl file:///etc/passwd",
		"curl -s --url dict://a.example/x",
		"curl 'f{t,x}p://a.example'",
		"curl '{gopher:,x}//a.example:6379/_SET'",
		"curl --proto-default gopher a.example",
		"curl -H 'X: a\n\nDELETE /x HTTP/1.1' http://a.example",
		"curl http://a.example -o",
	})
	checkKinds(t, KindRead, []string{
		"curl -sS http://a.example",
		"curl -fsSL https://a.example",
		"curl -I https://a.example",
		"curl -sI https://a.example",
		"curl -k https://a.example",
		"curl -skL https://a.example",
		"curl -H 'Accept: application/json' https://a.example",
		"curl -sH 'Host: a.example' http://127.0.0.1/",
		"curl -u user:pass https://a.example",
		"curl -s --connect-timeout 5 -m 5 https://a.example",
		"curl -sm5 https://a.example",
		"curl --max-time 5 https://a.example",
		"curl --max-time=5 https://a.example",
		"curl -s -o /dev/null -w '%{http_code}' https://a.example",
		"curl -so /dev/null -w '%{http_code}\\n' https://a.example",
		"curl -s -w '\n%{time_total}\n' https://a.example",
		"curl -sD - -o /dev/null https://a.example",
		"curl -v https://a.example 2>&1",
		"curl -vvv --compressed https://a.example",
		"curl --resolve a.example:443:127.0.0.1 https://a.example",
		"curl --retry 3 --retry-delay 1 https://a.example",
		"curl -X GET https://a.example",
		"curl -sXHEAD https://a.example",
		"curl localhost:8080/health",
		"curl -s '[::1]:8080/health'",
		"curl -s 'a.example/?next=ftp://b.example'",
		"curl -s 'HTTPS://a.example/{a,b}'",
		"curl -s --unix-socket /run/a.sock http://localhost/info",
		"curl --version",
		"curl -s http://a.example | jq .status",
	})
}

func TestHarden5_Wget(t *testing.T) {
	checkKinds(t, KindWrite, []string{
		"wget -O- --method DELETE http://a.example",
		"wget -O- --post-dat=x http://a.example",
		"wget -O- --body-data=x http://a.example",
		"wget -O- --use-askpass=./x http://a.example",
		"wget -O- --save-cookies x http://a.example",
		"wget -O- -a x http://a.example",
		"wget -O- -e output_document=x http://a.example",
		"wget -O- --config=x http://a.example",
		"wget -O- --rejected-log=x http://a.example",
	})
	checkKinds(t, KindRead, []string{
		"wget -qO- https://a.example",
		"wget -qO - https://a.example",
		"wget -nv -O- https://a.example",
		"wget -q -T 5 -t1 -O- https://a.example",
		"wget --timeout=5 --tries 1 -qO- https://a.example",
		"wget -S -O- --header 'Accept: a' https://a.example",
		"wget --no-check-certificate -qO- https://a.example",
	})
}
