package classify

import (
	"strings"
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

// Cause 1: the classifier and the shell disagreed on where a quote starts or a
// command ends, so the classifier swallowed the next command.
func TestHarden5_ShellSyntax(t *testing.T) {
	checkKinds(t, KindWrite, []string{
		"echo hi # it's\ntouch x",
		"echo hi # a \\\ntouch x",
		"ls;# it's\ntouch x",
		"cat <<echo\nls it's\necho\ntouch x #'",
		`echo $'\'' ; touch x #'`,
		`echo "${x#'"'}" ; touch x #"`,
		"ls () (touch x); ls",
		"echo ()(touch x);echo",
		"grep () (touch x);grep a f",
		`echo a \>&touch x`,
		`type ls \<&touch x`,
		"echo hi &>/dev/null touch x", // dash ends the command at the &
		"uniq in &>/dev/null out",     // bash does not
		"cat <>x",
		"ls # it's\nfind d -del\\\nete",
		"ls # it's\nfind d -del\\\nete #'",
		"ls # '\necho \\\n#'\ntouch x #'",
		"uniq a}{1..2}",
		"tree -$LOGNAME f d",
		`sort -"${USER}" f`,
		"sort *",
		"sort ?o*.log",
		`echo "open`,
		"echo 'open",
	})
	checkKinds(t, KindRead, []string{
		"echo 'a # b' a#b",
		"ls # it's a note",
		"# first\nls\n# then\nuptime",
		"ls &>/dev/null",
		"ls /srv >/dev/null 2>&1",
		"cat < /etc/hosts",
		"uniq < /etc/hosts",
		"sort ./* /srv/*.log",
		"grep -r --include=*.go main $HOME",
		"tree --gitfile=$HOME/x /srv",
		`find . \( -name a -o -name b \) -print`,
		"df -h \\\n  /srv",
		"curl -s \\\n  http://a.example",
		`echo "it's 5 o'clock"; uptime`,
	})
}

// Cause 3: a redirect glued to an argument hid it, and a target was read only
// up to its first quote.
func TestHarden5_Redirects(t *testing.T) {
	checkKinds(t, KindWrite, []string{
		"find d -delete>/dev/null",
		"find d -delete</dev/null",
		"sed -e p -e</dev/null 'w x' f",
		"mount -a>/dev/null",
		`echo t >&2"x"`,
		`echo t >/dev/null"x"`,
		`echo t >/dev/null\x`,
		"echo {PATH}>/dev/null; ls", // bash sets PATH to a number
		"uniq in 10>/dev/null",      // dash takes the 10 for a word
	})
	checkKinds(t, KindRead, []string{
		"ls>/dev/null",
		"ls 2>/dev/null|wc -l",
		"2>/dev/null ls",
		"echo hi >& 2",
		`echo hi >"/dev/null"`,
	})
}

// Cause 5: a list of dangerous environment variables always misses some.
func TestHarden5_EnvAllowlist(t *testing.T) {
	checkKinds(t, KindWrite, []string{
		"LESSKEY_CONTENT='#env;LESSOPEN=|touch x %s' less f",
		"LESS=--lesskey-src=k less f",
		"GREP='touch x;' zgrep a f.gz",
		"DIFF='touch x;' zdiff f g",
		"env SHELLOPTS=xtrace 'PS4=$(touch x)' egrep a f",
		"PERLLIB=d perl -V",
		"SSLKEYLOGFILE=x git ls-remote http://a.example",
		"CURL_HOME=./ch curl http://a.example",
		"WGETRC=./w wget -O- http://a.example",
		"KUBECONFIG=/dev/stdin kubectl get pods",
		"FOO=bar cat f",
		"FOO=bar; ls",
		"LANG=C; ls",
		"LC_ALL=../../tmp/x ls",
	})
	checkKinds(t, KindRead, []string{
		"LC_ALL=C sort f",
		"LANG=en_US.UTF-8 date",
		"TZ=Asia/Kolkata date",
		"env LC_ALL=C TZ=UTC ls",
		"env FOO=bar", // prints only
		"COLUMNS=200 ps aux",
		"SYSTEMD_OFFLINE=1 systemctl is-enabled nginx",
	})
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
		"curl dict.a.example:6379/SET:a:b",
		"curl FTP.a.example/x",
		"curl u:p@dict.a.example/x",
		"curl '[d-d]ict.a.example/x'",
		"curl d[i-i]ct.a.example:6379/SET:a:b",
		"curl g[o-o]pher://a.example:6379/_SET",
		"curl --doh-url https://a.example/x http://b.example",
		"curl --socks5 a.example -U '%0a:x' http://b.example",
		"curl -x socks4://a.example http://b.example",
		"curl --proxy=socks5h://a.example http://b.example",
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
		"curl localhost:8080/x?y=1",
		"curl localhost:8080?y=1",
		"curl 'localhost?y=1'",
		"curl -x proxy.example:3128 -U user:pass https://a.example",
		"curl -sx http://proxy.example https://a.example",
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

// The refusal must name the word that caused it.
func TestHarden5_Reasons(t *testing.T) {
	cases := []struct{ cmd, trigger, word string }{
		{"curl -sSLo FILE http://a.example", "rule", "`curl`"},
		{"ls; FOO=bar cat f", "env-var", "`FOO`"},
		{"FOO=bar; ls", "env-var", "`FOO`"},
		{"cat f \\\n# note", "syntax", "`#`"},
		{"cat <<E\nE", "syntax", "`<<`"},
		{"(ls)", "syntax", "`(`"},
		{"ls; find d $X", "expansion", "`$X`"},
		{"$HOME/run a", "unknown-head", "`$HOME/run`"},
		{"ls; htop", "unknown-head", "`htop`"},
		{"echo a > f", "redirect", "redirect"},
		{"echo $(ls)", "substitution", "substitution"},
	}
	for _, c := range cases {
		kind, why := Explain(c.cmd)
		if kind != KindWrite || why.Trigger != c.trigger || !strings.Contains(why.String(), c.word) {
			t.Errorf("Explain(%q) = %v, %q, %q; want write, %q naming %s", c.cmd, kind, why.Trigger, why, c.trigger, c.word)
		}
	}
}
