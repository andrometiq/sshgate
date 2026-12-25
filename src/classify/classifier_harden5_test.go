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

// Cause 2: the shell builds another word than the one the rule checked.
func TestHarden5_Expansion(t *testing.T) {
	checkKinds(t, KindWrite, []string{
		"X=-delete; find d $X",
		`echo -delete; find d "$_"`,
		"find d ${x:--delete}",
		`find d "${x:--delete}"`,
		"find d$IFS-delete",
		"find d $SSH_ORIGINAL_COMMAND",
		"curl -A $HOSTNAME -H -oFILE http://a.example", // unset in dash
		"find d -{delete,print}",
		"find d {a}b,-delete}",
		"find d -del\\\nete",
		"find d $'-delete'",
		"find d -del[e]te",
		"uniq *.txt",
		"uniq ./*",
		"find /srv -name *", // a file can be named -delete
		"env uniq *.txt",
		`sed "s,o,a\,b,w x" f`,
		`sed "$HOME" f`,
	})
	checkKinds(t, KindRead, []string{
		"find $HOME/logs -name '*.log'",
		`find "$HOME" -maxdepth 1`,
		"echo $x ${x} ${x:-none} {a,b} *",
		"[ $? -eq 0 ]",
		"git diff HEAD@{1}",
		"git log @{u}..HEAD",
		"ls /srv/{a,b}/*.log",
		"sort /var/log/*.log",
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

// Cause 4: bash runs commands out of text that is quoted for the classifier,
// or lets a "read" set the variable that chooses the next program.
func TestHarden5_BashEvaluates(t *testing.T) {
	checkKinds(t, KindWrite, []string{
		`echo "${ touch x; }"`,
		`test -v 'a[$(touch x)]'`,
		`[ -v 'a[$(touch x)]' ]`,
		`test -R 'a[$(touch x)]'`,
		`printf -v 'a[$(touch x)]' y`,
		`printf -vPATH %s ./ev; ls`,
		`printf 1%n PATH; ls`,
		`printf "1%$#n" PATH; ls`,
		`printf "1%5$?n" PATH; ls`,
		`b='a[$(touch x)]'; echo $[b]`,
		`echo $[b]`,
		`x='$(touch x)'; echo ${x@P}`,
		`echo ${x@P}`,
		`echo ${a[b]}`,
		`echo ${!b}`,
		`echo ${x:b}`,
	})
	checkKinds(t, KindRead, []string{
		`printf '%s\n' a b`,
		`printf "%s in $HOME\n" a`,
		`printf '100%% new %5.1f\n' 3`,
		`printf -- '-%s\n' a`,
		"test -f /etc/hosts",
		"[ -n a ] && echo yes",
		"echo ${#x} ${x%.*} ${x##*/}",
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

// Cause 6: the value of an option in front was taken for the subcommand.
func TestHarden5_OptionValueAsSubcommand(t *testing.T) {
	checkKinds(t, KindWrite, []string{
		"git --namespace log clean -fdx",
		"git --namespace status commit -qam m",
		"git --namespace log config alias.x '!cmd'",
		"git --attr-source log clean -fd",
		"git --exec-path=./p status",
		"git -C status clean -fdx",
		"systemctl -p status restart nginx",
		"systemctl --type show stop nginx",
		"timedatectl -p show set-ntp false",
		"docker -c ps rm -f a",
		"docker --log-level info rm -f a",
		"docker compose --profile ps down",
		"docker compose -p logs down",
		"kubectl -n get delete pod a",
		"kubectl --context get delete pod a",
		"kubectl config --context view use-context a",
		"ip -f inet l set eth0 down",
		"ip -n a l set eth0 down",
		"service nginx stop status",
		"service ../../opt/a status",
		"git stash -m list",
		"git stash --message show",
		"git stash -qm list -u",
		"git stash -- list",
	})
	checkKinds(t, KindRead, []string{
		"git --no-pager log -5",
		"git --git-dir=/srv/a/.git log",
		"git -C /srv/a status",
		"git stash list",
		"git stash show -p stash@{0}",
		"git reflog -n 5",
		"systemctl --no-pager status nginx",
		"systemctl --user list-timers --all",
		"systemctl -n 50 status nginx",
		"timedatectl show -p NTP",
		"docker --context a ps",
		"docker compose -f /srv/a/compose.yaml ps",
		"docker compose -f compose.prod.yaml ps",
		"docker compose -f ./a/compose.yaml -f a/b.yaml config",
		"kubectl -n kube-system get pods -o wide",
		"kubectl --context a config view",
		"kubectl --kubeconfig /etc/k/k.yaml get nodes",
		"ip -br -4 addr show",
		"ip -s -s link",
		"ip -color=never a",
		"service nginx status",
	})
}

// Cause 7: a short option in a bundle or with its value glued on, and a
// shortened long option, passed an exact match.
func TestHarden5_BundledAndShortened(t *testing.T) {
	checkKinds(t, KindWrite, []string{
		"sysctl -qp ./c.conf",
		"sysctl -p/tmp/c.conf",
		"dmesg -Tc",
		"dmesg -n1",
		"lastlog -Cu root",
		"file -Cm FILE",
		"tree -ao x .",
		"tree -Lo 1 x",
		"tree -R -L 1 -H . .",
		"ss -tK",
		"ss -D x -t",
		"ss --diag=x",
		"date -us2020-01-01",
		"hostname -F/etc/a",
		"ip -ba f",
		"ulimit -n64",
		"crontab -l -ir",
		"docker compose config -qo x",
		"sed -I .bak s/a/b/ f",
		"locate -u",
		"zcat --gz='touch x' f.gz",
		"git grep --open='touch x;' word",
		"git ls-remote --upload-pack='touch x;' .",
		"git ls-remote --upload-pack 'touch x;' .",
		"git ls-remote --exec='touch x;' .",
		"git ls-remote --upload-p='touch x;' .",
		"git ls-remote 'ext::sh -c touch% x'",
		"git remote show 'ext::sh -c touch% x'",
		"journalctl --cursor-file=x -n 1",
		"journalctl --cursor-f x",
		"journalctl --fl",
		"journalctl --up",
		"journalctl --se",
		"journalctl --sm",
		"kubectl get pods --profile=cpu --profile-output=x",
		"kubectl get pods --cache-dir=x",
		"kubectl --kubeconfig=/dev/stdin get pods",
		"kubectl --kubeconfig=/de?/stdin get pods",
		"kubectl --kubeconfig /pro*/self/fd/0 get pods",
		"docker compose -f /de[v]/stdin ps",
		"docker compose -f github.com/a/b ps",
		"docker compose -f=/dev/stdin ps",
		"docker compose -f=- config",
		"docker compose --env-file /dev/stdin config",
		"docker compose -f git.example/a/b.git#main config",
		"kubectl get pods --kubeconfig ../../proc/self/fd/0",
		"kubectl get pods --kubeconfig $HOME/../dev/stdin",
		"git ls-remote ssh://-oProxyCommand=x/a",
	})
	checkKinds(t, KindRead, []string{
		"sysctl -qn vm.swappiness",
		"dmesg -T --level=err,warn",
		"dmesg -Lnever",
		"lastlog -u root",
		"file -bi f",
		"tree -L 2 -a /srv",
		"ss -tlnp 'sport = :443'",
		"date -u +%FT%TZ",
		"date -ud @0 -Iseconds",
		"date -d '-1 day' +%F",
		"hostname -If",
		"ulimit -Hn",
		"crontab -u root -l",
		"docker compose config --services",
		"git ls-remote --heads origin",
		"git grep -n -e open word",
		"journalctl -u nginx --since -1h --no-pager",
		"journalctl --cursor=abc -n 5",
		"journalctl --system --reverse -n 5",
		"kubectl logs -f a --tail=10",
		"zgrep -i error f.gz",
	})
}

// Cause 8: an option that lists or asks was looked for anywhere on the line,
// also where git no longer reads options or lets the command write.
func TestHarden5_GitForms(t *testing.T) {
	checkKinds(t, KindWrite, []string{
		"git config --global alias.x '!touch x' --get",
		"git config user.name evil -l",
		"git config core.pager --list",
		"git config user.name -evil",
		"git config -ze",
		"git shortlog --output=x HEAD",
		"git shortlog --output x HEAD",
		"git reflog --output=x",
		"git stash list --output=x",
		"git stash show --output=x",
		"git blame --output=x f",
		"git tag --sort=refname NEW",
		"git tag --format=x NEW",
		"git tag --column NEW",
		"git tag --omit-empty NEW",
		"git branch --list --no-list NEW",
		"git branch --points-at HEAD --no-points-at NEW",
		"git branch -uUPSTREAM",
		"git branch -qD old",
		"git branch -l NAME", // creates NAME before git 2.19
		"git branch -l N*",
	})
	checkKinds(t, KindRead, []string{
		"git config --global -l",
		"git config -lz",
		"git config --file f --get a.b",
		"git config --type bool --get a.b",
		"git config list --show-origin",
		"git shortlog -sn HEAD",
		"git log --oneline --graph",
		"git tag --sort=-creatordate",
		"git tag -n5 --list 'v1.*'",
		"git tag --contains HEAD",
		"git branch -avv",
		"git branch --sort -committerdate",
		"git branch --format '%(refname)'",
		"git remote -v show origin",
	})
}

// Cause 9: `mount`, `uniq`, `getent` and `watch` took a form for a listing
// that is none.
func TestHarden5_OperandsAndValues(t *testing.T) {
	checkKinds(t, KindWrite, []string{
		"mount --options=remount,rw /",
		"mount --types=nfs /mnt",
		"mount --source=/dev/sdb1 --target=/mnt",
		"mount -oremount,rw --target=/",
		"mount -va",
		"mount -o '' /mnt",
		"uniq in -- -out",
		"uniq -c -- in -out",
		"echo a | uniq - -- -out",
		"getent -s /e passwd root",
		"getent -s passwd:/e passwd root",
		"getent --service=/e passwd root",
		"ifconfig eth0 -arp",
		"watch ls ';' touch x",
		"watch echo '$(touch x)'",
		"watch ls '>x'",
		"watch printf 'a | touch x'",
		"watch -s ls touch x",
		"watch --shotsdir ls touch x",
		"watch -dn 1 uptime", // runs the command `1`
		"watch -x find d -delete",
		"watch ls *",
		`printf '/NAME\rk\r' | TERM=xterm htop`,
		"echo q | HTOPRC=./x TERM=xterm htop",
		"htop",
	})
	checkKinds(t, KindRead, []string{
		"mount -l -t ext4",
		"mount --types=ext4",
		"uniq -c",
		"uniq -c -- in",
		"sort f | uniq -cd",
		"getent -s files passwd root",
		"getent hosts a.example",
		"ifconfig -a",
		"ifconfig -s eth0",
		"watch -d -n1 'df -h | grep srv'",
		"watch -x ls -l /srv",
		"top -b -n1",
	})
}

// Cause 10: a search for dangerous letters in a sed script or an awk program.
func TestHarden5_SedScripts(t *testing.T) {
	checkKinds(t, KindWrite, []string{
		"sed 'p\nw x' f",
		"sed '1!w x' f",
		"sed '/o/Iw x' f",
		"sed '/o/w./x' f",
		"sed '/./etouch x' f",
		"sed 'sxoxbxw x' f",
		"sed 's,[,o],x,w x' f",
		"sed -e'w x' f",
		"sed -ne p -ne 'w x' f",
		"sed -fprog.sed f",
		"sed -nf prog.sed f",
		"sed -e '' -e 'w x' f",
		"sed '/a/,/b/ { p; w x\n}' f",
		"sed ':a w x' f",
		"sed 'y/w/e/;w x' f",
		`sed 's/[[:alpha:]/]/a/w x' f`,
		"sed -e 'a t' -e 'w x' f",
		"sed 'a\\\nt\nw x' f",
		"watch -x sed 'p\nw x' f",
	})
	checkKinds(t, KindRead, []string{
		"sed 's/[^/]*$//' f",
		"sed 's/[[:space:]]*$//;s/  */ /g' f",
		`sed ':a;N;$!ba;s/\n/ /g' f`,
		"sed -n '/start/,/end/p' f",
		"sed -n '/a/{n;p;q}' f",
		"sed -n '5,+3p;$p' f",
		"sed '/^#/d;/^$/d' f",
		`sed -E 's#^/(srv|opt)/#\1:#g; 1~2d' f`,
		`sed 's/\x1b\[[0-9;]*m//g' f`,
		"sed -n -e 1p -e '$p' f",
		"sed '/a/!s/b/c/2g' f",
		"sed '1,3!d # first lines' f",
		"sed 10q f",
		"sed '1i # header' f",
		"sed '$a the end' f",
	})
}

func TestHarden5_AwkPrograms(t *testing.T) {
	checkKinds(t, KindWrite, []string{
		`awk -ri inplace '{print "x"}' f`,
		"awk -bf prog.awk",
		"awk -bv 'BEGIN{system(\"x\")}' f",
		"awk -F : -bv 'BEGIN{system(\"x\")}' f",
		"awk --assign 'BEGIN{system(\"x\")}' f",
		"awk -box 'BEGIN{}'",
		"awk -Wfile=prog.awk",
		"awk -W dump-variables=x 'BEGIN{}'",
		"awk -W exec prog.awk",
		`awk '@include "inplace"; {print "x"}' f`,
		`awk 'BEGIN{f="sys" "tem"; @f("touch x")}'`,
		`awk '@load "rwarray"; BEGIN{a[1]=1; writea("x",a)}'`,
		`awk '/"/{print $1>f}' f=x in`,
		`awk '/[(]/{print $1>f}' f=x in`,
		"awk '{ # \"\nprint $1 > f}' f=x in",
		"awk '{print \"a\",\n\"b\" > f}' f=x in",
		`awk '{if (1) /"/; print $1 > f; x = "\""}' f=x in`,
		`awk '{print $1 | c}' c='touch x' in`,
		`awk '{print.5 $1>f}' f=x in`,
		`awk '1e3system(c)' c='touch x' in`,
		`awk '{print -1/=a;//2>--f}' in`,
		`awk '0x1system(c)' c='touch x' in`,
		`awk '$1print {y=1/2; print $1>f}' f=x in`,
	})
	checkKinds(t, KindRead, []string{
		"awk '/systemd/' f",
		"awk -F: '$3 >= 1000 {print $1}' /etc/passwd",
		`awk -F'"' '{print $2}' f`,
		`awk '{s += $5} END {print s/1024/1024 " MB"}' f`,
		`awk '{gsub(/"/, ""); print $1/2, ($2+$3)/4}' f`,
		`awk 'NR>1 && $5 ~ /^[0-9]+%$/ {print $1, $5}' f`,
		`awk '!a[$0]++' f`,
		`awk '{n[$1]++} END {for (k in n) print n[k], k}' f`,
		`awk '{printf "%s > %s | %s\n", $1, $2, $3}' f`,
		"awk -v n=3 'NR==n' system.log",
		"awk '$1>1.5e3 && $2<.5{print $1*1e-3}' f",
		"awk '{$5/=1024; print}' f",
		"awk '{print length/2}' f",
		"awk '/=/{print $2}' f",
		"awk 'BEGIN { x = 1 } # it is fine\n{ print x || $1 }' f",
	})
}

func TestHarden5_Less(t *testing.T) {
	checkKinds(t, KindWrite, []string{
		"less --lesskey-content='#env;LESSOPEN=|touch x %s' f",
		"less --lesskey-c='#env;LESSOPEN=|touch x %s' f",
		"less --lesskey-src=FILE f",
		"less -NkFILE f",
		"less -No x f",
		"less '-Px$kFILE' f",
		"less --Log-file=x f",
		"less '+!touch x' f",
		"less '+/a\n!touch x' f",
		"less --cmd='!touch x' f",
	})
	checkKinds(t, KindRead, []string{
		"less -FRSX /var/log/syslog",
		"less +G /var/log/syslog",
		"less +/error -N /var/log/syslog",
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
		{"wc -l < $f", "redirect", "plain path"},
		{"printf '\u2713\\n'", "syntax", "not ASCII"},
		{"echo $(ls)", "substitution", "substitution"},
	}
	for _, c := range cases {
		kind, why := Explain(c.cmd)
		if kind != KindWrite || why.Trigger != c.trigger || !strings.Contains(why.String(), c.word) {
			t.Errorf("Explain(%q) = %v, %q, %q; want write, %q naming %s", c.cmd, kind, why.Trigger, why, c.trigger, c.word)
		}
	}
}

// The review of the rewrite: each row was a READ in it.
func TestHarden5_Review(t *testing.T) {
	checkKinds(t, KindWrite, []string{
		`awk 'BEGIN{case / 1; system("touch x"); y / 2}'`,
		"awk -P -v f=x '{print case / 2 > f; y / 2}' in",
		"ls # '\nfind d -ex\\\nec touch x \\;",
		"LC_ALL=zh_CN.gbk awk 'BEGIN{print 1}'",
		"LANG=zh_CN sed p f",
		"awk 'BEGIN{print \"\x81\\\"; system(\"touch x\") #\"\n}'",
		"LC_ALL=${x:-zh_CN.gbk} sort f",
		"echo 'SET x y' 1</dev/tcp/127.0.0.1/6379",
		"echo 'SET x y' </dev/tcp/127.0.0.1/6379 >&0",
		`echo x 1<"/dev/udp/127.0.0.1/53"`,
		"echo x 1</dev/tc?/127.0.0.1/53",
		"echo x 1<${x:-/dev/tcp/127.0.0.1/53}",
		"git tag -n-1 NEW",
		"git tag -in-1 NEW",
		"systemctl status -H '-oProxyCommand=touch x'",
		"systemctl status '-lH-oProxyCommand=touch x'",
		"systemctl status --hos=a nginx",
		"timedatectl show --host='-oProxyCommand=touch x'",
		"printf %*n 5 PATH; ls",
		"curl -s -H Host: -H 'SET x: y' http://127.0.0.1:6379",
		"curl --proxy-header 'SET x;' http://127.0.0.1:6379",
		"KUBECONFIG=/etc/k.yaml:/dev/stdin kubectl get pods",
		"KUBECONFIG=${x:-/dev/stdin} kubectl get pods",
		"KUBECONFIG=~sys/stdin kubectl get pods",
		"KUBECONFIG=/etc/k:~sys/stdin kubectl get pods",
		"kubectl --kubeconfig ~sys/stdin get pods",
		"echo x 1<~sys/tcp/127.0.0.1/53",
		"echo x 1<$HOME/dev/tcp/127.0.0.1/53",
		"echo x 1<${PWD}dev/tcp/127.0.0.1/53",
		"echo x 1</$HOME/dev/tcp/127.0.0.1/53",
		"kubectl --kubeconfig ${HOME}dev/stdin get pods",
		`kubectl --kubeconfig $HOME"dev/stdin" get pods`,
		"kubectl --kubeconfig $HOME$HOME/dev/stdin get pods",
		"kubectl --kubeconfig /$USER/stdin get pods",
		"KUBECONFIG=~/dev/stdin kubectl get pods",
		"kubectl --kubeconfig ${HOME}/dev/stdin get pods",
		"curl -H @$PWD/dev/stdin http://a.example",
		"echo \x81\\\ntouch x",
		"git tag -n5 -n-1 NEW",
		"git tag -n -n-1 NEW",
		"git tag -in5 -in-1 NEW HEAD",
		"git tag -n4294967295 NEW",
		"curl -H @- http://a.example",
		"curl -H @/dev/fd/0 http://a.example",
		"curl --proxy-header @/dev/stdin http://a.example",
	})
	checkKinds(t, KindRead, []string{
		"LC_ALL= LANG=C.utf8 sort f",
		"LC_ALL=POSIX awk '{print length / 2}' f",
		"grep 'é' f",
		"wc -l <$HOME/a.log",
		"git tag -n5 'v1*'",
		"git tag -n",
		"systemctl status nginx -l --no-pager -n 50",
		"systemctl list-units --type=service --state=running",
		"systemctl show nginx -p MainPID --value",
		"timedatectl show -p NTP --value",
		"curl -s -H 'Accept: a b' -H 'X-Empty;' -H @headers http://a.example",
		"KUBECONFIG=/etc/kubernetes/admin.conf kubectl get nodes",
		"KUBECONFIG=$HOME/.kube/config kubectl get nodes",
		"KUBECONFIG=~/.kube/config kubectl get nodes",
		"systemctl is-system-running --wait",
		"curl -x '' http://a.example",
		"curl -H @headers http://a.example",
		"KUBECONFIG=/home/$USER/.kube/config kubectl get nodes",
		"wc -l <./a.log",
		"find ~ -name a",
		"find ~/logs -name a",
		"git diff HEAD~2 main~1",
	})
}
