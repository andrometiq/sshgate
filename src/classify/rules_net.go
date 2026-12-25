package classify

import (
	"regexp"
	"slices"
	"strings"
)

// curlOptions are the curl options that neither write a file, nor send a body,
// nor read further options from a file. The values of some of them are checked
// in curlRule. Not listed on purpose: every -d/-F/-T/--json form (a body), -O,
// -J, --output-dir and --create-dirs (a file named by the server), -K (options
// from a file), --hsts and --alt-svc (they rewrite their file, and `-` is a
// file name for them), --proto-default and --proto-redir (other schemes), -Q
// and -t (commands to an FTP or telnet server), --engine (loads a library),
// --doh-url (a POST), --preproxy and --socks* (the login name goes to the proxy
// as raw bytes, and could be a request).
var curlOptions = options{
	flags:  "#012346BGILMNRSVZfghijklnpqsv",
	values: "ADEHUXYbcemoruwxyz",
	long: "anyauth basic ca-native compressed digest disable fail fail-early fail-with-body get globoff head help " +
		"http0.9 http1.0 http1.1 http2 http2-prior-knowledge http3 http3-only include show-headers insecure ipv4 ipv6 " +
		"junk-session-cookies location location-trusted manual negotiate netrc netrc-optional no-alpn no-buffer " +
		"no-keepalive no-progress-meter no-sessionid ntlm parallel path-as-is progress-bar proxy-insecure proxytunnel " +
		"raw remote-time retry-all-errors retry-connrefused show-error silent ssl ssl-reqd styled-output " +
		"no-styled-output suppress-connect-headers tcp-fastopen tcp-nodelay tlsv1 tlsv1.0 tlsv1.1 tlsv1.2 tlsv1.3 " +
		"trace-time verbose version",
	longValues: "abstract-unix-socket cacert capath cert ciphers connect-timeout connect-to cookie cookie-jar curves " +
		"dns-servers dump-header etag-compare etag-save expect100-timeout header interface keepalive-time key " +
		"libcurl limit-rate local-port max-filesize max-redirs max-time netrc-file noproxy oauth2-bearer output " +
		"parallel-max pinnedpubkey proto proxy proxy-header proxy-user range rate referer request resolve " +
		"retry retry-delay retry-max-time speed-limit speed-time stderr " +
		"time-cond tls-max tls13-ciphers trace trace-ascii unix-socket url user user-agent write-out",
}

// curlRule: `curl` is read only if every option is on the curlOptions list, the
// method is GET, HEAD or OPTIONS, output goes to stdout (`-`) or /dev/null, and
// the URL is http or https. It was a list of bad options, matched as whole
// words, until 2026-12; `curl -sSLo FILE URL` and `curl -sXPOST URL` passed it.
func curlRule(args []string) Kind {
	found, urls, ok := curlOptions.parse(args, false)
	if !ok {
		return KindWrite
	}
	for _, o := range found {
		v := o.value
		switch o.name {
		case "X", "request":
			ok = isReadMethod(v)
		case "o", "output", "D", "dump-header", "stderr", "trace", "trace-ascii":
			ok = v == "-" || v == "/dev/null"
		case "E", "cert", "key":
			// A pkcs11: address can name a library to load.
			ok = !strings.HasPrefix(strings.ToLower(v), "pkcs11:")
		case "c", "cookie-jar", "etag-save", "libcurl":
			// Not /dev/null: older curl renames a new file over the cookie jar.
			ok = v == "-"
		case "w", "write-out":
			// %output{FILE} writes FILE; @FILE is a format we cannot see.
			if strings.Contains(v, "%output") || strings.HasPrefix(v, "@") {
				return KindWrite
			}
			continue // may hold a real newline
		case "H", "header", "proxy-header":
			// "SET x: y" is a whole command for a service that reads lines.
			name, _, _ := strings.Cut(strings.ReplaceAll(v, ";", ":"), ":")
			ok = !strings.ContainsAny(name, " \t")
			if file, isFile := strings.CutPrefix(v, "@"); isFile {
				ok = !isFedPath(file)
			}
		case "url":
			ok = isWebURL(v)
		case "x", "proxy":
			ok = v == "" || isWebURL(v)
		}
		if !ok || hasLineBreak(v) {
			return KindWrite
		}
	}
	return readIf(!slices.ContainsFunc(urls, func(u string) bool { return !isWebURL(u) }))
}

// isReadMethod reports whether an HTTP method only reads.
func isReadMethod(m string) bool {
	switch strings.ToUpper(m) {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// hasLineBreak: a line break in a header value starts a new header, or a whole
// second request (`-H 'X: a<newline><newline>DELETE / HTTP/1.1'`).
func hasLineBreak(v string) bool { return strings.ContainsAny(v, "\r\n") }

// isWebURL reports whether curl (or wget) takes u for http or https. The other schemes
// can send any bytes to any port (gopher, telnet, dict) or read local files. A
// plain host without a scheme (localhost:8080/health) is http, unless curl
// guesses another one from the name.
func isWebURL(u string) bool {
	if hasLineBreak(u) {
		return false
	}
	low := strings.ToLower(u)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return true
	}
	return plainHost.MatchString(low) && !guessedScheme.MatchString(low)
}

var (
	plainHost     = regexp.MustCompile(`^(?:[a-z0-9._-]+|\[[0-9a-f.]*:[0-9a-f:.]*\])(?::[0-9]+)?(?:` + string(globMark) + `?\?|[/#]|$)`)
	guessedScheme = regexp.MustCompile(`^(?:dict|ftp|imap|ldap|pop3|smtp)\.`)
)

// wgetOptions are the wget options that neither write a file nor send a body.
// Not listed on purpose: -a and --rejected-log (files), -e and --config (any
// wgetrc command), --use-askpass (runs a program), --body-* and --post-*,
// --save-cookies, --hsts-file, --warc-*, -b, -i, -P, -r and the like.
var wgetOptions = options{
	flags:  "46Sdqv",
	values: "OTUQnotw",
	long: "auth-no-challenge content-on-error debug help https-only ignore-length inet4-only inet6-only no-cache " +
		"no-check-certificate no-config no-cookies no-dns-cache no-hsts no-http-keep-alive no-netrc no-proxy " +
		"no-verbose quiet retry-connrefused save-headers server-response show-progress verbose version",
	longValues: "bind-address ca-certificate ca-directory certificate connect-timeout dns-timeout header http-password " +
		"http-user limit-rate max-redirect method output-document output-file password prefer-family private-key " +
		"progress quota read-timeout referer secure-protocol timeout tries user user-agent wait waitretry",
}

// wgetRule: `wget URL` defaults to saving the response to `./URL.tail`
// on disk — that is a write to the local filesystem. Per code-review Mi4
// the read-side form requires explicit stdout output: `-O-` (or its long
// form `--output-document=-`). Anything else — including bare URLs and
// any option that is not on the wgetOptions list — is write.
func wgetRule(args []string) Kind {
	found, urls, ok := wgetOptions.parse(args, false)
	if !ok || slices.ContainsFunc(urls, func(u string) bool { return !isWebURL(u) }) {
		return KindWrite
	}
	for _, o := range found {
		switch o.name {
		case "O", "output-document", "o", "output-file": // the body, the log
			ok = o.value == "-"
		case "method":
			ok = isReadMethod(o.value)
		case "n": // -nv -nc -nd -nH -np
			ok = strings.Trim(o.value, "vcdHp") == ""
		}
		if !ok || hasLineBreak(o.value) {
			return KindWrite
		}
	}
	if has(found, "O", "output-document") {
		return KindRead
	}
	return KindWrite
}
