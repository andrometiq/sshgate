package serverlist

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// fp is the fingerprint of the n-th made-up host key.
func fp(n int) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "host key %d", n))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func fps(ns ...int) []string {
	out := make([]string, len(ns))
	for i, n := range ns {
		out[i] = fp(n)
	}
	slices.Sort(out)
	return out
}

func server(name, account string, keys ...int) ap.ServerEntry {
	return ap.ServerEntry{Name: name, Account: account, Host: "203.0.113.7", Port: 22, Fingerprints: fps(keys...)}
}

func readOnly(e ap.ServerEntry) ap.ServerEntry { e.ReadOnly = true; return e }

func at(e ap.ServerEntry, host string, port int) ap.ServerEntry {
	e.Host, e.Port = host, port
	return e
}

// listOf is a valid list with the rule on.
func listOf(t testing.TB, entries ...ap.ServerEntry) List {
	t.Helper()
	l := List{On: true, Entries: entries}
	sortByName(l.Entries)
	if err := l.Validate(); err != nil {
		t.Fatal(err)
	}
	return l
}

func off(l List) List { l.On = false; return l }

// wantRefusal requires a refusal with that name, a legal message, and returns
// the message.
func wantRefusal(t testing.TB, err error, name string) string {
	t.Helper()
	var r *ap.Refusal
	if !errors.As(err, &r) || r.Name != name {
		t.Fatalf("got %v, want %s", err, name)
	}
	if parsed, ok := ap.ParseRefusal(r.Error()); !ok || parsed != name {
		t.Fatalf("%q does not parse as %s", r.Error(), name)
	}
	if len(r.Error()) > ap.MaxRefusalBytes || strings.ContainsFunc(r.Error(), func(c rune) bool { return c < 0x20 || c > 0x7e }) {
		t.Fatalf("not one line of at most %d printable bytes: %q", ap.MaxRefusalBytes, r.Error())
	}
	return r.Error()
}

func TestListValidateUnique(t *testing.T) {
	t.Parallel()
	many := make([]ap.ServerEntry, MaxEntries+1)
	for i := range many {
		many[i] = server(fmt.Sprintf("s%05d", i), "deploy", i)
	}
	for _, c := range []struct {
		name string
		l    List
		ok   bool
	}{
		{"empty", List{}, true},
		{"empty and on", List{On: true}, true},
		{"two servers", List{Entries: []ap.ServerEntry{server("db-1", "root", 1), server("web-1", "deploy", 2)}}, true},
		{"one host key, two accounts", List{Entries: []ap.ServerEntry{server("a", "deploy", 1), server("b", "root", 1)}}, true},
		{"one host key and account", List{Entries: []ap.ServerEntry{server("a", "deploy", 1, 2), server("b", "deploy", 2, 3)}}, false},
		{"one name in two cases", List{Entries: []ap.ServerEntry{server("WEB", "deploy", 1), server("web", "deploy", 2)}}, false},
		{"sorted without case", List{Entries: []ap.ServerEntry{server("a", "deploy", 1), server("B", "deploy", 2), server("c", "deploy", 3)}}, true},
		{"not sorted", List{Entries: []ap.ServerEntry{server("b", "deploy", 1), server("a", "deploy", 2)}}, false},
		{"bad entry", List{Entries: []ap.ServerEntry{server("a.", "deploy", 1)}}, false},
		{"full", List{Entries: many[:MaxEntries]}, true},
		{"one too many", List{Entries: many}, false},
	} {
		if err := c.l.Validate(); (err == nil) != c.ok {
			if c.name == "one host key and account" && err == nil {
				t.Log("MUTATION-EFFECT list-allows-dup-key-account")
			}
			t.Errorf("%s: Validate() = %v", c.name, err)
		}
	}
}

func TestLooksLike(t *testing.T) {
	t.Parallel()
	for _, pair := range [][2]string{
		{"web1", "web-1"}, {"web.1", "web-1"}, {"web_1", "we:b@1"}, {"web-1", "web-l"}, {"web-1", "web-I"},
		{"pr0d", "prod"}, {"db5", "dbs"}, {"8ox", "box"}, {"z1", "2l"}, {"barn", "bam"}, {"bar-n", "bam"}, {"vveb", "web"},
	} {
		if !looksLike(pair[0], pair[1]) || !looksLike(pair[1], pair[0]) {
			t.Errorf("%s and %s must look alike", pair[0], pair[1])
		}
	}
	for _, pair := range [][2]string{{"web-1", "web-2"}, {"web-1", "WEB-1"}, {"web-1", "web-1"}, {"db", "web"}, {"web-1", "web-11"}} {
		if looksLike(pair[0], pair[1]) {
			t.Errorf("%s and %s must not count as look-alikes", pair[0], pair[1])
		}
	}
}

func TestLowerIsASCIIOnly(t *testing.T) {
	t.Parallel()
	if sameName("web-\u212a", "web-k") {
		t.Error("the Kelvin sign must not equal k")
	}
	if !sameName("WEB-K", "web-k") {
		t.Error("names must compare without case")
	}
}

func TestFingerprints(t *testing.T) {
	t.Parallel()
	l := listOf(t, server("web", "deploy", 1, 2), server("web-root", "root", 2, 3), server("db", "root", 4))
	for _, c := range []struct {
		fingerprint string
		want        []string
	}{
		{fp(1), fps(1, 2)}, {fp(2), fps(1, 2, 3)}, {fp(4), fps(4)}, {fp(5), nil}, {"", nil},
	} {
		if got := Fingerprints(l, c.fingerprint); !slices.Equal(got, c.want) {
			t.Errorf("Fingerprints(%s) = %v, want %v", c.fingerprint, got, c.want)
		}
	}
}

func TestRemove(t *testing.T) {
	t.Parallel()
	l := listOf(t, server("db", "root", 1), server("web", "deploy", 2))
	after, found := Remove(l, "WEB")
	if !found || !after.On || len(after.Entries) != 1 || after.Entries[0].Name != "db" || len(l.Entries) != 2 {
		t.Errorf("Remove(WEB) = %+v, %v", after, found)
	}
	if after, found := Remove(l, "we"); found || len(after.Entries) != 2 {
		t.Errorf("Remove(we) = %+v, %v", after, found)
	}
	last, _ := Remove(after, "db")
	if !last.On || len(last.Entries) != 0 {
		t.Errorf("removing the last server must leave the rule on: %+v", last)
	}
}
