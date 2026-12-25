package classify

import (
	"slices"
	"strings"
)

// options lists the options of one program that are KNOWN TO BE HARMLESS. An
// option that is not on the list makes the command a write. So a shortened long
// name (--outp), a new option and one we never heard of all fail closed, and a
// short option is found wherever it stands: alone (-o), in a bundle (-sSLo) or
// with its value glued on (-oFILE).
type options struct {
	flags      string // short options without a value
	values     string // short options with a value, glued on or in the next word
	glued      string // short options with an optional value, glued on only
	long       string // long options without a value, or with an optional =VALUE
	longValues string // long options with a value: --name=VALUE or --name VALUE
}

// option is one option as found on a command line, without its dashes.
type option struct{ name, value string }

// parse walks args the way getopt does and returns the options and the
// operands. ok is false if there is an option that is not listed, or if a value
// is missing. With first set it stops at the first operand, for programs whose
// first operand is a subcommand or another command; its own options follow it.
func (o options) parse(args []string, first bool) (found []option, operands []string, ok bool) {
	next := func(i int) (string, bool) {
		if i >= len(args) {
			return "", false
		}
		return args[i], true
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return found, append(operands, args[i+1:]...), true
		case strings.HasPrefix(a, "--"):
			name, val, eq := strings.Cut(a[2:], "=")
			switch {
			case slices.Contains(strings.Fields(o.long), name):
			case !slices.Contains(strings.Fields(o.longValues), name):
				return nil, nil, false
			case !eq:
				i++
				if val, ok = next(i); !ok {
					return nil, nil, false
				}
			}
			found = append(found, option{name, val})
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ {
				name, val := a[j:j+1], ""
				switch {
				case strings.Contains(o.flags, name):
				case strings.Contains(o.glued, name):
					val, j = a[j+1:], len(a)
				case !strings.Contains(o.values, name):
					return nil, nil, false
				default:
					if val, j = a[j+1:], len(a); val == "" {
						i++
						if val, ok = next(i); !ok {
							return nil, nil, false
						}
					}
				}
				found = append(found, option{name, val})
			}
		case first:
			return found, args[i:], true
		default:
			operands = append(operands, a)
		}
	}
	return found, operands, true
}

// has reports whether one of names is among the options found.
func has(found []option, names ...string) bool {
	return slices.ContainsFunc(found, func(o option) bool { return slices.Contains(names, o.name) })
}

// hasShort reports whether arg is a bundle of short options with one of bad in
// it. values lists the program's options that take the rest of the word as
// their value: what follows one of them is data. It is for the programs whose
// harmless options are too many to list.
func hasShort(arg, bad, values string) bool {
	if len(arg) < 2 || arg[0] != '-' || arg[1] == '-' {
		return false
	}
	for i := 1; i < len(arg); i++ {
		if strings.IndexByte(bad, arg[i]) >= 0 {
			return true
		}
		if strings.IndexByte(values, arg[i]) >= 0 {
			return false
		}
	}
	return false
}

// readIf returns KindRead if ok is true, else KindWrite.
func readIf(ok bool) Kind {
	if ok {
		return KindRead
	}
	return KindWrite
}
