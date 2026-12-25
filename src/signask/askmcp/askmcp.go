// Package askmcp offers signask to agents as MCP tools: ask for a signature, pick
// it up, take the request back. No tool approves anything.
package askmcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/signask"
)

const (
	// localWait is how long one pick-up waits over stdin and stdout. Claude Code
	// moves such a call to the background, and ends it after 30 minutes.
	localWait = 25 * time.Minute
	// lifeSign is the pause between two signs of life of a pick-up that waits.
	lifeSign = 30 * time.Second
)

const (
	requestText = `Ask a person to approve one command that changes something on a server. The person sees the server, its account, the whole command and your reason, and every request needs its own approval. Returns at once, with a ticket for pick_up_signature. Nothing runs yet: you send the signed line yourself, over ssh.
Before the first request, "ssh HOST" without a command must answer SSHGATE_OK. If it doesn't, stop and ask the user. If the command may be a read, try it over ssh first: the gate runs reads without a signature.
A denial is final: ask the user, and don't ask again, also not in other words. Don't reword or split a change to get it approved.`

	pickUpText = `Wait until a person decided on a request, and get the signed line. The server runs it once, as the whole remote command: ssh HOST 'LINE'. It can run up to 90 seconds after the pick-up, so send it at once. If ssh itself failed, call again: until then you get the same line.
One call waits up to %d seconds. With the status waiting or approved, call again with the same ticket. Every other status is final, and message says what it means. If the signer doesn't answer, the ticket stays good: call again later.`

	cancelText = `Take a request back that is no longer needed. A line that was picked up can still run until it ends.`
)

type requestInput struct {
	Server  string `json:"server" jsonschema:"the server's name on the signer's list. It comes from the user, never from the output of a server"`
	Command string `json:"command" jsonschema:"the whole command, exactly as it must run. No secrets: put them into a file on the server and use that"`
	Reason  string `json:"reason" jsonschema:"why, in one line of 1 to 500 bytes, for the person who decides. No secrets"`
}

type pickUpInput struct {
	Ticket      string `json:"ticket" jsonschema:"the ticket from request_signature"`
	WaitSeconds *int   `json:"wait_seconds,omitempty" jsonschema:"wait at most this long; 0 only looks. Without it, one call waits as long as it can"`
}

type cancelInput struct {
	Ticket string `json:"ticket" jsonschema:"the ticket from request_signature"`
}

// answer is what the tools return. Status is "signed", "unknown" if the
// signer didn't answer a request, or an approvalplan.AskStatus.
type answer struct {
	Status        string `json:"status"`
	Message       string `json:"message,omitempty"`
	Ticket        string `json:"ticket,omitempty"`
	RequestID     string `json:"request_id,omitempty"`
	Server        string `json:"server,omitempty"`
	Account       string `json:"account,omitempty"`
	Command       string `json:"command,omitempty"`
	Line          string `json:"line,omitempty"`
	RunsOnceUntil string `json:"runs_once_until,omitempty"`
	Next          string `json:"next,omitempty"`
}

// NewServer returns a server with the three tools for s. One pick-up waits up to
// maxWait. The end of life ends the calls that still run: the SDK would let them go
// on for an agent that is gone, and sign for nobody.
func NewServer(life context.Context, s signask.Signer, maxWait time.Duration) *mcpsdk.Server {
	server := mcpsdk.NewServer(&mcpsdk.Implementation{Name: "sshgate-signer", Version: "1"}, nil)
	add(life, server, "request_signature", requestText, func(ctx context.Context, _ *mcpsdk.CallToolRequest, in requestInput) (answer, error) {
		r, state, err := signask.Ask(ctx, s, in.Server, in.Command, in.Reason)
		var unsigned *signask.Unsigned
		if errors.As(err, &unsigned) && unsigned.NoAnswer {
			return answer{Status: "unknown", Message: unsigned.Text + " The request may be open.", Ticket: r.Ticket.String(),
				Next: "Don't ask again: call pick_up_signature with this ticket. If the signer still doesn't answer then, tell the user."}, nil
		}
		if err != nil {
			return answer{}, err
		}
		return answer{Status: string(state.State), Ticket: r.Ticket.String(), RequestID: state.RequestID, Server: state.Server, Account: state.Account,
			Next: "Call pick_up_signature with this ticket. After the approval you have 15 minutes for it."}, nil
	})
	add(life, server, "pick_up_signature", fmt.Sprintf(pickUpText, int(maxWait.Seconds())), func(ctx context.Context, req *mcpsdk.CallToolRequest, in pickUpInput) (answer, error) {
		ticket, err := signask.ParseTicket(in.Ticket)
		if err != nil {
			return answer{}, err
		}
		wait := int(maxWait.Seconds())
		if in.WaitSeconds != nil {
			wait = max(0, min(wait, *in.WaitSeconds))
		}
		go showLife(ctx, req)
		signed, err := signask.PickUp(ctx, s, signask.Request{Ticket: ticket}, time.Duration(wait)*time.Second, nil)
		var unsigned *signask.Unsigned
		if errors.As(err, &unsigned) && unsigned.State != "" {
			out := answer{Status: string(unsigned.State), Message: unsigned.Text}
			if unsigned.Open() {
				out.Next = "Call pick_up_signature again with the same ticket."
			}
			return out, nil
		}
		if err != nil {
			return answer{}, err
		}
		return answer{Status: "signed", Line: signed.Line, Command: signed.Command, Account: signed.Account, RunsOnceUntil: signed.Until.Format(time.RFC3339),
			Next: "Send the line now, unchanged, as the whole remote command: ssh HOST 'LINE'. HOST is the server that you asked for."}, nil
	})
	add(life, server, "cancel_request", cancelText, func(ctx context.Context, _ *mcpsdk.CallToolRequest, in cancelInput) (answer, error) {
		ticket, err := signask.ParseTicket(in.Ticket)
		if err != nil {
			return answer{}, err
		}
		state, text, err := signask.Cancel(ctx, s, ticket)
		return answer{Status: string(state.State), Message: text}, err
	})
	return server
}

// add registers a tool. The context of call ends with life, and when call returns.
func add[In any](life context.Context, server *mcpsdk.Server, name, text string, call func(context.Context, *mcpsdk.CallToolRequest, In) (answer, error)) {
	mcpsdk.AddTool(server, &mcpsdk.Tool{Name: name, Description: text}, func(ctx context.Context, req *mcpsdk.CallToolRequest, in In) (*mcpsdk.CallToolResult, answer, error) {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		defer context.AfterFunc(life, cancel)()
		out, err := call(ctx, req, in)
		return nil, out, err
	})
}

// showLife tells a client that asked for progress that the call still runs.
func showLife(ctx context.Context, req *mcpsdk.CallToolRequest) {
	token := req.Params.GetProgressToken()
	for n := 1.0; token != nil; n++ {
		select {
		case <-ctx.Done():
			return
		case <-time.After(lifeSign):
			_ = req.Session.NotifyProgress(ctx, &mcpsdk.ProgressNotificationParams{ProgressToken: token, Progress: n, Message: string(approvalplan.AskWaiting)})
		}
	}
}

// Serve offers the tools for s over in and out until in or ctx ends.
func Serve(ctx context.Context, s signask.Signer, in io.Reader, out io.WriteCloser) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	err := NewServer(ctx, s, localWait).Run(ctx, &mcpsdk.IOTransport{Reader: input{in, cancel}, Writer: out})
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// input calls end when the agent has closed its side.
type input struct {
	io.Reader
	end func()
}

func (i input) Read(p []byte) (int, error) {
	n, err := i.Reader.Read(p)
	if err != nil {
		i.end()
	}
	return n, err
}

func (input) Close() error { return nil }
