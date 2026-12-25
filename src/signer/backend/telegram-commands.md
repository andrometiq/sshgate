# Telegram approval commands

The local signer's bot takes four queue commands, `/pending`, `/deny_all`,
`/cancel <handle>` and `/renotify <handle>`, two for what is already approved,
`/live` and `/revoke <handle>`, and `/servers [<name>]` for the signer's own
server list. Each one passes one gate first. The
sender must be the allowed user, in their private chat with the bot. The message
must not be forwarded, and it must not be a redelivery: commands queued before
the signer started are dropped while the poller drains its first batches. A
command that fails the gate changes nothing and is audited; any answer goes
only to the linked private chat, never to the chat the command came from.
While the linked chat is not the allowed user's private chat, every command is
refused before it does anything, with one log line and an audit entry
`<command>_refused{no_private_chat}`; send `/start` there again. Replies show no
link preview, since they can quote agent text.

## Gate refusals

The approval command gate silently counts `wrong_user` and `not_private` refusals.
It sends no response and writes no per-message audit entry. After one elapsed
minute, the poller writes one audit summary and one log line with the total and
per-reason counts. The next poll iteration flushes a due summary, including when
no more commands arrive; a stalled poll can delay it. Unflushed counts are
process-local and are lost on shutdown.

Authenticated private-chat refusals (`forwarded`, `redelivered` and
`unknown_command`) share a limit of one audit entry and one linked-DM reply per
elapsed minute. Excess refusals are silently dropped. This bounds their use of
the notification queue. Only `redelivered` sets the audit replay flag. Registered
commands that pass the gate do not consume this refusal budget.

The legacy `/start` handler silently counts well-formed wrong-user messages in
the same summary. Its allowed-user linking behavior is unchanged.

Callback taps retain their existing handling: unauthorized taps, on a card or
on a `/deny_all`, `/cancel` or `/servers` button, receive a `not authorized` answer and a
per-tap log entry. This remains an accepted
limitation for operator-linked legacy group chats; the callback-binding
carry-forward tests pin these answers.

## `/renotify <handle>`

`/renotify` is the only way to resend an approval notification whose delivery
is `uncertain` after a restart. It passes the gate above (allowed user, private
chat, not forwarded, not redelivered) and takes the record handle that every
review part and `/pending` show. A `request_id` works only when it matches
exactly one record; otherwise the reply is "ambiguous id — use the handle from
/pending" and nothing changes. While the lifecycle is recovering, every
`/renotify` answers "signer recovering — try again".

An accepted `/renotify` commits one change: the record's notification
generation rises and every card is retired, so old buttons answer "card
updated — tap again". A new review burst and one card follow from that commit,
even across a crash. It is refused while a resend is already pending, while a
send is in progress, once the request is decided, and after the record's eight
bursts. Each refusal after the gate is audited as `renotify_refused{<reason>}`
(an ambiguous id as `command_refused{ambiguous_id}`, the gate's family)
without the command's argument, and the reply goes only to the linked DM.

A signer that stopped between sending a card and recording it leaves a card whose
buttons never count, as its message ID is not on record. The request still waits.
A tap on that card says that the signer stopped while it sent the card, and
points to `/renotify`. An older-style (v1) request lives in memory only, so a stop
ends it for good. A tap on its card says that the card is closed and that the
request must be sent again if it is still needed. The signer gives the same answer
for any card that it no longer knows.

## `/pending`

`/pending` lists what waits for a decision, oldest first, and changes
nothing. It passes the same gate. New-path records come first, each with its
record handle, kind, the first 16 hex digits of its plan hash, its request ID
and a reason excerpt. Older-style (v1) requests follow, each with its card
handle, kind, the time left in its window, its request ID, the requesting
local user and, for a command request, the first command's SHA-256 prefix and
reason excerpt; they are decided on their own card. Two principals' records
with one request ID are two items with different handles.

The reply is one message: at most 20 items, and fewer when long reasons fill
the message, with a "Not shown" count for the rest. Every agent- or
client-controlled field is neutralized and cut to a bounded excerpt. While the
lifecycle is recovering the reply is "signer recovering — try again", audited
as `pending_refused{recovering}`; a listing is not audited.

## `/deny_all` and `/cancel <handle>`

Both pass the same gate and cancel only new-path records. Older-style (v1)
requests are never included: they expire within five minutes and are denied on
their own card. `/deny_all` takes a snapshot of every pending new-path record;
`/cancel` takes a snapshot of the one record its handle names. A `request_id`
works only when it matches exactly one record, as for `/renotify`.

The reply lists every item in the snapshot by record handle, with its kind and
request ID, numbered, with one button under the last item. A long list comes in
parts, "(part 1 of 3)" and so on, sent in order as one burst that waits out
Telegram's rate limits within its 60-second budget. When Telegram has asked the
chat to wait, every burst (cards included) starts after that wait, held to at
most ten minutes, so a long wait fails the burst that met it, not the ones
queued behind it. All 256 live records fit in at most seven parts, even with the
longest kind and request ID. A list past twelve parts is refused ("too many
pending requests to list in full") and its snapshot dropped; the list is never
cut short. If the parts fail to send, the snapshot is dropped too, and one line
says so: "Could not send the full /deny_all list, so nothing was canceled — send
the command again." Requests that arrive later are not in the snapshot.
`/deny_all` with nothing pending says so, and gives the number of older-style
requests still waiting on their own cards. A `/cancel` for a record that is
already decided answers "already resolved", and for an older-style card handle,
"decide it on its own card". Each refusal is audited as
`deny_all_refused{<reason>}` or `cancel_refused{<reason>}` (an ambiguous id as
`command_refused{ambiguous_id}`), without the argument.

The button works once, only for the allowed user, only in the private chat, and
for five minutes from the command. A snapshot lives in memory only: after a
signer restart, the button answers "snapshot expired — send the command again"
and cancels nothing. A tap from anyone else gets "not authorized" and a log
entry, as on a card; a tap with malformed data gets "invalid request". Every
other refused tap gets "snapshot expired — send the command again", cancels
nothing and is audited as `confirm_refused{<reason>}` (`unknown`, `expired`,
`wrong_admin`, `wrong_challenge`, `not_private`, `wrong_user` or
`no_private_chat`). When the snapshot is gone (`unknown` or `expired`), the tap
also removes the button, so a spent button is audited for the taps made before
it disappears, not forever.

A confirmed tap cancels each item on its own, still bound to the plan the list
showed. The message that carried the button changes to "Confirmed — Canceled N
of M. Report below." with the button removed, and the report follows, in parts
if long; if it cannot be sent, one line gives the count and says to send
/pending. It groups the record handles by outcome: canceled; not attempted,
because the record was already resolved, its plan changed, or the signer was
recovering; or "outcome unknown — check /pending" when the cancel may have
landed. Each canceled record's card is then edited, best effort, to "Approval:
canceled" with its buttons removed.

## `/live` and `/revoke <handle>`

`/live` lists what is approved and still works: standing grants, requests that
nobody has picked up yet, and those whose signatures haven't expired. Each has a
button that revokes it at once, without a second question. `/revoke <handle>` does
the same for one of them, by the handle that `/live` shows, or by its `request_id`
if that fits only one.
"already not live" means that there is nothing left to end.

A revoke stops new signatures. One that was handed out before works until it
expires, at most 330 seconds.

`/live` also says who reads, as "Reads with a lease: web-1, db-1.", with one
button, "Stop reads", also while nothing else is live or the signer is recovering. These are
the servers for which somebody holds a read lease; a restarted signer has
forgotten them. A server without `lease.pub` needs no lease: its reads don't
show here and nothing here stops them. After "Stop reads" the signer hands out no more leases, also
after a restart, until somebody taps "Allow reads". Leases that are out already
end within 15 minutes, and grants go on: the answer says how many are live. An
old "Allow reads" doesn't end a later stop. Both buttons work only for the
allowed user in the private chat. A stop is the empty file `reads-stopped`
beside the signing key; if the signer can't look at it, reads are stopped.

## `/servers` and `/servers <name>`

`/servers` says whether the signer checks server names and lists what is on its
own server list, one line per server: name, account and address, and `read-only`
where it applies. It sends at most twelve messages and ends with "and 620 more"
when the list is longer. A signer that can't read its list says why; until
somebody repairs the file it signs nothing.

`/servers web-1` shows that one server with every host key, who enrolled it and
when, and one button, "Remove web-1". Enrolling needs a card that a client asks
for; removing is only possible here, so no agent can do it. The button works
once, for five minutes, only for the allowed user in the private chat, and only
while the server is still exactly as the message showed it: after any change it
answers "the list changed — send the command again".

While the signer checks server names, a removal ends every open request and
grant that names the server. The answer says how many, and until when (UTC) a
signature handed out before can still work, at most 330 seconds. While it checks
no names, those requests and grants stay and the server still gets signatures;
the message with the button and the answer say so. In both cases the server gets
no more read leases.

If another account of the same machine (the same host key) stays on the list,
the message names it: signatures that name no account still work for the removed
one until its gate is removed.

After a write whose result the signer doesn't know, it answers "Outcome
unknown. Send /servers web-1 to see whether it is still listed."; after one that
failed for certain, the server is still listed.

A removal is audited as `approval-server_removed{web-1}` with the operator, the
account and the host keys, one with an unknown outcome as
`approval-server_removal_uncertain{web-1}`. A refused command or tap is audited
as `servers_refused{<reason>}`.
