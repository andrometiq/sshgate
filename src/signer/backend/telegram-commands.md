# Telegram approval commands

The local signer's bot takes four queue commands: `/pending`, `/deny_all`,
`/cancel <handle>` and `/renotify <handle>`. Each one passes one gate first. The
sender must be the allowed user, in their private chat with the bot. The message
must not be forwarded, and it must not be a redelivery: commands queued before
the signer started are dropped while the poller drains its first batches. A
command that fails the gate changes nothing and is audited; any answer goes
only to the linked private chat, never to the chat the command came from.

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
on a `/deny_all` or `/cancel` button, receive a `not authorized` answer and a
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
request ID, in one message with one button under it. Requests that arrive later
are not in the snapshot. If the full list does not fit one message, the command
is refused ("too many pending requests to list in full") and the snapshot is
dropped; the list is never cut short. `/deny_all` with nothing pending says so,
and gives the number of older-style requests still waiting on their own cards. A
`/cancel` for a record that is already decided answers "already resolved". Each
refusal is audited as `deny_all_refused{<reason>}` or `cancel_refused{<reason>}`
(an ambiguous id as `command_refused{ambiguous_id}`), without the argument.

The button works once, only for the allowed user, only in the private chat, and
for five minutes. A snapshot lives in memory only: after a signer restart, the
button answers "snapshot expired — send the command again" and cancels nothing.
Every refused tap gets that same answer, and is audited as
`confirm_refused{<reason>}` (`unknown`, `expired`, `wrong_admin`,
`wrong_challenge` or `not_private`). A confirmed tap cancels each item on its
own, still bound to the plan the list showed. The reply groups the record
handles by outcome: canceled; not attempted, because the record was already
resolved, its plan changed, or the signer was recovering; or "outcome unknown —
check /pending" when the cancel may have landed.
