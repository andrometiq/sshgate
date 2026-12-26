# Approval views

The pending page reads both the legacy `pending` list and `v2_pending`. Each list
keeps its own continuation: a legacy offset and an opaque `v2_cursor`. Refresh
starts both lists again. The audit page also shows `v2_entries`, including the
advisory binding retained after details are pruned.

Request links use `?id=` for legacy requests and `?h=` for v2 record handles.
V2 pages render the stored `approvalreview` model as text, preserving its already
neutralized display. The detail response supplies the challenge and allowed
voting actions; a viewer who is not an operator gets none, so Approve and Deny
stay disabled for admins. Both planes send that challenge with each vote, and
send a TOTP code when step-up is required. A changed view reloads the challenge; a busy
response keeps it for an explicit retry and clears a spent step-up code.

An admin sees a Cancel control on a pending request's page (the detail response
carries `viewer_can_cancel`; the server enforces the admin role). The first click
arms it and the second posts `POST /ui/request/{id}/cancel` with `{}` for a legacy
row, or `POST /ui/v2/request/{handle}/cancel` with the reviewed `plan_hash` for a
v2 record. With step-up on, the cancel also sends the code box's code as
`step_up_totp`; a 401 "step-up required" shows the box and keeps the control
armed, so one more click sends. One verified code covers that session's
cancels for five minutes. As for votes, the box clears after every answer
except "busy — retry", and a busy answer keeps the control for an explicit
retry. On the pending page an admin also has "Deny all pending": it lists the
pending v2 requests first, and one confirmation cancels exactly those.

While the signer still prepares a request (its AI advice is not there yet), the
signer allows only Deny. The page says so and loads itself again until Approve
works.

Approved v2 records show their execution view on the request page,
labelled `client-reported` (from the executor's claim or final report) or
`signer-derived` (expired unclaimed, not executable, or unreported).

The clients page lists the machines from `GET /ui/clients` and revokes one with
`POST /ui/clients/{id}/revoke`. A click on Revoke opens a panel that says what
ends; the revoke itself always sends a fresh code or passkey proof. The page
can't add a machine or change a key. When the detail response of a request
carries `viewer_approval_ignored`, it is the viewer's own machine: Approve is
disabled, a line says why, and Deny stays.

The servers page lists the signer's own server list from `GET /ui/servers` and
takes an entry off it with `POST /ui/servers/{name}/remove`. It sends the
`revision` of the list it shows, so the signer refuses a page that is out of
date. With step-up on, each removal sends a fresh code or passkey proof. The
panel before a removal and the result after it depend on `checks`: while server
names are not checked, a removal ends only the
server's read leases. The panel also names the other
listed servers that share a host key with the chosen one. A server gets onto the
list only by an approved enrollment. The request page and the audit page then
show the outcome, because an approved enrollment can still have changed nothing.

The review ends with the plan's `closing` lines under "From the signer", after
the model's text.

Pages hide elements with the `hidden` attribute only. `app.css` makes it beat every
class that sets `display`; don't override that rule.

Run `make test-refapp-js` for the browser adapter and page tests. They use a DOM
stub that rejects HTML insertion and a same-origin fetch stub; no network is used.

Legacy commands whose displayed text differs from the original bytes carry the
display-redacted warning beside each affected command. If a command display
fails, Approve is disabled and the server refuses approval with HTTP 409 and an
inert `vote_refused{display_unavailable}` audit entry. Deny remains available.

`test/legacy-display-mutations.py` checks the display guards using Go overlays
and temporary browser assets. Set `TEST_LOCK` to the shared test lock and
`GOCACHE` to a writable cache before running it from any directory.
