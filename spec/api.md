# HTTP API

> **Status: version 1, draft for review, with [`vectors/sync-v1.json`](vectors/sync-v1.json) for the job vocabulary and
> error codes.** [`conventions.md`](conventions.md) defines the encodings.

Bridge listens on a private Docker network and publishes no host port; an ingress container (Caddy,
`cloudflared` or Tailscale Serve) carries traffic to it ([`operations.md`](operations.md)).

| Port | Served by | Carries |
|---|---|---|
| 8787 | front process | the phone API, the bank callbacks, the health check |
| 8788 | vault process, handed each connection unread by front | the admin page, through the ingress |
| 8789 | vault process, handed each connection unread by front | the admin page, from the host's own `127.0.0.1:8788` only |

Port 8789 exists only so that Bridge can tell the host's loopback from the ingress by the port a connection
arrives on. Inside the container both come from a Docker address, never from 127.0.0.1, so neither the address
nor a header could tell them apart. Bridge listens on 8789 only when `LNB_ADMIN_LOOPBACK` is `1`, and the ingress
never forwards to it ([`operations.md`](operations.md)).

## 1. Common rules

**Names.** On 8787 `Host` must be exactly `LNB_PHONE_HOST`, a name without a port: the phone API is always served on
443 ([`pairing.md`](pairing.md), section 2). `localhost` is accepted for `GET /healthz` only. On 8788 `Host` must be
exactly `LNB_ADMIN_HOST`. On 8789 it must be `localhost:8788` or `127.0.0.1:8788`, for an SSH tunnel. Any other
name answers `403 forbidden_host`. A request that changes something on the admin page must carry in `Origin` exactly
the origin of the name it came by: `https://` and `LNB_ADMIN_HOST` on 8788, and `http://localhost:8788` or
`http://127.0.0.1:8788`, matching its `Host`, on 8789.

**Client address.** On 8787 and 8788 Bridge reads exactly one header, the one its profile names: `X-Forwarded-For`
for `caddy` and `tailscale`, `CF-Connecting-IP` for `cloudflare`. The header must hold exactly one address. On 8789
no header is read, and every connection counts as one address, the host's own. IPv6 addresses count per /64.

**Headers.** Duplicate `Host`, `Content-Type`, `Content-Length`, `Authorization`, `Idempotency-Key`, `Range` and
`X-LNB-Signature` headers are refused. A route that takes no body refuses one. Every answer carries
`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` (`same-origin` on the
admin pages, so browsers send `Origin` on form posts without leaking a referrer to other sites), a restrictive
`Content-Security-Policy` and `Permissions-Policy`, `X-Frame-Options: DENY` and same-origin opener and resource
policies. No request header is ever logged.

**Bodies.** JSON bodies are canonical ([`conventions.md`](conventions.md), section 3) and sent as
`Content-Type: application/json`. A declared length above the route's cap answers `413 payload_too_large`; a body
that breaks its route's rules answers `400 invalid_request`.

**Errors.** Every error is a canonical body with one member, `{"error":"<code>"}`, and one of the codes in section 5.
Under `/v1/`, a path no route serves answers `404 not_found`, and a served path with another method answers
`405 method_not_allowed` with an `Allow` header.

**Phone authentication.** Every route under `/v1/` except `/v1/pair/complete` needs, in this order:

1. exactly one `Authorization: Bearer <token>`, the token as 43 characters of base64url, whose SHA-256 the gate
   lists: otherwise `401 unauthorized`;
2. no revoke marker for that pairing: otherwise `401 unauthorized`;
3. on a route that changes something, exactly one `X-LNB-Signature` that verifies with the pairing's signing key
   over the exact body ([`conventions.md`](conventions.md), section 6): otherwise `401 unauthorized`.

The phone reads `401` as "removed, or restored from a copy: pair again". Each route serves only the pairing its
token names.

## 2. Routes

| Route | Body cap | Success |
|---|---|---|
| `GET /healthz` | none | `200`, `{"status":"ok"}` |
| `POST /v1/pair/complete` | 2 KiB | `200`, signed pairing answer ([`pairing.md`](pairing.md)) |
| `GET /v1/sync/challenge` | none | `200`, signed challenge ([`unlock.md`](unlock.md)) |
| `POST /v1/sync` | 8 KiB | `202`, accepted body |
| `GET /v1/sync/{job_id}` | none | `200`, status body |
| `GET /v1/outbox` | none | `200`, signed manifest ([`outbox.md`](outbox.md)) |
| `GET /v1/outbox/{export_id}` | none | `200` or `206`, the `.lnx` file |
| `POST /v1/outbox/{export_id}/ack` | 1 KiB | `200`, `{"result":"stored"}` or `{"result":"settled"}` |
| `POST /v1/outbox/{export_id}/reject` | 32 KiB | as for `ack` |
| `GET /eb/callback` | none | Enable Banking's return; a constant page |
| `GET /gc/callback/{state}` | none | GoCardless's return; a constant page |
| `/ui/…` on 8788 and 8789 | 64 KiB | the admin page |

`GET /healthz` never starts a vault process. Everything not in this table answers `404`.

## 3. Sync

`POST /v1/sync` needs exactly one `Idempotency-Key` header, a UUID made by the phone for this sync, and the signature
with `op` `sync`. The body is the sync body ([`unlock.md`](unlock.md), section 7). Bridge answers:

```json
{"expires_at":"2026-12-02T12:12:30Z","job_id":"…","state":"queued"}
```

`expires_at` is 13 minutes 30 seconds after the job was accepted: the hard limit of the work, never extended.
[`unlock.md`](unlock.md), sections 8 and 9, say what is checked before `202` and how retries are answered.

`GET /v1/sync/{job_id}` answers from front's job record, also after the vault has closed, for a day:

```json
{"action":"none","delivery_id":"…","failure_class":"none","job_id":"…","state":"delivery_ready","terminal_at":"2026-12-02T12:01:40Z"}
```

Every member is always present. `terminal_at` is `null` exactly while the state is `queued` or `running`.
`delivery_id` names the delivery the job made, and is not `null` exactly in `delivery_ready`. A job of another
pairing, or one that is not known, answers `404 job_not_found`. The body is at most 2 KiB. It never holds bank,
account or transaction data.

### Job vocabulary

The declaration order of each list is normative.

```text
state         = queued | running | delivery_ready | no_changes | failed
failure_class = none | bank_attention_required | provider_unavailable | provider_rate_limited
              | bridge_rate_limited | fetch_incomplete | delivery_open | disk_full | rotation_owed
              | builds_paused | restored_copy | interrupted | internal
action        = none | retry_later | import_waiting | open_bridge_admin | free_disk_space
              | update_software | re_pair | check_bridge
```

| Failure class | Action | Meaning |
|---|---|---|
| `none` | `none` | complete |
| `bank_attention_required` | `open_bridge_admin` | a bank's consent needs renewing or its login failed |
| `provider_unavailable` | `retry_later` | the bank or provider could not be reached |
| `provider_rate_limited` | `retry_later` | the bank refused for rate |
| `bridge_rate_limited` | `retry_later` | the day's four bank contacts are used up |
| `fetch_incomplete` | `retry_later` | a limit left rows behind; another sync will get them |
| `delivery_open` | `import_waiting` | a delivery waits; import it first ([`outbox.md`](outbox.md)) |
| `disk_full` | `free_disk_space` | no room for twice the database plus one batch |
| `rotation_owed` | `check_bridge` | a root rotation is owed and can't run ([`storage.md`](storage.md)) |
| `builds_paused` | `update_software` | a reject named nothing; builds wait for a new version of Bridge or the app |
| `restored_copy` | `re_pair` | the outbox is newer than the database: a copy was put back |
| `interrupted` | `retry_later` | the vault process stopped before the job ended |
| `internal` | `check_bridge` | anything else; Bridge's log says what |

- `queued`, `running` and `no_changes` carry `none`. `no_changes` means every bank was checked and nothing new came.
- `failed` carries any class but `none`.
- `delivery_ready` carries `none` or one of the warnings `bank_attention_required`, `provider_unavailable`,
  `provider_rate_limited`, `bridge_rate_limited` and `fetch_incomplete`: the batches are valid and must be imported,
  and another sync is needed.

When several classes were seen, the first in this order is reported:

```text
internal, restored_copy, rotation_owed, disk_full, builds_paused, delivery_open, bank_attention_required,
fetch_incomplete, bridge_rate_limited, provider_rate_limited, provider_unavailable, interrupted, none
```

## 4. Downloads

`GET /v1/outbox/{export_id}` serves a batch that the current manifest lists for this pairing; any other answers
`404 not_found`. The answer is `application/octet-stream` with an `ETag` of the file's SHA-256 in base64url, in
quotes.

- At most one range per request, `bytes=a-` or `bytes=a-b`. Several ranges, or one outside the file, answer
  `416 range_not_satisfiable`. With `If-Range` that doesn't match the `ETag`, the whole file is sent.
- One download at a time per pairing: a new download request ends the running one.
- The deadline restarts with progress: a download ends after 60 seconds in which no byte could be sent, never at a
  fixed total. A slow connection is slower, never cut.
- Front reads the file in chunks of at most 64 KiB and checks the revoke marker before each. A marker ends the
  download.

## 5. Error codes

| Code | Status | When |
|---|---|---|
| `invalid_request` | 400 | a body, header or path that breaks the route's rules |
| `unauthorized` | 401 | a token, marker, signature or credential that fails |
| `pairing_refused` | 401 | a pairing MAC that does not match |
| `forbidden_host` | 403 | a `Host` that is not the port's name |
| `not_found` | 404 | no such route, export or manifest |
| `job_not_found` | 404 | no such job for this pairing |
| `pairing_not_open` | 404 | no `lnbridge pair` is waiting |
| `method_not_allowed` | 405 | a served path with another method |
| `bridge_busy` | 409 | a sync, rotation or pairing is running |
| `idempotency_conflict` | 409 | an idempotency key reused with another body |
| `out_of_order` | 409 | an acknowledgement or reject while a batch before it has no stored acknowledgement |
| `statement_conflict` | 409 | an acknowledgement of a batch whose reject is stored, or the other way round |
| `challenge_expired` | 410 | a challenge that is gone, replaced, used, or of an epoch that has ended |
| `payload_too_large` | 413 | a body above the route's cap |
| `range_not_satisfiable` | 416 | a range Bridge can't serve |
| `rate_limited` | 429 | a limit in section 6; with `Retry-After` |
| `internal_error` | 500 | anything else, such as an I/O error; Bridge's log says what |
| `unavailable` | 503 | the vault process can't start or can't open the vault (not set up, a torn copy: `lnbridge status` says which), or a statement arrives before the pairing's first manifest |
| `insufficient_storage` | 507 | no room to store an acknowledgement, a reject, a job record or a pairing |

The phone treats `410` as "read a new challenge and send again, without a second Face ID", and `500`, `503` and
`507` as "try again later". On `POST /v1/pair/complete` the phone stores nothing after any of them, and the owner
runs `lnbridge pair` again, which replaces whatever the failed attempt stored ([`pairing.md`](pairing.md), section 9).

## 6. Limits

| What | Limit |
|---|---|
| requests without a valid token, per client address | 30 a minute |
| requests with a valid token, per token | 120 a minute |
| failed pairing requests, per client address | 10 a minute |
| failed unlock requests with a valid signature, per challenge | 5, then the challenge ends |
| admin sign-ins, per client address | 5 a minute; never a lockout |
| admin connections handed to a vault process at once, on 8788 and 8789 together | 16 |
| vault processes started for the admin page | 6 a minute |
| addresses counted at once | 4,096; a full table drops its oldest entry |

A valid token has its own count, so strangers can't use up the phone's share. Only failures of signed requests count
against a challenge.

## 7. Bank callbacks

`GET /eb/callback` and `GET /gc/callback/{state}` take the browser back from the bank. They accept a state only while
the admin session that started it is open, answer the browser at once with a constant page, and finish with the
provider in the background. A callback whose state was spent less than ten minutes ago, on the same name, waits for
the first one's page and gets the same. Neither the query of `/eb/callback` nor the path of `/gc/callback` is ever
written to a log or a page, and the ingress must not log them either ([`operations.md`](operations.md)). The pages
link to no admin port.
