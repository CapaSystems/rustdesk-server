# Tenancy hook

The tenancy hook lets one `hbbs`/`hbbr` pair serve several tenants that must not reach each other.
Each tenant has its own key pair. Its devices and its users' clients are configured with the
tenant's public key as **Key**. The server hands every key decision to an HTTP service you run,
which knows the tenants, their keys and which RustDesk IDs belong to whom.

The hook is off unless `TENANCY_URL` is set. Off, the server behaves exactly as upstream.

## Settings

| Variable | Description |
|---|---|
| `TENANCY_URL` | Base URL of the service, e.g. `http://tenancy.internal:8080/rustdesk`. |
| `TENANCY_TOKEN` | Sent as `Authorization: Bearer <token>` on every request. Required when `TENANCY_URL` is set. |

Set both on `hbbs` and on `hbbr`. With the hook on, `KEY` / `-k` is no longer used for validation
or signing. The service should only be reachable from the servers, not from the internet.

## What changes when the hook is on

| Where | Upstream | With the hook |
|---|---|---|
| Connection request to `hbbs` (punch hole or relay request) | The client's key must equal `KEY` | `authorize` with the key and the target ID. `unknown_key` is answered *key mismatch*; `deny` is answered *ID does not exist*, so a key learns nothing about other tenants' IDs |
| The target's signed ID and public key, sent to the connecting client | Signed with the server's key | Signed by the service with the key of the target's tenant. If signing fails the answer isn't sent, since a client without a valid signature would carry on unencrypted |
| Online-status query | Online state of each ID | Every ID reported offline: the query carries no key, so the server can't tell what the asker may see |
| Relay connection to `hbbr` | The key must equal `KEY` | `authorize` with the key alone; and the two legs of a session pair only when both present the same key |

Every failure refuses: the service unreachable, a timeout (3 seconds), a non-2xx answer or a
malformed body.

## Requests

Both are `POST` with a JSON body and `Authorization: Bearer <TENANCY_TOKEN>`, and must answer
`200` with a JSON body.

### `POST {TENANCY_URL}/authorize`

```json
{ "key": "<the key the client presented>", "id": "<target RustDesk ID>" }
```

`id` is left out for relay connections, where only the key is checked.

```json
{ "access": "allow" }
```

`access` is one of:

- `allow` — the key belongs to a tenant and, when `id` is given, the ID belongs to the same tenant.
- `unknown_key` — the key belongs to no tenant.
- `deny` — anything else, including an ID that belongs to another tenant or to none.

Any other value counts as `deny`.

### `POST {TENANCY_URL}/sign`

```json
{ "id": "<RustDesk ID>", "message": "<base64 bytes>" }
```

`message` is the serialized `IdPk` (the ID and the device's public key) the client verifies.
Sign it as given, with Ed25519, using the secret key of the tenant the ID belongs to, and return
the 64-byte detached signature:

```json
{ "signature": "<base64, 64 bytes>" }
```

Answer `{ "signature": null }` when the ID belongs to no tenant. The server appends the message to
the signature, which is the form RustDesk clients verify against their configured Key.

## Caching

Each server caches answers in memory: `allow` for 60 seconds, `unknown_key` and `deny` for 10
seconds, signatures for 60 seconds. A failed request isn't cached. So a revoked key or a device
moved to another tenant takes effect within a minute; restart the servers to apply it at once.

## Keys

A tenant's key pair is an ordinary RustDesk server key pair: the public key, base64, is what its
clients enter as **Key**; the secret key stays with the service. Changing a tenant's key means
reconfiguring its devices and clients with the new public key.
