# Authenticated `cache_salt`

SGLang namespaces its radix cache by the `cache_salt` string on
`/v1/chat/completions`. A salt the gateway can choose, or replay next to a
different prompt, lets that gateway probe which prefixes are already cached.
This proxy therefore never forwards a client salt on the sealed path. It
checks a MAC over the ciphertexts and replaces the salt with a value only
this process can derive.

Nothing in this path is logged: not the salt, the MAC, `k_enclave`, or any
message byte.

## Wire format

On a request that carries E2EE headers (`X-Signing-Algo` and
`X-Client-Pub-Key`):

| Field | Meaning |
| --- | --- |
| `cache_salt` | The plaintext salt, encrypted with the same E2EE field encryption as message content. v1/v2 use empty AAD. v3 uses the field label `cache_salt`. The ciphertext is the hex string this proxy already uses for other fields. |
| `cache_salt_mac` | 64 hex characters (case insensitive, no `0x` prefix) of HMAC-SHA256. The HMAC key is the UTF-8 bytes of the plaintext salt. The HMAC data is the canonical transcript below. |

`cache_salt_mac` is removed before the body is forwarded. The engine salt is
always a 64-character lowercase hex string.

## Canonical transcript

The transcript is computed from the JSON **after parsing**, before any field
is decrypted. Each included value is the UTF-8 bytes of the JSON string
(the hex alphabet as it appears in the string, case preserved), not the
decoded ciphertext. A JSON escape is unescaped by the parser first; a normal
hex ciphertext has none.

A value is included only when it is a JSON string whose UTF-8 length is
greater than 0. Missing keys, `null`, numbers, arrays, objects, and empty
strings are skipped. There is no field tag and no message separator: order
is the only structure.

Each included string is encoded as

```text
u32be(byte_length) || utf8_bytes
```

`byte_length` must fit in a `u32`. A longer string is treated as an invalid
MAC (the request still runs, with a fresh salt).

### Chat (`/v1/chat/completions`)

Walk `messages` in order. Skip elements that are not objects. For each
message object, append these fields in this order (the same order
`decrypt_chat_message_fields` decrypts them):

1. `content`
2. `reasoning_content`
3. `reasoning`
4. `audio.data`, when `audio` is an object
5. `refusal`
6. `name`
7. For each `tool_calls[]` element in order, when `function` is an object:
   `function.arguments`, then `function.name`
8. When `function_call` is an object: `arguments`, then `name`

If `messages` is missing or not an array, the transcript is empty.

### Text completions (`/v1/completions`)

There is no `messages` array. The transcript is the `prompt` string, or each
non-empty string in a `prompt` array, in order, with the same length prefix.
Token-id entries are skipped. Other shapes contribute nothing.

## What the proxy does

`k_enclave` is loaded once at startup from dstack `GetKey` on
`DSTACK_SOCKET_PATH`:

- path `cache-salt/v1`
- purpose `cache-salt`

The guest agent mixes the path and purpose with the app id, so every replica
of this CVM shares the key and a restart keeps it. The HMAC key is the
decoded key bytes, unmodified. The SDK asks dstack for a secp256k1 scalar
(32 bytes). If the socket is missing, `GetKey` fails, or it does not answer
within 5 seconds, the process generates a random 32-byte key and logs a
warning that does not include the error text. That fallback changes every
restart, so prefix cache does not survive a restart without dstack.

### Sealed requests

The MAC is checked against the ciphertexts **before** decryption, with a
constant-time compare of the 32-byte digests.

When the MAC is present and valid, the engine receives

```text
hex(HMAC-SHA256(k_enclave, "sealed" || salt_utf8))
```

`"sealed"` is the six ASCII bytes `73 65 61 6c 65 64`. `||` is raw
concatenation, with no length prefix. `salt_utf8` is the UTF-8 of the
decrypted salt string.

The client public key is not an input. The client adapter (sealNear) mints a
fresh reply key on every request, so a salt bound to that key would change
every turn and the prefix cache would never hit. The key is also sent in
`X-Client-Pub-Key`, which the gateway already sees, so binding to it would
not hide the namespace. A verbatim replay of the user's whole sealed request
(the same ciphertexts, the same salt, the same MAC) is the same namespace,
which tells the gateway nothing it did not already send.

Otherwise the proxy strips any client salt and sends a fresh 32 random bytes,
hex-encoded, so the request does not share a cache entry:

- MAC missing, not 64 hex characters, or not equal to the recomputed MAC
- `cache_salt` missing, not a string, empty, or not decryptable when a MAC was sent
- `cache_salt` decrypts (it was a ciphertext) but no MAC was sent

A request is not rejected for a bad MAC. Cache sharing is simply withheld.

### Transition flag

`ALLOW_PLAINTEXT_CACHE_SALT` defaults to on (`1`, `true`, `yes`; unset or
blank is on; anything else is off).

When it is on, a **plaintext** `cache_salt` on a sealed request that has
**no** `cache_salt_mac` is accepted and passed through the plaintext
derivation below (`"plain" || salt`). A 64-character hex string is that
plaintext salt: it is the characters the caller sent, not a decoded 32-byte
value, and it is too short to be a v2 ciphertext. A value that decrypts is
not plaintext. When the flag is off, that plaintext salt is dropped and
replaced with a fresh random salt.

A salt the gateway has seen in the clear therefore cannot be reused, even
inside a later MAC, to land in the sealed namespace. Clients that move from
plaintext to sealed should start a fresh salt rather than reuse the old
string: the two domains do not share cache entries.

The flag does not accept a plaintext salt that is accompanied by a MAC, and
it does not accept an encrypted salt that has no MAC.

### Unsealed requests

No E2EE headers. The existing direct-caller binding still runs first: an
`sk-` caller gets the organization/workspace digest from `cache_salt::apply`,
and a config-token caller's string salt is left as they sent it (or absent).

A string salt is then replaced with

```text
hex(HMAC-SHA256(k_enclave, "plain" || salt_utf8))
```

`plain` is the five ASCII bytes `70 6c 61 69 6e`. A config-token caller that
omitted `cache_salt` still gets no field. The `"plain"` prefix is what keeps
a plaintext caller out of a sealed caller's namespace: the sealed input
starts with `sealed`, not those five bytes. A 64-character hex salt is
accepted as that string, the same characters the proxy took as the client's
salt before this derivation existed.

`cache_salt_mac` on an unsealed request is removed and ignored.

## Responses

On the sealed path (chat and text completions, JSON and SSE) the proxy
deletes `usage.prompt_tokens_details.cached_tokens` before the body is
returned. `prompt_tokens`, `completion_tokens`, and `total_tokens` stay in
the clear for billing. `audio_tokens` stays. If `prompt_tokens_details`
becomes empty, that object is removed too.

The field is removed, not encrypted. The usage report is built from the
upstream body before this deletion, so the proxy's own `cache_read_tokens`
accounting is unchanged. Unsealed responses are unchanged.

## Test vectors

HMAC-SHA256. The implementation matches RFC 4231 test case 1: key twenty
bytes of `0x0b`, data `Hi There`, MAC
`b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7`.

### Transcript A

Salt `salt-1`. One message, `content` = `aabbccdd`.

```json
{"messages":[{"role":"user","content":"aabbccdd"}]}
```

Transcript hex `000000086161626263636464`.

MAC `4ab10f4b28401124d8fd8a139c0fe1ed15375ef47815a94c73c201ffa7dff28c`.

### Transcript B

Salt `another-salt`. `content` then `reasoning_content` on the first message,
then `content`, then `tool_calls[0].function.arguments`, then
`function.name`.

```json
{"messages":[
  {"role":"user","content":"aa","reasoning_content":"bb"},
  {"role":"assistant","content":"cc","tool_calls":[{"function":{"arguments":"dd","name":"ee"}}]}
]}
```

Transcript hex
`000000026161000000026262000000026363000000026464000000026565`.

MAC `f806ad55b485a6839bf09813490a411a6f96d0d969d3af16363e263b7be2b699`.

### Transcript C

Salt `salt-1`. `"messages": []`. Transcript is empty.

MAC `a51a0f5bb57dea9e3d7b35d409866234dfa63aa4d89c6b694bb19caca75a0ec5`.

### Derived engine salts

`k_enclave` is 32 bytes of `0x11`. Salt UTF-8 is `user-salt`.

| Input | Engine salt |
| --- | --- |
| Sealed (`sealed` \|\| `user-salt`) | `0125a90444a9b10d9689ded1ef1870c62e9ff682a3ccbf4acd98fd3b3d76b272` |
| Unsealed (`plain` \|\| `user-salt`) | `e296e62248d1ef9bc6c8576574e05b84fa0d8b83297c57d73a90d9022ea33608` |
| Plaintext, salt `ab` repeated to 64 hex characters | `82c635bab86d5de3cc22bf3962e29ad3d0d3832a72ef0e8a9bd5e4ef53f24a74` |

The sealed row and the unsealed row differ. The 64-hex row is
`HMAC(k_enclave, "plain" ||` the 64 characters`)`, not the HMAC of the
32 bytes those characters decode to (`7a5bad3beb418ecf72b98ccd570a9dfc5469d502612522854eff38a95e97dc18`).
