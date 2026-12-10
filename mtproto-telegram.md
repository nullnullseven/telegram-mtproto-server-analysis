# What User Data the MTProto Server (Telegram Protocol) Stores

> I set up a [gramsrv](https://github.com/iamxvbaba/gramsrv) server, an implementation of the MTProto protocol, in rootless podman. The server was built from the project's sources at commit `c70961b`: Go, Postgres, Redis. Then two test accounts went to work. They logged in with a real key exchange, over an encrypted channel, using the same protocol layer (229) that Telegram clients use. Messages traveled through a genuine network path, after which I inspected the database and the source code. Deletion, editing, and history clearing were verified with a live experiment. The key exchange, packet format, the prime used for secret chats (verified against the official value), and client behavior all match the real Telegram server. However, the production Telegram server is closed-source, and nobody outside knows how it stores data. Therefore, everything below describes how an MTProto server built according to the official Telegram documentation behaves. The Telegram clients from the [OwpenGram](https://github.com/owpengram) project are fully functional both with the `gramsrv` server and with the real Telegram server.

## TL;DR

| Question | Answer |
|---|---|
| Can the operator read cloud chats? | Yes, the text sits in the database in plaintext |
| Does "delete for everyone" erase the data? | No, it just sets `deleted = true`; the text remains |
| Does clearing history erase the data? | No, the same thing |
| What actually gets erased? | Only the old text upon **editing** |
| Can the server read secret chats? | No, it doesn't hold the key |
| Are secret chats deleted from the server? | No, ciphertext and metadata are stored indefinitely |
| Are device keys stored encrypted? | No, 256 raw bytes in `auth_keys.body` |
| Are reactions erased? | The reaction string yes, the preference counter no |

## 1. Cloud messages

Every private message is stored on the server in **three** rows:

| Table | Purpose |
|---|---|
| `private_messages` | the shared record |
| `message_boxes` (owner = sender) | the sender's copy |
| `message_boxes` (owner = recipient) | the recipient's copy |

Test: 4 messages produced 4 rows in `private_messages` and 8 in `message_boxes`. That is, every cloud message is stored on the server in three copies. Groups, channels, and bots use the same "box."

### Deletion, clearing, editing (experiment)

Phase 1: four messages, one edited, one deleted with `revoke`. Phase 2: `messages.deleteHistory` with `revoke = true`.

After phase 1:

| Message | `deleted` | `body` |
|---|---|---|
| `KEEP` | `f` | original |
| `EDIT` | `f` | **new text only** |
| `DEL` | `t` | original |
| `CLR` | `f` | original |

After phase 2: **all** rows have `deleted = t`, the texts are unchanged, `private_messages` untouched.

What the code says:

- `queries/message.sql` (`DeleteMessageBoxesByIDs` and related queries) only does `SET deleted = true`.
- `UpdatePrivateMessageEdit` and `UpdateMessageBoxEdit` overwrite `body`. There are no revision tables.
- `message_delete.go:305` for the sender writes only `sender_delete_pts`, `sender_delete_date`, `sender_delete_message_ids`.
- `materializeHistoryClearAnchor` wipes `body`, but only on the service record "history cleared," not on actual messages.

### TTL for regular messages

`ClaimExpiredPrivateMessages` (`internal/store/postgres/history_ttl.go`) selects rows with `expires_at > 0 AND expires_at <= now AND NOT deleted` and returns a `DeleteMessagesRequest{Revoke: true}`. It is invoked by `internal/rpc/expiry_dispatcher.go`. The request then follows the same path as regular deletion — that is, a soft one.

## 2. Secret chats

### What the server sees and stores

- Key exchange follows a Diffie–Hellman scheme with the official 2048-bit prime, `g = 3` (`internal/app/phone/dh.go`; the prime was verified byte-by-byte against the official one).
- The server stores `g_a`, `g_b` (256 bytes each) and the `key_fingerprint` sent by the client. Private values and the key itself never appear on the server.
- Key substitution (MITM) is caught only by the client, via fingerprint comparison.

### The queue as an archive

The `encrypted_message_queue` table (PK `(receiver_auth_key_id, qts)`) stores every message in full. Acknowledging receipt does the following (`AckEncryptedMessages`, `internal/store/postgres/encrypted_queue.go`):

```sql
INSERT INTO secret_qts_watermarks (auth_key_id, confirmed_qts) VALUES ($1,$2)
  ON CONFLICT (auth_key_id) DO UPDATE
  SET confirmed_qts = GREATEST(secret_qts_watermarks.confirmed_qts, EXCLUDED.confirmed_qts),
      updated_at = now();
UPDATE encrypted_message_queue SET acked = true
  WHERE receiver_auth_key_id = $1 AND qts <= $2 AND NOT acked;
```

- In the production code there is **no** `DELETE` against `encrypted_message_queue`, `encrypted_state_events`, `encrypted_state_event_delivery`, `secret_qts_watermarks`. The only mention of deletion appears in tests.
- The schema contains no SQL cleanup functions (`pg_proc`: 0 rows matching `secret|encrypted|prune|purge|gc|expire`).
- Migration `0086_auth_key_protocol_expiry` merely checks that temporary keys are not referenced in these tables. Its comment states outright that the links to `auth_keys` are absent deliberately: the tables store "historical delivery facts."
- `discard` (`DiscardSecretChat`) changes `state` to `'discarded'` and records an event. The ciphertext, `g_a`, `g_b`, and the fingerprint remain.
- `encrypted_state_events` stores `target_user_id`, `target_auth_key_id`, `chat_id`, `event_type`, `max_date`, `date`. No content — these are markers like "read."
- The self-destruct timer lives inside the ciphertext. The server neither sees it nor enforces it.
- `messages.reportEncryptedSpam` saves a snapshot of six service fields (`encryptedChatEvidenceV1`). Message bodies are not included in the report (verified in the code).

### Threat model

The private DH values exist only on devices, so the server can decrypt nothing. But the ciphertext, `g_a`, `g_b`, and metadata (who, with whom, when, volume) sit there indefinitely. This is a "harvest now, decrypt later" risk: if a device or backup is compromised, the entire past correspondence becomes available.

## 3. Device keys

`internal/store/postgres/authkey.go`: `Save` writes `k.Value[:]` into `auth_keys.body` **as is**, 256 bytes. `Get` updates `last_used_at` on every access. Consequences:

- Anyone reading the database or a dump obtains the keys of **all** sessions.
- The key allows impersonating the device and decrypting recorded traffic (unless temporary PFS keys were used).
- Login codes from account 777000 sit in `private_messages` in plaintext; they can be used to break into someone else's account.
- IPs and device data are stored in `authorizations`.

## 4. Reactions

- The server knows who placed which reaction on which message and when — all in plaintext.
`private_message_reactions` (`channel_message_reactions` for channels and groups) contains: who placed it (`user_id`), on which message, which reaction (`reaction_value`), when (`reaction_date`, `created_at`, `updated_at`), and in which order it was chosen (`chosen_order`).
- Removing a reaction deletes its row, but the user's separate "taste journal" (`user_top_reactions` and `user_recent_reactions`) only ever grows: react with 👍 and unreact, and the count stays 1; a second like makes it 2.
- Deleting a message (even with `revoke`) does not delete the reaction row: the reaction remains attached to the flagged message.
- The counter is erased only along with the account.
- The server sees the `saved_message_reaction_tags` labels the user attaches to saved messages.

Reproduction:

Phase 1: the test user's 👍 reaction was recorded in all three tables. In `user_top_reactions` `reaction_count = 1`, and `user_recent_reactions` had one row as well.

Phase 2 (removal): the row in `private_message_reactions` disappeared — removal is honest. But `user_top_reactions` and `user_recent_reactions` stayed as they were: `reaction_count = 1` and the 👍 record in place.

Phase 3 (message deletion): nothing in the "taste journal" changed.

### Conclusion

An MTProto server poses a serious privacy risk to users. Do not use Telegram for private correspondence.

Also see https://www.whonix.org/wiki/Telegram
