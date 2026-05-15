# AI_NOTES.md – AI Collaboration Log

## Overview

Claude (claude-sonnet-4-20250514) was used throughout this project for scaffolding, code review, and documentation. This file documents honestly where AI helped, where I caught mistakes, and where I had to push back.

---

## What Claude wrote end-to-end

**Approach A (`approach-a-tls-mtls/`)**

I described the goal — mutual-TLS streaming sender/receiver — and Claude produced the initial scaffold for both `sender.py` and `receiver.py`. The structure of `_build_ssl_context()`, the `HEADER_FMT` struct, and the `_recv_exact` helper all came from Claude's first draft. I then reviewed every function against the TLS docs and tightened the cipher restriction to `ECDHE+AESGCM:ECDHE+CHACHA20` (Claude's default was broader). `make_certs.py` was also Claude's draft; I added the SAN extension for `127.0.0.1` after the initial test run failed hostname verification.

**Approach B (`approach-b-encrypted-envelope/`)**

Claude drafted the wire-protocol comment block at the top of `sender.py` first, which I used as a spec for both sides. The HKDF derivation call and the per-chunk associated-data pattern (`b"chunk:" + session_id + idx.to_bytes(8, "big")`) were Claude's suggestions. I confirmed each against the `cryptography` library docs before keeping them.

**`common/hash_file.py`**

Claude wrote this from scratch after I said I needed a streaming SHA-256 utility that also auto-compares two files if exactly two arguments are given. I added the exit-code logic.

---

## Where Claude proposed something insecure and I caught it

**Concrete example – CBC with no MAC (Approach B first draft)**

When I first asked Claude for application-layer encryption, it generated code using `AES-CBC` with `PKCS7` padding and then computed an `HMAC-SHA256` over the ciphertext. The arrangement was technically "encrypt-then-MAC", but Claude's implementation derived the MAC key by doing `sha256(session_key)` — reusing key material without a proper KDF for the MAC key. This is a well-known pitfall: encryption and MAC keys must be independent.

I flagged this: *"You're deriving the MAC key by hashing the encryption key directly. That breaks the independence assumption. Can we just use an AEAD primitive instead so we don't have to manage this?"* Claude agreed and rewrote chunk encryption to use `ChaCha20Poly1305`, which handles both confidentiality and authenticity atomically. This is the version in the final submission.

As a secondary issue, Claude's original CBC draft used a single IV generated once per session and incremented as a counter — effectively deterministic-nonce CTR semantics bolted onto CBC, which is wrong (CBC IVs must be unpredictable, not just unique). Switching to ChaCha20-Poly1305 with per-chunk `os.urandom(12)` nonces eliminated this class of mistake entirely.

---

## Resumability — a feature I directed Claude to add

Neither approach had resumability in Claude's initial drafts. After the first working transfers I realized that the spec explicitly required fail-safe behavior on a mid-transfer drop and that a 4 GB transfer over a lossy link genuinely needed resume support, not just a clean error. I went back to Claude with a specific requirement:

> *"The receiver needs to be able to pick up where it left off if the connection drops. For Approach A, the simplest thing is a byte offset — the receiver tells the sender how far it got and the sender seeks there. For Approach B it's trickier because the chunk boundaries are fixed and the session key has to be the same across reconnects. Think through both designs before writing any code."*

Claude's response for Approach A was clean: write incoming data to `<out>.partial`, track its size as the resume offset, send that offset to the sender in a post-header handshake (8-byte big-endian uint), and rename to the final path only after SHA-256 verification. That matched what I had in mind and I accepted it.

For Approach B, Claude's first instinct was simpler but wrong: it proposed regenerating the ephemeral X25519 key on each reconnect and just telling the receiver which chunk to start from. I caught the problem immediately — if the sender generates a new ephemeral key, it derives a different session key, and the receiver can no longer decrypt the partial chunks it already wrote. I pushed back:

> *"If you regenerate the ephemeral key the session key changes. The receiver's partial file is encrypted under the old key. You need to persist the original ephemeral key — or equivalently, persist the derived session key — so the second connection uses the exact same key material."*

Claude then proposed the dual-sidecar design that's in the final code: a `.sftb_session` file on the sender (storing `session_id`, `eph_pub_raw`, and `session_key` as hex) and a `.sftb_resume` file on the receiver (storing `session_id` and the last committed `chunk_idx`). On reconnect the sender reloads the sidecar and sends the same `eph_pub` in the session header; the receiver matches `session_id`, sends back `chunk_idx`, and the sender seeks the source file to `chunk_idx * CHUNK_SIZE`. The sidecar files are deleted on successful completion. I also specified that the receiver should checkpoint `.sftb_resume` every 16 chunks (not every chunk) to limit fsync overhead — Claude had originally proposed checkpointing after every single chunk, which would have been noticeable drag across a 4 096-chunk transfer.

---

## One thing Claude did better than expected

Once I forced Claude to properly think through the Approach B resume design (after pushing back on the ephemeral-key regeneration mistake), the resulting dual-sidecar scheme was more robust than I would have designed on my own. Claude independently pointed out that the session-ID mismatch path — where the sender starts a fresh session but the receiver still has a partial from the old one — needed explicit handling: discard the old partial and start from zero rather than trying to splice two different sessions. That edge case was not in my original requirement and would have been a subtle bug if left unhandled.

---

## One thing Claude did worse than expected

**Cert SAN handling.** Claude's first version of `make_certs.py` generated certs without a Subject Alternative Name extension. Python's `ssl` module (since 3.7) requires a SAN for hostname verification and ignores the Common Name. The sender immediately threw:

```
ssl.SSLCertVerificationError: hostname 'localhost' doesn't match …
```

Claude's first instinct when I reported this was to suggest setting `ctx.check_hostname = False` — which would have silently defeated authenticity entirely. I pushed back: *"That defeats the point of mutual TLS. We need to add the SAN extension to the cert, not disable hostname checking."* Claude then corrected `make_certs.py` to include `SubjectAlternativeName` with both `DNSName("localhost")` and `IPAddress("127.0.0.1")`. The lesson: Claude will reach for the quick escape hatch when debugging cert errors, and the developer has to recognize that as a security regression.

---

## Architectural decisions that were mine, not Claude's

1. **Choosing the two approaches.** I selected mTLS-streaming vs. application-envelope because they differ at the security-layer boundary (transport vs. application), not just in cipher suite. Claude offered other pairings (PSK-TLS vs. certificate-TLS, TLS vs. DTLS) which I rejected as insufficiently different architecturally.

2. **Chunk size of 1 MiB.** Claude initially suggested 64 KiB. I chose 1 MiB because 64 KiB would create ~65 000 AEAD operations for a 4 GB file, each with a `urandom(12)` call — measurable overhead. 1 MiB reduces that to ~4 096 operations with negligible memory cost.

3. **Quarantining partial files on failure.** Claude's first drafts deleted partial files on error. I changed this to a `.QUARANTINE` rename so forensic post-mortem is possible and corrupted bytes are not silently lost — but the final output path is never populated with unverified data.

4. **Not putting the session key in the session header (Approach B).** Claude originally included the session key in the header for simplicity. I pointed out that this makes the entire key exchange moot — anyone who reads the header gets the key. The correct design sends only `eph_pub` and lets the receiver derive the same key independently.

---

## Other AI tools

No other AI tools were used. All code was written in the conversation with Claude and then tested locally.
