# Team plan: finish by 12 December

**GROUP = `13003657-16002801-16008331`** (Mariam Ehab 13003657, Emad Ahmed Zakaria 16002801,
Abdelrahman Mohamed Aly 16008331). It's already set in `treasury/config.py`, along with
p, q, g = 4 and `group_element_ok`.

## The rules that shape this plan
- **Build on this starter.** Keep its files and function names.
- **Build every "What you build" step of all 3 milestones,** including the **non-interactive login**. M1 "Show live" says members "log in both ways".
- **Attacks: A1 and A5 are mandatory, plus at most one bonus.** The Overview says each group "may choose any one" of A2, A3, A4, A6, A7. We pick **A6**, and only if there's time.
- **Weak modes we need:** `unsigned-handshake` (A1), `no-proof` (A5), `no-share-check` (A6), and `no-encryption` (only for capture 1_plain).
- **Captures:** 1_plain, 2_secure, 3_A1_mitm, 6_replayed_frame. Captures 4 and 5 are only for A3 / A4.
- **Every person commits their own work** from their own GitHub account. The commit history is graded.
- **The examiner asks everyone about every part of the code** and gives new inputs live: change one character of a signed request, replay a login, open with 2-of-4 or 4-of-5, make *any* member (e.g. M4) cheat, show where GROUP enters a hash and a certificate.

## How nobody has to wait
1. Everyone codes against the **functions and formats listed at the end of this file**, not against each other's finished code.
2. Everyone tests their own part with their own tests, never with someone else's unfinished code:
   - **Emad:** the handshake and Mallory on a local socket pair, in his tests.
   - **Mariam:** pure maths on plain numbers, with no network.
   - **Abdelrahman:** the server and member over a temporary `PlainConnection` (the starter's `send_json`/`recv_json` with the same `send`/`recv`/`peer_name` as `SecureConnection`). He swaps in Emad's real connection when it's merged.
3. Only the full end-to-end run needs everything merged. Merge often, so that run happens early.

## Who owns which files (only edit your own, so nobody gets a merge conflict)
| Person | Files |
|---|---|
| **Emad**: channel and Mallory | `certificates.py`, `channel.py`, `mallory.py` |
| **Abdelrahman**: server, member and login (also merges) | `login.py`, `requests.py`, `server.py`, `member.py` |
| **Mariam**: maths, founder and vault | `sharing.py`, `opening.py`, `voting.py`, `founder.py`, new file `vault.py` |

## Each milestone, split 3 ways

### Milestone 1: secure channel and login
| Emad | Abdelrahman | Mariam |
|---|---|---|
| Certificate signing and checking (signature, group, name, expiry). The 3-message signed handshake, ECDH, HKDF, AES-GCM frames with counters 0, 1, 2… `--weak unsigned-handshake` and `--weak no-encryption`. **Attack A1**: the Mallory proxy on port 6000. Replaying a frame. Wireshark captures 1, 2, 3, 6 | Registering X_M = g^x_M. Interactive login (R, then e, then z, then the check g^z = R·X^e). Non-interactive login (server sends N, member sends R and z with e = H("login", name, X_M, R, N), each N accepted only once). Signed requests with seq and the ledger. A `keygen` command in `server.py` / `member.py` (each program makes its own key pair). Rewrite `server.py` / `member.py` so they use Emad's channel: the member connects once, logs in, then takes commands typed in its terminal | `founder.py`: founder key and `founder.pub`. Certificates for the public keys of server and M1–M5 (each program makes its own key pair, because private keys never leave their owner). Three bad certificates for the refusal demo (wrong signer, wrong group, wrong name) |

### Milestone 2: the treasury key
| Emad | Abdelrahman | Mariam |
|---|---|---|
| Test the M2 flow end to end, record the A1 video, start the captures folder | Member commands: `open` (ask to open the vault) and `share <id>` (send d_i with proof). The server collects d_i, checks each proof, combines once t are accepted. t and n come from the command line | Shamir shares, commitments C_k, share check g^s_i = h_i, Lagrange coefficients. `opening.py`: d_i = c1^s_i with its proof, the proof check, combining. **Attack A5**: `--weak no-proof` plus a `--cheat` option that works for any member (the examiner may say "make M4 cheat"). `vault.py`: encrypt the file under a key from m. The founder erases s, a_k, u, r |

### Milestone 3: private vote
| Emad | Abdelrahman | Mariam |
|---|---|---|
| Full run of all 3 milestones from a fresh start, fix what breaks | A spending request opens a vote. Members send one signed ballot each. The server multiplies the ballots, decrypts the total with the M2 code, finds T and passes if T ≥ 3. No vote appears in the logs | `voting.py`: encrypt v as (g^r, g^v·h^r), sign the ballot, multiply ballots together. Then bonus **A6** (founder gives M4 a bad share, `--weak no-share-check`) if there's time |

### Submission (everyone)
| Emad | Abdelrahman | Mariam |
|---|---|---|
| `captures/`: each capture in its own folder with the logs from that run (`git add -f`, because `.gitignore` blocks .log and .pcapng) | `README.md` with the exact commands for every program, milestone and attack | Design sheet (4 pages max). Everyone adds their own message flow and attack line. Everyone records their own attack video |

## Shared conventions (don't change these)
- Big numbers on the wire are lowercase hex strings: `format(x, "x")`, read back with `int(s, 16)`.
- Everything signed or hashed uses `encoding.canonical_json`. Proof challenges use `encoding.H(label, ..., q=Q)`.
- Run `config.group_element_ok(u)` on every group element you receive.
- Private files go in `runtime/data/<name>/`. Public files go in `runtime/data/public/`: `founder.pub` and certificates. The founder "uploads" `commitments.json` and `vault.json` to the server by writing them to `runtime/data/server/`.
- Messages are JSON with a `"type"` field, sent through the encrypted channel.
- Log every check with its values (first 8 hex digits), like the examples in the Overview.

## Functions between people (fixed: build exactly these names and arguments)
Maths functions take and return Python `int`s. Converting to and from hex happens at the
message boundary, in `server.py` / `member.py`. Public keys are passed as PEM strings.
Functions with a weak mode take `weak=frozenset()`, the set of `--weak` names in use.

**Emad: `certificates.py`**
| Function | Returns |
|---|---|
| `save_private_key(key, path)` / `load_private_key(path)` | `None` / key |
| `public_key_pem(key)` / `load_public_key(pem)` | `str` / public key |
| `sign(private_key, value)` | ECDSA-SHA256 over `canonical_json(value)`, DER as hex `str` |
| `verify_signature(public_key_pem, value, sig_hex)` | `bool`, never raises |
| `create_certificate(founder_private_key, name, public_key_pem, expires)` (starter) | `Certificate` |
| `verify_certificate(certificate, founder_public_key_pem, expected_name)` (starter) | `bool` |

**Emad: `channel.py`**
| Function | Returns |
|---|---|
| `generate_p256_keypair()` (starter) | private key |
| `client_handshake(sock, name, private_key, certificate, founder_public_key_pem, weak=frozenset())` | `SecureConnection` |
| `server_handshake(sock, private_key, certificate, founder_public_key_pem, weak=frozenset())` | `SecureConnection` (its `peer_name` is the member's name) |
| `SecureConnection.send(obj)` / `.recv()` / `.close()`, plus `.peer_name`, `.peer_certificate` (dict) | `recv` returns the dict, raises `ChannelError` on a bad frame, `None` when the peer closed |
| `ChannelError` | exception |

**Mariam: `sharing.py`** (starter names)
| Function | Returns |
|---|---|
| `make_shares(secret, t, n, q)` | `(coefficients, shares)`, where `shares[i - 1] = f(i)` |
| `make_commitments(coefficients, p, g)` | `[C_0, ..., C_{t-1}]` |
| `verification_key(commitments, i, p)` | `h_i` |
| `verify_share(share, member_index, commitments, p, q, g, weak=frozenset())` | `bool` (always `True` with `no-share-check`) |
| `lagrange_coefficient(i, selected_indices, q)` | `lambda_i` |

**Mariam: `opening.py`**
| Function | Returns |
|---|---|
| `make_decryption_share(share, member_index, c1, h_i, weak=frozenset(), cheat=False)` | `{"i", "d", "proof": {"T1", "T2", "z"}}` (proof is `None` with `no-proof`; `cheat` multiplies `d` by g) |
| `verify_decryption_share(member_index, c1, h_i, d, proof, weak=frozenset())` | `bool` |
| `combine_decryption_shares(c2, shares)` | `m`, where `shares = {i: d_i}` |

**Mariam: `vault.py`**
| Function | Returns |
|---|---|
| `make_vault(h, data)` | `{"c1", "c2", "nonce", "ciphertext"}`. `u`, `r` and `m` are erased inside |
| `open_vault(vault, m)` | the file `bytes`; raises if m is wrong |

**Mariam: `voting.py`**
| Function | Returns |
|---|---|
| `encrypt_vote(vote, public_key, p, q, g)` (starter) | `(c1, c2)` |
| `make_ballot(private_key, name, vote_number, vote, h, weak=frozenset())` | `{"vote", "c1", "c2", "sig"}` (`sig` is `None` with `unsigned-ballots`) |
| `verify_ballot(public_key_pem, name, vote_number, c1, c2, sig, weak=frozenset())` | `bool` |
| `aggregate_ballots(ballots)` | `(C1, C2)` from a list of `(c1, c2)` |
| `find_total(m, n)` | `T` with `g^T = m`, or `None` |

**Abdelrahman: `login.py` / `requests.py`** (starter names)
| Function | Returns |
|---|---|
| `register_login_secret(name, p, q, g)` | `(x_M, X_M)` |
| `make_login_commitment(p, q, g)` / `make_challenge()` / `make_interactive_response(x_M, e, q, k)` | `(k, R)` / 128-bit `e` / `z` |
| `verify_interactive_login(R, z, e, X_M, p, q, g)` | `bool` |
| `make_nonce()` / `make_noninteractive_response(name, x_M, X_M, N, p, q, g)` / `verify_noninteractive_login(name, X_M, R, z, N, p, q, g)` | 128-bit `N` / `(R, z)` / `bool` |
| `sign_request(private_key, group, name, seq, op, body)` | `{"type": "request", "op", "seq", "body", "sig"}` |
| `verify_request(public_key_pem, name, request, last_sequence)` / `request_problem(...)` | `bool` / reason `str` or `None` |

## Files (fixed)
| File | Written by | Contents |
|---|---|---|
| `runtime/data/<name>/key.pem` | the program itself (`keygen`) | its private key |
| `runtime/data/public/<name>.pub.pem` | the program itself (`keygen`) | its public key, for the founder to certify |
| `runtime/data/public/founder.pub` | founder | the founder's public key (PEM) |
| `runtime/data/public/<name>.cert.json` | founder | the certificate |
| `runtime/data/<Mi>/share.json` | founder | `{"i": i, "s": hex}`: "handed over in person" |
| `runtime/data/server/commitments.json` | founder | `{"t", "n", "C": [hex], "sig"}` |
| `runtime/data/server/vault.json` | founder | `{"c1", "c2", "nonce", "ciphertext", "sig"}`, all hex |
| `runtime/data/<Mi>/login.json` | member | `{"x_M": hex}` |

## Messages inside the channel (fixed; Mallory reads them too)
| Step | Member sends | Server answers |
|---|---|---|
| Register | `{"type": "register", "X": hex}` | `{"type": "result", "ok", "error"?}` |
| Interactive login | `{"type": "login", "R": hex}`, then `{"type": "response", "z": hex}` | `{"type": "challenge", "e": hex}`, then `result` |
| Non-interactive login | `{"type": "login-ni"}`, then `{"type": "login-ni-response", "R": hex, "z": hex}` | `{"type": "nonce", "N": hex}`, then `result` |
| Signed request | `{"type": "request", "op", "seq", "body", "sig"}`. `op` is one of `spend`, `get-commitments`, `open-vault`, `get-opening`, `decryption-share`, `complaint`, `vote-request`, `close-vote` | `result` (plus `"opening"` or `"vote"` number when one is created) |
| Decryption share | a `request` with `op` `decryption-share`, body `{"opening", "i", "d", "proof"}` | `result` |
| Ballot | `{"type": "ballot", "vote", "c1", "c2", "sig"}` (its own ballot signature, not a request) | `result` |
| Fetch what to decrypt | a `request` with `op` `get-opening`, body `{"opening"}` | `result` with `"c1"` (vault or vote total) |

Members get the signed commitments from the server (request `get-commitments`, M2 step 2) and check the founder's signature; `h` and each `h_i` are computed from them. Each member checks its share right after logging in.
The number of a new opening or vote is printed by the member who asked; the others type it into their own `share <number>` command.
