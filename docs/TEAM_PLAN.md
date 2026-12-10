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
| Certificate signing and checking (signature, group, name, expiry). The 3-message signed handshake, ECDH, HKDF, AES-GCM frames with counters 0, 1, 2… `--weak unsigned-handshake` and `--weak no-encryption`. **Attack A1**: the Mallory proxy on port 6000. Replaying a frame. Wireshark captures 1, 2, 3, 6 | Registering X_M = g^x_M. Interactive login (R, then e, then z, then the check g^z = R·X^e). Non-interactive login (server sends N, member sends R and z with e = H("login", name, X_M, R, N), each N accepted only once). Signed requests with seq and the ledger. Rewrite `server.py` / `member.py` so they use Emad's channel: the member connects once, logs in, then takes commands typed in its terminal | `founder.py`: founder key and `founder.pub`, keys and certificates for server and M1–M5. Three bad certificates for the refusal demo (wrong signer, wrong group, wrong name) |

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

## Order of the day
1. **Emad pushes `certificates.py` + `channel.py` first.** Everyone else needs them.
   Meanwhile Mariam does the maths (no network needed), and Abdelrahman writes the login and request functions.
2. Abdelrahman merges Emad's branch, then wires the server and member. Check M1 "Show live".
3. Merge Mariam's work. Abdelrahman wires M2 into the server and member. Check M2 "Show live" and A5.
4. M3, then A6, then captures, README, design sheet and videos.

## Shared conventions (don't change these)
- Big numbers on the wire are lowercase hex strings: `format(x, "x")`, read back with `int(s, 16)`.
- Everything signed or hashed uses `encoding.canonical_json`. Proof challenges use `encoding.H(label, ..., q=Q)`.
- Run `config.group_element_ok(u)` on every group element you receive.
- Private files go in `runtime/data/<name>/`. Public files go in `runtime/data/public/`: `founder.pub`, certificates, `commitments.json`, `vault.json`.
- Messages are JSON with a `"type"` field, sent through the encrypted channel.
- Log every check with its values (first 8 hex digits), like the examples in the Overview.

## Prompt to paste into your AI (put your name)
```
I am <NAME> in a 3-person team. Read docs/TEAM_PLAN.md, the starter README and the
docstrings in treasury/. Only edit the files TEAM_PLAN.md gives to <NAME>. Keep the
starter's function names. If I need a function from someone else's file, call it with the
signature in its docstring and tell me what I'm waiting for. Follow the "Shared conventions"
exactly. GROUP must appear in every certificate, hash, signature and HKDF info.
Build my part of Milestone 1, then 2, then 3, with a unittest for each function in tests/.
Explain each piece to me in plain words as you go: I will be asked about it live.
```
