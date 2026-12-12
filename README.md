# Treasury Project

## Group Information

- **GROUP:** `13003657-16002801-16008331` (our student IDs, sorted and joined with `-`)
- **Students:**

| Name | Student ID |
|---|---|
| Mariam Ehab | 13003657 |
| Emad Ahmed Zakaria | 16002801 |
| Abdelrahman Mohamed Aly | 16008331 |

- **Programs:** `founder`, `server`, members `M1` to `M5`, and `mallory` for the attacks. Each runs in its own terminal.
- **Threshold:** t = 3 of n = 5 by default. Both are founder options (`--t`, `--n`), not fixed in the code.
- **Attacks:** A1 and A5 (mandatory) and **A6** (our bonus attack).

## 1. Requirements

- Python 3.10+
- `cryptography`
- Wireshark for network captures

### Installation (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

For every new PowerShell terminal:

```powershell
cd <path to the treasury-project folder>
.\.venv\Scripts\Activate.ps1
```

## 2. Initial Setup

### Fresh start (as in the live evaluation)

Delete all old keys, certificates, shares, the vault, the server state and the logs:

```powershell
Remove-Item -Recurse -Force runtime
```

Then run every step below. Each program creates its own key pair; private keys stay in
`runtime/data/<name>/` and never leave it.

Generate the server key pair:

```powershell
python -m treasury.server keygen
```

Generate the five member key pairs:

```powershell
python -m treasury.member keygen --name M1
python -m treasury.member keygen --name M2
python -m treasury.member keygen --name M3
python -m treasury.member keygen --name M4
python -m treasury.member keygen --name M5
```

Run the founder setup:

```powershell
python -m treasury.founder --t 3 --n 5
```

The founder:

- creates its own key pair and `runtime/data/public/founder.pub`, which every program uses to check certificates;
- signs a certificate for the server and for M1 to M5 (`runtime/data/public/<name>.cert.json`), plus three bad
  certificates for the refusal demo (wrong signer, wrong group, wrong name);
- picks a random s, gives member i its share s_i in `runtime/data/Mi/share.json` (only that member's folder);
- signs the commitments C_0..C_(t-1) and the vault (c_1, c_2 and the AES-GCM encrypted file), and uploads both to
  the server's folder `runtime/data/server/`;
- erases s, the coefficients, u and r. No file holds s.

To choose the text inside the vault: `python -m treasury.founder --t 3 --n 5 --vault-text "Club treasury: 1000 EGP"`.

Every run of the founder makes a new founder key and new certificates, so restart the server and all members
after running it.

## 3. Starting the Secure System

Start the server in Terminal 1:

```powershell
python -m treasury.server
```

Start members in separate terminals:

```powershell
python -m treasury.member --name M1
```

```powershell
python -m treasury.member --name M2
```

```powershell
python -m treasury.member --name M3
```

```powershell
python -m treasury.member --name M4
```

```powershell
python -m treasury.member --name M5
```

Members connect through the authenticated handshake and then accept interactive commands in their own terminals.
The first time after a fresh start, each member types `register` once (it sends X_M = g^x_M; the server keeps the
first one). After that, a member logs in with `login` or `login-ni` each time it starts. Right after logging in,
each member gets the founder's commitments from the server and checks its own share (g^s_i = h_i).

### Member Commands

Commands are typed inside the running member terminal:

| Command | Purpose |
|---|---|
| `register` | Register the member's login public value |
| `login` | Perform interactive authentication |
| `login-ni` | Perform non-interactive authentication |
| `spend AMOUNT REASON` | Signed request, e.g. `spend 50 pizza`; added to the server's ledger |
| `check-share` | Check the share again (it also runs by itself after every login); a failed check sends a signed complaint |
| `open` | Signed request to open the vault; prints the opening number |
| `share NUMBER` | Send d_i = c_1^(s_i) with its proof for that opening (the vault, or a vote total) |
| `vote-request AMOUNT REASON` | Signed spending request that opens a vote; prints the vote number |
| `vote NUMBER yes` / `vote NUMBER no` | Send an encrypted, signed ballot for that vote |
| `close-vote NUMBER` | Close a vote before all n members have voted; prints the opening number of the total |
| `quit` | Exit the member program |

### Milestone 1: log in both ways and send signed requests

In M1 and M2 (after `register` the first time):

```text
login
spend 50 pizza
login-ni
spend 20 drinks
```

The server log shows each login with `g^z = R*X^e: OK` and each request with `signature OK, added to ledger`.
The ledger is in `runtime/data/server/state.json`.

### Milestone 2: open the vault

All five members logged in. In M1:

```text
open
```

M1 prints the opening number (1 the first time). In M1, M3 and M5:

```text
share 1
```

The server checks each proof and, after 3 accepted shares, logs `VAULT OPENED by M1, M3, M5: '...'` and saves the
file to `runtime/data/server/opened_vault_1.txt`. Open it again with the other set: `open` in M1 (opening 2),
then `share 2` in M2, M4 and M5. The file is the same. With only two shares the vault stays closed.

### Milestone 3: private spending vote

In M1:

```text
vote-request 50 pizza
```

M1 prints the vote number (1 the first time). In each of M1 to M5, for example:

```text
vote 1 yes
```

(M1 yes, M2 yes, M3 no, M4 yes, M5 no). After the fifth ballot the server multiplies the ballots and logs
`vote 1 closed with 5 ballots ... -> opening N`. In any three members:

```text
share N
```

The server logs `VOTE 1 (...): g^T = m for T=3 -> 3 yes of 5 ballots -> PASSED`. A request passes if T >= 3.
The server log never shows a single vote, only c_1 and c_2 of each ballot.

### Other values of t and n

The examiner may ask for another threshold, for example 2 of 4 or 4 of 5. Run the founder again, then restart
the server and the members:

```powershell
python -m treasury.founder --t 2 --n 4
```

```powershell
python -m treasury.founder --t 4 --n 5
```

With `--n 4` start only M1 to M4. Opening needs exactly t shares: with 2 of 4, `share N` in any two members.

## 4. Running the Tests

With the virtual environment activated:

```powershell
python -m unittest discover -s tests -v
```

The completed test run passed 62 tests.

## 5. Mandatory Attack Demonstrations

### A1 — Unsigned Handshake

**Objective:** Demonstrate that an unsigned handshake allows a man-in-the-middle attacker to establish independent connections with the client and server.

#### Weak implementation

Terminal 1 — Start the weak server:

```powershell
python -m treasury.server --weak unsigned-handshake
```

Terminal 2 — Start Mallory:

```powershell
python -m treasury.mallory --attack A1 --weak unsigned-handshake
```

Terminal 3 — Connect M1 through Mallory:

```powershell
python -m treasury.member --name M1 --port 6000 --weak unsigned-handshake
```

**Expected result:**

- Mallory establishes two independent handshakes. Her log shows the X that M1 sent and the different X she sent the server.
- Mallory can read and forward application messages: in M1 type `login` and `spend 50 pizza`, and her log shows R, e, z and the request in clear.
- The member connects through the proxy.

**She still cannot change M1's signed request.** Restart Mallory with `--change-amount`:

```powershell
python -m treasury.mallory --attack A1 --weak unsigned-handshake --change-amount 9999
```

In M1 type `login`, then `spend 50 pizza`. Mallory's log shows `CHANGED request seq N spend: amount 50 -> 9999`,
and the server log shows `request M1 seq N spend: signature FAILED, rejected`. The request is not in the ledger,
because the signature covers `["request", GROUP, name, seq, op, body]`.

#### Secure implementation

Terminal 1:

```powershell
python -m treasury.server
```

Terminal 2:

```powershell
python -m treasury.mallory --attack A1 --weak unsigned-handshake
```

Terminal 3:

```powershell
python -m treasury.member --name M1 --port 6000
```

**Expected result:**

The member refuses the connection because the server handshake signature is invalid.

The secure handshake prevents Mallory from successfully impersonating the server.

### A5 — Missing Decryption Proof

**Objective:** Demonstrate why decryption shares must include valid Chaum–Pedersen proofs.

#### Weak implementation

Terminal 1 — Start the server with proof verification disabled:

```powershell
python -m treasury.server --weak no-proof
```

Start the member clients in separate terminals. M3 is the cheating member:

```powershell
python -m treasury.member --name M1
```

```powershell
python -m treasury.member --name M2
```

```powershell
python -m treasury.member --name M3 --weak no-proof --cheat
```

```powershell
python -m treasury.member --name M5
```

Type `login` in each member. In M1, type:

```text
open
```

Use the returned opening number in M1, M3 and M5:

```text
share NUMBER
```

M3 sends d_3 * g instead of d_3, without a proof. The weak server accepts it because proof verification is disabled.

**Expected result:** The server logs `accepted WITHOUT a proof (--weak no-proof)` for each share, then
`VAULT FAILED to open with M1, M3, M5`. Nothing in the logs says who cheated.

#### Secure implementation

Stop the previous processes and start a normal server:

```powershell
python -m treasury.server
```

Start the members again. M3 still attempts to cheat, but proof verification is enabled:

```powershell
python -m treasury.member --name M1
```

```powershell
python -m treasury.member --name M2
```

```powershell
python -m treasury.member --name M3 --cheat
```

```powershell
python -m treasury.member --name M5
```

Type `login` in each member. In M1, request a new opening:

```text
open
```

Use the returned opening number in M1, M3, M2 and M5:

```text
share NUMBER
```

**Expected result:**

- The server logs `decryption share from M3 ...: proof FAILED, rejected`.
- Valid members' shares are accepted with `proof OK, accepted`.
- Three valid shares are sufficient to open the vault.
- The server logs `VAULT OPENED by M1, M2, M5` with the vault text (`Treasury Vault Secret` by default).
- The check is `verify_decryption_share` in `treasury/opening.py`: g^z = T_1 * h_i^e and c_1^z = T_2 * d_i^e.

## 5b. Bonus Attack A6: Dishonest Founder

**Objective:** The founder gives M4 a share that does not match the signed commitments. Without the share check,
M4 does not notice, and every opening that uses M4 fails.

#### Weak implementation

Run the founder with a bad share for M4 (it adds 1 to s_4 after the commitments are made):

```powershell
python -m treasury.founder --t 3 --n 5 --bad-share 4
```

Start the server, then M1, M3 and M4 without the share check:

```powershell
python -m treasury.server
```

```powershell
python -m treasury.member --name M1 --weak no-share-check
```

```powershell
python -m treasury.member --name M3 --weak no-share-check
```

```powershell
python -m treasury.member --name M4 --weak no-share-check
```

Type `register` (first time) and `login` in each. M4's log shows `share check SKIPPED (--weak no-share-check)`.
In M1 type `open`, then `share NUMBER` in M1, M3 and M4.

**Expected result:** The server rejects M4's decryption share (its proof cannot match h_4) and the vault does not
open with M1, M3, M4. Every opening that uses M4 fails, and M4 never complained, so nobody knows the founder cheated.

#### Secure implementation

Stop M4 and start it again without the weakness:

```powershell
python -m treasury.member --name M4
```

Type `login`. **Expected result:** M4's log shows `share check: g^s_4=... h_4=...: FAILED`, M4 sends a signed
complaint, and the server logs `COMPLAINT from M4: share of M4 does not match the founder's commitments`.
M4 refuses to send decryption shares. The check is `verify_share` in `treasury/sharing.py`
(g^(s_i) = C_0 * C_1^i * C_2^(i^2)), called from `check_share` in `treasury/member.py`.

After the A6 demonstration, run the normal founder setup again (`python -m treasury.founder --t 3 --n 5`) and
restart the server and members.

## 6. Making the Wireshark captures

For every capture: open Wireshark on **Adapter for loopback traffic capture** with the display filter
`tcp.port == 5050 || tcp.port == 6000`, and **start capturing before starting the programs** so the handshake is
included. Delete `runtime/logs` before each run and keep the logs of all programs from that run in the same
folder as the capture. Use "Follow TCP Stream" to show a whole conversation.

**1_plain.pcapng** (handshake, then frames without encryption):

```powershell
python -m treasury.server --weak no-encryption
```

```powershell
python -m treasury.member --name M1 --weak no-encryption
```

In M1: `login`, then `spend 50 pizza`. Point at R and z of the login and at the request, readable in clear.

**2_secure.pcapng** (the same run, secure):

```powershell
python -m treasury.server
```

```powershell
python -m treasury.member --name M1
```

In M1: `login`, then `spend 50 pizza`. Point at the three handshake messages in clear (our GROUP inside both
certificates, X and Y), then only ciphertext, with the nonce counter 0, 1, 2, ... in the first 12 bytes of each frame.

**3_A1_mitm.pcapng**: the A1 weak commands above (server, Mallory, M1 on port 6000). Point at the two TCP
connections (M1 to Mallory on 6000, Mallory to the server on 5050) and at the X that M1 sends, which differs
from the X the server receives (Mallory's log prints both).

**6_replayed_frame.pcapng**: the commands under "Making capture 6" below.

## 6b. Evidence

### Milestone 1 captures (submission)

Each capture is in its own folder in `captures/`, together with the log files of all programs from the same run:

| Folder | Capture | Logs from the same run | What to point at |
|---|---|---|---|
| `captures/1_plain/` | `1_plain.pcapng` | server, M1 (and the setup logs) | R, e, z of the login and the `spend` request, readable in clear |
| `captures/2_secure/` | `2_secure.pcapng` | server, M1 | The 3 handshake messages in clear (GROUP in both certificates, X, Y), then only ciphertext with nonce counter 0, 1, 2, 3 |
| `captures/3_A1_mitm/` | `3_A1_mitm.pcapng` | server, Mallory, M1 | Two TCP connections (M1 to 6000, Mallory to 5050); the X that M1 sends differs from the X the server receives |
| `captures/6_replayed_frame/` | `6_replayed_frame.pcapng` | server, Mallory, M1 | The frame with nonce counter 0 sent twice, then the server's FIN |

Captures 4 and 5 are only for attacks A3 and A4, which we did not choose.

### Earlier evidence (Emad)

`submission/` holds Emad's earlier captures, logs and the A1/A5 screenshots (`A1_Evidence/`, `A5_Evidence/`).
Its secure capture was replaced by `captures/2_secure/` because it started after the handshake.

### Design sheet

`docs/Design_Sheet.pdf` (3 pages; source `docs/design_sheet.html`): GROUP with our names and IDs, a table of every
value (who chooses it, who knows it, when it is created, public or secret), the message flow of each milestone,
and one line per attack (Mallory's goal, the weakness, the fix).

### Attack recordings

Each recording is under 3 minutes and shows the four steps: the goal and the weakness, the attack with the
weakness switched on, the damage in the logs, and the fix with the line of code that stops it.

| File | Attack | Length | Code shown for the fix |
|---|---|---|---|
| `recordings/A1.mp4` | A1, unsigned handshake (mandatory) | 1:30 | `treasury/channel.py` line 261 |
| `recordings/A5.mp4` | A5, cheating member without a proof (mandatory) | 2:41 | `treasury/opening.py` line 43 |
| `recordings/A6.mp4` | A6, dishonest founder (bonus) | 2:01 | `treasury/sharing.py` line 43 |

## 7. Replay Protection

The secure channel uses a monotonically increasing counter for each encrypted frame.

- Each outgoing frame uses the next counter value as its nonce.
- The receiver checks that the received counter matches the expected value.
- Replayed or out-of-order frames are rejected.
- The server closes the connection when replay protection detects an invalid frame.

The replay demonstration is captured in `submission/evidence/replay/6_replayed_frame.pcapng`.

### Making capture 6 (replayed frame)

Start Wireshark on the loopback adapter with the filter `tcp.port == 5050 || tcp.port == 6000`, then:

```powershell
python -m treasury.server
```

```powershell
python -m treasury.mallory --attack replay
```

```powershell
python -m treasury.member --name M1 --port 6000
```

In M1 type `login`. Mallory relays the bytes unchanged, keeps M1's first encrypted frame (nonce counter 0)
and sends it to the server a second time. Her log shows `REPLAYED the same frame (nonce counter=0 again)`;
the server log shows `connection with M1 CLOSED: Replayed or out-of-order frame`. In Wireshark, point at
the two frames starting with the same 12-byte counter `000000000000000000000000`, then the server's FIN.

### Certificates that are refused

The founder writes three bad certificates to `runtime/data/public/`: `bad_wrong_signer.cert.json`,
`bad_wrong_group.cert.json` and `bad_wrong_name.cert.json` (name `M99`). With the server running:

```powershell
python -m treasury.mallory --attack bad-cert --cert runtime/data/public/bad_wrong_signer.cert.json
```

```powershell
python -m treasury.mallory --attack bad-cert --cert runtime/data/public/bad_wrong_group.cert.json
```

```powershell
python -m treasury.mallory --attack bad-cert --cert runtime/data/public/bad_wrong_name.cert.json
```

Each time Mallory's log shows `certificate REFUSED` and the server log shows `handshake from ... REFUSED`. The server
only accepts certificates for the members the founder certified (M1 .. Mn).

## 8. Project Structure

```text
treasury-project/
├── treasury/
│   ├── certificates.py
│   ├── channel.py
│   ├── login.py
│   ├── requests.py
│   ├── sharing.py
│   ├── opening.py
│   ├── voting.py
│   ├── vault.py
│   ├── server.py
│   ├── member.py
│   ├── founder.py
│   └── mallory.py
├── tests/
├── docs/
├── runtime/
├── A1_Evidence/
├── A5_Evidence/
├── requirements.txt
└── README.md
```

## 9. Security Notes

- Cryptographic randomness must use secure randomness sources.
- Private keys, login secrets, Shamir shares, and plaintext vault keys must not be exposed in logs.
- Weakness flags are used only for attack demonstrations.
- Running the server without a `--weak` option selects the secure implementation.
- The default server listener is `127.0.0.1:5050`.
- Mallory's A1 proxy listens on port `6000`.
- The vault uses a 3-of-5 threshold by default; `--t` and `--n` on the founder change it.

## 10. Attack Summary

| Attack | Weakness | Security Fix | Requirement |
|---|---|---|---|
| A1 | Unsigned handshake | Verify handshake signatures | Mandatory |
| A5 | Missing decryption proof | Verify Chaum–Pedersen proofs | Mandatory |
| A6 | Members skip the share check; the founder gives M4 a bad share | Each member checks g^(s_i) = h_i after login and complains | Bonus (our choice) |

