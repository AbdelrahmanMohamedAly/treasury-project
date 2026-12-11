# Treasury Project

## Group Information

- **Group ID:** `13003657-16002801-16008331`
- **Group size:** 5 members
- **Threshold:** 3 out of 5 members
- **Members:** M1, M2, M3, M4, M5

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
cd C:\Users\LOQ\Desktop\treasury-project
.\.venv\Scripts\Activate.ps1
```

## 2. Initial Setup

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

This generates the certificates, member shares, commitments, and encrypted vault data.

Run the initial setup when provisioning a fresh project environment. Do not regenerate keys or founder data during an ordinary demonstration unless intentionally resetting the environment.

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
python -m treasury.member --name M5
```

Members connect through the authenticated handshake and then accept interactive commands in their own terminals.

### Member Commands

Commands are typed inside the running member terminal:

| Command | Purpose |
|---|---|
| `register` | Register the member's login public value |
| `login` | Perform interactive authentication |
| `login-ni` | Perform non-interactive authentication |
| `check-share` | Verify the member's share against commitments |
| `open` | Request a vault opening |
| `share NUMBER` | Submit a decryption share for an opening |
| `quit` | Exit the member program |

For a vault-opening demonstration, authenticate the required members, request an opening using `open`, and submit shares using `share NUMBER`. The threshold is 3 valid shares.

## 4. Running the Tests

With the virtual environment activated:

```powershell
python -m unittest discover -s tests -v
```

The completed test run passed 54 tests.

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

Authenticate the members as required. In one member terminal, type:

```text
open
```

Use the returned opening number in the member terminals:

```text
share NUMBER
```

M3 sends an incorrect decryption share without a proof. The weak server accepts it because proof verification is disabled.

**Expected result:** The invalid share is accepted, but the resulting vault decryption fails authentication.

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

Authenticate the members as required. Request a new opening:

```text
open
```

Submit the shares using the returned opening number:

```text
share NUMBER
```

**Expected result:**

- M3's invalid decryption proof is rejected.
- Valid members' shares are accepted.
- Three valid shares are sufficient to open the vault.
- The vault opens successfully and returns `Treasury Vault Secret`.

## 6. Evidence

All submitted evidence is stored in `submission/`.

### Milestone 1 captures

- `submission/evidence/1_plain.pcapng` — unencrypted communication.
- `submission/evidence/2_secure.pcapng` — secure handshake and encrypted communication.
- `submission/evidence/A1/3_A1_mitm.pcapng` — A1 man-in-the-middle demonstration.
- `submission/evidence/replay/6_replayed_frame.pcapng` — replayed encrypted frame demonstration.

### Logs

- `submission/logs/` contains the collected program logs.
- `submission/evidence/A5/` contains the A5 weak and secure demonstration logs.

The A1 and A5 screen recordings are submitted separately by the responsible team members.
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
- The vault uses a 3-of-5 threshold.

## 10. Attack Summary

| Attack | Weakness | Security Fix | Requirement |
|---|---|---|---|
| A1 | Unsigned handshake | Verify handshake signatures | Mandatory |
| A5 | Missing decryption proof | Verify Chaum–Pedersen proofs | Mandatory |

Optional attacks are not claimed as completed in this README.

