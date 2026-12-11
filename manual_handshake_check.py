import socket
import threading
from datetime import date, timedelta

from treasury.channel import generate_p256_keypair, client_handshake, server_handshake
from treasury.certificates import create_certificate, public_key_pem

founder_key = generate_p256_keypair()
server_key = generate_p256_keypair()
member_key = generate_p256_keypair()

founder_public = public_key_pem(founder_key.public_key())
expiry = (date.today() + timedelta(days=1)).isoformat()

server_cert = create_certificate(
    founder_key, "server", public_key_pem(server_key.public_key()), expiry
)
member_cert = create_certificate(
    founder_key, "M1", public_key_pem(member_key.public_key()), expiry
)

client_sock, server_sock = socket.socketpair()
server_result = []
server_errors = []

def run_server():
    try:
        conn = server_handshake(
            server_sock, server_key, server_cert, founder_public
        )
        server_result.append(conn)
    except Exception as exc:
        server_errors.append(exc)

thread = threading.Thread(target=run_server)
thread.start()

client_conn = client_handshake(
    client_sock, "M1", member_key, member_cert, founder_public
)

thread.join()

if server_errors:
    raise server_errors[0]

server_conn = server_result[0]

client_conn.send({"message": "hello from M1"})
print("SERVER RECEIVED:", server_conn.recv())

server_conn.send({"message": "hello from server"})
print("CLIENT RECEIVED:", client_conn.recv())

client_conn.close()
server_conn.close()

print("HANDSHAKE TEST PASSED")
