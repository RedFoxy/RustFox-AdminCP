"""Checks the hbbs TCP key exchange the way a RustDesk client does it.

Usage: python hbbs/test_kx.py HOST:PORT SERVER_PUBLIC_KEY_BASE64
Needs PyNaCl. Three runs on the same server:
  secure  the client answers the KeyExchange, then sends an encrypted TestNatRequest
  legacy  the client ignores the KeyExchange and sends a plain TestNatRequest
  punch   encrypted connection request for an ID that doesn't exist; hbbs answers on the
          connection it keeps aside for punch replies, so this checks that path is encrypted too
Each must get the expected answer back. Exit code 0 means all of them passed.
"""
import base64
import socket
import sys

from nacl import bindings, public, secret, signing, utils


# --- hbb_common BytesCodec framing --------------------------------------------------------
def frame(data: bytes) -> bytes:
    n = len(data)
    if n <= 0x3F:
        head = (n << 2).to_bytes(1, "little")
    elif n <= 0x3FFF:
        head = ((n << 2) | 1).to_bytes(2, "little")
    elif n <= 0x3FFFFF:
        head = ((n << 2) | 2).to_bytes(3, "little")
    else:
        head = ((n << 2) | 3).to_bytes(4, "little")
    return head + data


def read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def read_frame(sock) -> bytes:
    first = read_exact(sock, 1)
    head_len = (first[0] & 3) + 1
    head = first + read_exact(sock, head_len - 1)
    n = int.from_bytes(head, "little") >> 2
    return read_exact(sock, n)


# --- the few protobuf bits we need ------------------------------------------------------------
def varint(v: int) -> bytes:
    out = b""
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def field_bytes(num: int, data: bytes) -> bytes:
    return varint((num << 3) | 2) + varint(len(data)) + data


def parse(data: bytes) -> list:
    """Top level fields as (number, wire type, value)."""
    out, i = [], 0
    while i < len(data):
        key, i = read_varint(data, i)
        num, wt = key >> 3, key & 7
        if wt == 0:
            val, i = read_varint(data, i)
        elif wt == 2:
            ln, i = read_varint(data, i)
            val, i = data[i:i + ln], i + ln
        else:
            raise ValueError(f"wire type {wt}")
        out.append((num, wt, val))
    return out


def read_varint(data, i):
    shift = val = 0
    while True:
        b = data[i]
        i += 1
        val |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return val, i


KEY_EXCHANGE, TEST_NAT_REQUEST, TEST_NAT_RESPONSE = 25, 20, 21
PUNCH_HOLE_REQUEST, PUNCH_HOLE_RESPONSE = 8, 11
TEST_NAT_REQ_MSG = field_bytes(TEST_NAT_REQUEST, b"")


def punch_request(server_key_b64: str) -> bytes:
    # id that hbbs can't know (RustDesk IDs are digits), licence_key = the server key
    body = field_bytes(1, b"rustfox-kx-test") + field_bytes(3, server_key_b64.encode())
    return field_bytes(PUNCH_HOLE_REQUEST, body)


def nonce(counter: int) -> bytes:
    return counter.to_bytes(8, "little") + bytes(16)


def run(addr, server_pk: bytes, secure: bool, request: bytes = TEST_NAT_REQ_MSG,
        expect: int = TEST_NAT_RESPONSE) -> None:
    host, port = addr.rsplit(":", 1)
    with socket.create_connection((host, int(port)), timeout=5) as s:
        offer = parse(read_frame(s))
        assert offer and offer[0][0] == KEY_EXCHANGE, f"first message is not a KeyExchange: {offer}"
        keys = [v for n, _, v in parse(offer[0][2]) if n == 1]
        assert len(keys) == 1, "KeyExchange from the server must carry one key"
        their_box_pk = signing.VerifyKey(server_pk).verify(keys[0])  # raises if the signature is bad
        assert len(their_box_pk) == 32 and not their_box_pk[31] & 0x80

        if not secure:
            s.sendall(frame(request))
            reply = parse(read_frame(s))
        else:
            ours = public.PrivateKey.generate()
            sym = utils.random(secret.SecretBox.KEY_SIZE)
            sealed = bindings.crypto_box(sym, bytes(24), their_box_pk, bytes(ours))
            kx = field_bytes(1, bytes(ours.public_key)) + field_bytes(1, sealed)
            s.sendall(frame(field_bytes(KEY_EXCHANGE, kx)))
            box = secret.SecretBox(sym)
            s.sendall(frame(box.encrypt(request, nonce(1)).ciphertext))
            reply = parse(box.decrypt(read_frame(s), nonce(1)))
        assert reply and reply[0][0] == expect, f"unexpected reply: {reply}"


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    addr, pk = sys.argv[1], base64.b64decode(sys.argv[2])
    cases = (
        ("secure", True, TEST_NAT_REQ_MSG, TEST_NAT_RESPONSE),
        ("legacy", False, TEST_NAT_REQ_MSG, TEST_NAT_RESPONSE),
        ("punch", True, punch_request(sys.argv[2]), PUNCH_HOLE_RESPONSE),
    )
    failed = False
    for name, secure, request, expect in cases:
        try:
            run(addr, pk, secure, request, expect)
            print(f"{name}: ok")
        except Exception as exc:  # noqa: BLE001 - report every failure the same way
            print(f"{name}: FAILED ({exc})")
            failed = True
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
