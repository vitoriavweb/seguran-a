# replay.py - cliente normal mas que reenvia o mesmo frame automaticamente
import asyncio
import hashlib
import hmac as hmaclib
import os
import struct
import sys
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

MSG_HANDSHAKE      = 0x01
MSG_HANDSHAKE_RESP = 0x02
MSG_PEER_KEY       = 0x03
MSG_E2E            = 0x04

MEU_ID   = uuid.uuid4().bytes
sk       = X25519PrivateKey.generate()
MINHA_PK = sk.public_key().public_bytes(
    serialization.Encoding.Raw,
    serialization.PublicFormat.Raw,
)

peers         = {}
salt_global   = b""
writer_global = None


def hkdf_extract(salt, ikm):
    return hmaclib.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=info).derive(prk)


def derivar_chaves(peer_pk_raw, salt, meu_id, peer_id):
    peer_pub = X25519PublicKey.from_public_bytes(peer_pk_raw)
    Z   = sk.exchange(peer_pub)
    prk = hkdf_extract(salt, Z)
    if meu_id < peer_id:
        key_send = hkdf_expand(prk, b"A2B", 16)
        key_recv = hkdf_expand(prk, b"B2A", 16)
    else:
        key_send = hkdf_expand(prk, b"B2A", 16)
        key_recv = hkdf_expand(prk, b"A2B", 16)
    return key_send, key_recv


async def ler_frame(reader):
    hdr = await reader.readexactly(4)
    n = struct.unpack("!I", hdr)[0]
    return await reader.readexactly(n)


async def enviar_frame(writer, data):
    writer.write(struct.pack("!I", len(data)) + data)
    await writer.drain()


async def loop_receber(reader):
    try:
        while True:
            raw = await ler_frame(reader)
            t = raw[0]

            if t == MSG_PEER_KEY:
                peer_id = raw[1:17]
                peer_pk = raw[17:49]
                ks, kr  = derivar_chaves(peer_pk, salt_global, MEU_ID, peer_id)
                peers[peer_id] = dict(
                    key_send=ks,
                    key_recv=kr,
                    seq_send=0,
                    seq_recv=-1,
                    iv_base_send=os.urandom(4),
                )
                print(f"\n[+] Peer conectado: {peer_id.hex()[:16]}...")
                print("> ", end="", flush=True)

            elif t == MSG_E2E:
                nonce        = raw[1:13]
                sender_id    = raw[13:29]
                recipient_id = raw[29:45]
                seq_bytes    = raw[45:53]
                ct_tag       = raw[53:]
                seq = struct.unpack("!Q", seq_bytes)[0]

                if sender_id in peers:
                    p   = peers[sender_id]
                    aad = sender_id + recipient_id + seq_bytes
                    try:
                        pt = AESGCM(p["key_recv"]).decrypt(nonce, ct_tag, aad)
                        p["seq_recv"] = seq
                        print(f"\n[{sender_id.hex()[:8]}]: {pt.decode()}")
                    except Exception:
                        print(f"\n[AVISO] Tag GCM invalida")
                    print("> ", end="", flush=True)

    except asyncio.IncompleteReadError:
        print("\n[!] Servidor desconectou.")


async def loop_enviar():
    loop = asyncio.get_event_loop()
    while True:
        linha = await loop.run_in_executor(None, sys.stdin.readline)
        linha = linha.rstrip("\n")
        if not linha or not peers:
            continue

        peer_id = next(iter(peers))
        p       = peers[peer_id]

        # usa o seq atual mas NAO incrementa — simula replay
        seq     = p["seq_send"]
        nonce   = p["iv_base_send"] + struct.pack("!Q", seq)
        aad     = MEU_ID + peer_id + struct.pack("!Q", seq)
        ct_tag  = AESGCM(p["key_send"]).encrypt(nonce, linha.encode(), aad)

        frame = (
            bytes([MSG_E2E])
            + nonce
            + MEU_ID
            + peer_id
            + struct.pack("!Q", seq)
            + ct_tag
        )

        # envia a mensagem original
        await enviar_frame(writer_global, frame)
        print(f"[enviado] seq={seq} — mensagem original")

        await asyncio.sleep(0.5)

        # reenvia o MESMO frame (replay attack)
        await enviar_frame(writer_global, frame)
        print(f"[replay]  seq={seq} — mesmo frame reenviado, vitima deve rejeitar!")

        # so incrementa depois de ambos os envios
        p["seq_send"] += 1


async def main(host, port):
    global salt_global, writer_global

    print("=== CLIENTE REPLAY — digita uma mensagem para testar ===\n")

    reader, writer = await asyncio.open_connection(host, port)
    writer_global  = writer

    await enviar_frame(writer, bytes([MSG_HANDSHAKE]) + MEU_ID + MINHA_PK)

    raw = await ler_frame(reader)
    off = 1
    pks_len    = struct.unpack("!I", raw[off:off+4])[0]; off += 4
    pk_srv_der = raw[off:off+pks_len];                   off += pks_len
    crt_len    = struct.unpack("!I", raw[off:off+4])[0]; off += 4
    cert_der   = raw[off:off+crt_len];                   off += crt_len
    sig_len    = struct.unpack("!I", raw[off:off+4])[0]; off += 4
    sig        = raw[off:off+sig_len];                   off += sig_len
    salt       = raw[off:off+16]

    cert = x509.load_der_x509_certificate(cert_der)
    material = pk_srv_der + MINHA_PK + MEU_ID + salt
    cert.public_key().verify(
        sig, material,
        asym_padding.PSS(mgf=asym_padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256(),
    )

    salt_global = salt
    print("Servidor autenticado")
    print("Aguarde um peer conectar, depois digite sua mensagem.\n")
    print("> ", end="", flush=True)

    recv_task = asyncio.create_task(loop_receber(reader))
    send_task = asyncio.create_task(loop_enviar())

    done, pending = await asyncio.wait(
        [recv_task, send_task],
        return_when=asyncio.FIRST_COMPLETED
    )
    for task in pending:
        task.cancel()


if __name__ == "__main__":
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8888
    asyncio.run(main(host, port))