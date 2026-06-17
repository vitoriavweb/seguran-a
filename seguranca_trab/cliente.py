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

# tipos de mensagem
MSG_HANDSHAKE      = 0x01
MSG_HANDSHAKE_RESP = 0x02
MSG_PEER_KEY       = 0x03
MSG_E2E            = 0x04

# identificador unico do cliente, gerado a cada execucao
#gera id unico a cada execução
MEU_ID = uuid.uuid4().bytes

# par X25519 efemero — chave privada nunca sai deste processo
# chave para ser enviada
sk = X25519PrivateKey.generate()     #gera chave priv
MINHA_PK = sk.public_key().public_bytes(     #pega publica da priv
    serialization.Encoding.Raw,
    serialization.PublicFormat.Raw,     #define formato
)

# estado do cliente
peers = {}   #informações sobre clientes
salt_global = b""
writer_global = None


# HKDF-Extract: mistura o salt com o segredo ECDH para gerar o PRK
def hkdf_extract(salt, ikm):
    return hmaclib.new(salt, ikm, hashlib.sha256).digest()


# HKDF-Expand: gera a chave final a partir do PRK
#expande
def hkdf_expand(prk, info, length):
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=info).derive(prk)

#cria chaves secretas pra enviar e receber
def derivar_chaves_e2e(peer_pk_raw, salt, meu_id, peer_id):
    # calcula o segredo compartilhado ECDH com a chave publica do peer
    peer_pub = X25519PublicKey.from_public_bytes(peer_pk_raw)
    Z = sk.exchange(peer_pub) #os clientes chegam no mesmo resultado

    # deriva o PRK misturando Z com o salt
    prk = hkdf_extract(salt, Z)

    # determina quem e A e quem e B pela ordem dos IDs
    # garante que os dois lados usem a mesma chave para cada direcao
    if meu_id < peer_id:      #id menor
        key_send = hkdf_expand(prk, b"A2B", 16)
        key_recv = hkdf_expand(prk, b"B2A", 16)
    else:
        key_send = hkdf_expand(prk, b"B2A", 16)
        key_recv = hkdf_expand(prk, b"A2B", 16)

    print(f"Chaves E2E derivadas para {peer_id.hex()[:8]}... [valores protegidos]")
    return key_send, key_recv


# framing TCP com prefixo de 4 bytes
#le mensagem enviada
async def ler_frame(reader):
    hdr = await reader.readexactly(4)
    n = struct.unpack("!I", hdr)[0]
    if n > 65536:
        raise ValueError(f"Frame muito grande: {n} bytes")
    return await reader.readexactly(n)

#envia mensagem
async def enviar_frame(writer, data):
    writer.write(struct.pack("!I", len(data)) + data)
    await writer.drain()

#cifra mensagem
def cifrar_mensagem(peer_id, plaintext):
    if len(plaintext) > 4096:
        raise ValueError("Mensagem longa")

    p = peers[peer_id] #dados do destinatario
    seq = p["seq_send"]
    p["seq_send"] += 1 #sequencia diferente

    # nonce = IV_base(4B) + seq_no(8B) — unico por mensagem
    #base + bytes seq
    nonce = p["iv_base_send"] + struct.pack("!Q", seq)

    # AAD protege a mensagem nao cifrada, autenticação
    aad = MEU_ID + peer_id + struct.pack("!Q", seq)

    # cifra com AES-128-GCM, o resultado ja inclui a tag de 16 bytes
    #para mensagens nao adulteradas 
    ct_tag = AESGCM(p["key_send"]).encrypt(nonce, plaintext, aad)

    # monta o frame completo
    return (
        bytes([MSG_E2E])
        + nonce
        + MEU_ID
        + peer_id
        + struct.pack("!Q", seq)
        + ct_tag
    )


def decifrar_mensagem(raw):
    # extrai cada campo do frame pela posicao
    nonce        = raw[1:13]
    sender_id    = raw[13:29]
    recipient_id = raw[29:45]
    seq_bytes    = raw[45:53]
    ct_tag       = raw[53:]

    seq = struct.unpack("!Q", seq_bytes)[0]

    if sender_id not in peers:
        raise ValueError(f"Remetente desconhecido: {sender_id.hex()[:8]}")

    p = peers[sender_id]

    # protecao anti-replay: rejeita seq_no repetido ou antigo
    if seq <= p["seq_recv"]:
        raise ValueError(f"REPLAY detectado! seq={seq}, ultimo aceito={p['seq_recv']}")

    # reconstroi o AAD igual ao que o remetente usou
    aad = sender_id + recipient_id + seq_bytes

    try:
        plaintext = AESGCM(p["key_recv"]).decrypt(nonce, ct_tag, aad)
    except Exception:
        raise ValueError("Tag GCM invalida — mensagem adulterada!")

    #retorna id e mensagem
    p["seq_recv"] = seq
    return sender_id, plaintext


async def loop_receber(reader):
    try:
        while True:
            raw = await ler_frame(reader)
            t = raw[0]

            if t == MSG_PEER_KEY:
                # servidor avisou que um novo peer conectou
                peer_id = raw[1:17]
                peer_pk = raw[17:49]
                ks, kr = derivar_chaves_e2e(peer_pk, salt_global, MEU_ID, peer_id)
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
                try:
                    #chama função e mostra mensagem
                    sender_id, pt = decifrar_mensagem(raw)
                    print(f"\n[{sender_id.hex()[:8]}]: {pt.decode('utf-8', errors='replace')}")
                    print("> ", end="", flush=True)
                except ValueError as e:
                    print(f"\n[AVISO DE SEGURANCA] {e}")
                    print("> ", end="", flush=True)

    except asyncio.IncompleteReadError:
        print("\n[!] Servidor desconectou.")


async def loop_enviar():
    loop = asyncio.get_event_loop()
    while True:
        linha = await loop.run_in_executor(None, sys.stdin.readline)
        linha = linha.rstrip("\n")
        if not linha:
            continue

        if not peers:
            print("Aguardando algum peer conectar...")
            continue

        # se so tem um peer, manda direto
        if len(peers) == 1:
            peer_id = next(iter(peers))
        else:
            ids = list(peers.keys())
            print("Peers disponiveis:")
            for i, pid in enumerate(ids, 1):
                print(f"  {i}: {pid.hex()[:16]}...")
            escolha = await loop.run_in_executor(None, input, "Escolha (numero): ")
            try:
                peer_id = ids[int(escolha) - 1]
            except (ValueError, IndexError):
                print("Escolha invalida.")
                continue

        try:
            frame = cifrar_mensagem(peer_id, linha.encode("utf-8"))
            await enviar_frame(writer_global, frame)
        except Exception as e:
            print(f"Erro ao enviar: {e}")


async def main(host, port):
    global salt_global, writer_global

    print(f"Conectando a {host}:{port}...")
    reader, writer = await asyncio.open_connection(host, port)
    writer_global = writer

    # envia handshake com o client_id e a chave publica X25519
    await enviar_frame(writer, bytes([MSG_HANDSHAKE]) + MEU_ID + MINHA_PK)
    print(f"Handshake enviado. Meu ID: {MEU_ID.hex()[:16]}...")

    # recebe a resposta do servidor
    raw = await ler_frame(reader)
    if not raw or raw[0] != MSG_HANDSHAKE_RESP:
        raise RuntimeError("Resposta de handshake invalida")

    # parseia os campos da resposta
    off = 1
    pks_len    = struct.unpack("!I", raw[off:off+4])[0]; off += 4
    pk_srv_der = raw[off:off+pks_len];                   off += pks_len
    crt_len    = struct.unpack("!I", raw[off:off+4])[0]; off += 4
    cert_der   = raw[off:off+crt_len];                   off += crt_len
    sig_len    = struct.unpack("!I", raw[off:off+4])[0]; off += 4
    sig        = raw[off:off+sig_len];                   off += sig_len
    salt       = raw[off:off+16]

    # verifica a assinatura RSA-PSS do servidor
    cert = x509.load_der_x509_certificate(cert_der)
    material = pk_srv_der + MINHA_PK + MEU_ID + salt
    try:
        cert.public_key().verify(
            sig, material,
            asym_padding.PSS(mgf=asym_padding.MGF1(hashes.SHA256()), salt_length=32),
            hashes.SHA256(),
        )
    except Exception:
        raise RuntimeError("Assinatura RSA-PSS invalida — servidor nao autenticado!")

    salt_global = salt
    print("Servidor autenticado com sucesso")
    print(f"\nConectado! Seu ID: {MEU_ID.hex()[:24]}...")
    print("Aguarde um peer conectar para comecar.\n")
    print("> ", end="", flush=True)

    # inicia os dois loops ao mesmo tempo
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
    try:
        asyncio.run(main(host, port))
    except KeyboardInterrupt:
        print("\nAte logo!")
    except Exception as e:
        print(f"Erro: {e}")
        sys.exit(1)