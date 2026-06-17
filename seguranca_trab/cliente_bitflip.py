# atacante.py - simula um cliente malicioso mandando mensagem adulterada
import asyncio
import os
import struct
import uuid

MSG_HANDSHAKE      = 0x01
MSG_HANDSHAKE_RESP = 0x02
MSG_PEER_KEY       = 0x03
MSG_E2E            = 0x04


async def ler_frame(reader):
    hdr = await reader.readexactly(4)
    n = struct.unpack("!I", hdr)[0]
    return await reader.readexactly(n)


async def enviar_frame(writer, data):
    writer.write(struct.pack("!I", len(data)) + data)
    await writer.drain()


async def main():
    MEU_ID  = uuid.uuid4().bytes
    PK_FAKE = os.urandom(32)  # chave X25519 falsa

    reader, writer = await asyncio.open_connection("127.0.0.1", 8888)

    # faz handshake normal com o servidor
    await enviar_frame(writer, bytes([MSG_HANDSHAKE]) + MEU_ID + PK_FAKE)

    # recebe resposta do handshake (ignora verificacao, e um atacante)
    await ler_frame(reader)
    print("conectado ao servidor")

    # espera o servidor avisar de um peer real conectado
    print("Aguardando peer real conectar...")
    raw = await ler_frame(reader)

    if raw[0] != MSG_PEER_KEY:
        print("Nenhum peer encontrado.")
        return

    peer_id = raw[1:17]
    print(f"Peer real encontrado: {peer_id.hex()[:16]}...")

    # monta frame E2E com ciphertext adulterado
    # o ciphertext e lixo aleatorio — nao foi cifrado com a chave correta
    nonce               = os.urandom(12)
    ciphertext_adulterado = os.urandom(48)  # lixo aleatorio

    frame = (
        bytes([MSG_E2E])
        + nonce
        + MEU_ID                     # sender_id
        + peer_id                    # recipient_id (peer real)
        + struct.pack("!Q", 0)       # seq_no = 0
        + ciphertext_adulterado
    )

    await enviar_frame(writer, frame)
    print("Frame adulterado enviado!")

    writer.close()


asyncio.run(main())