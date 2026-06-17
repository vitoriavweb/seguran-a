import asyncio
import os
import struct
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

#tipos de mensagens
MSG_HANDSHAKE      = 0x01
MSG_HANDSHAKE_RESP = 0x02
MSG_PEER_KEY       = 0x03
MSG_E2E            = 0x04

#chave rsa e certificado
def gerar_rsa_cert():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nome = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "serverok")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(nome)
        .issuer_name(nome)
        .public_key(priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.utcnow())
        .not_valid_after(datetime.utcnow() + timedelta(days=365))
        .sign(priv, hashes.SHA256())
    )
    return priv, cert #retorna key priv e cert

# executa a funcao e guarda os resultados
RSA_PRIV, CERT = gerar_rsa_cert()

# converte para bytes para poder enviar pela rede
CERT_DER = CERT.public_bytes(serialization.Encoding.DER)
PK_SERVER_DER = RSA_PRIV.public_key().public_bytes(
    serialization.Encoding.DER,
    serialization.PublicFormat.SubjectPublicKeyInfo,
)

# salt unico gerado uma vez para todos os clientes
SALT_GLOBAL = os.urandom(16)

# tabela de sessoes ativas
sessions = {}


async def ler_frame(reader):
    hdr = await reader.readexactly(4)
    n = struct.unpack("!I", hdr)[0]
    if n > 65536:
        raise ValueError(f"erro,{n} bytes")
    return await reader.readexactly(n)

async def enviar_frame(writer, data):
    writer.write(struct.pack("!I", len(data)) + data)
    await writer.drain()


async def handle_cliente(reader, writer):
    addr = writer.get_extra_info("peername")
    cid = None

    try:
        raw = await ler_frame(reader)
        if len(raw) != 49 or raw[0] != MSG_HANDSHAKE:
            raise ValueError("Handshake invalido")

        cid = raw[1:17] #extrair o id
        pk_client = raw[17:49] #extrair chave
        print(f"[+] Cliente conectou: {cid.hex()[:16]}...")

        #Assinatura RSA-PSS e resposta do handshake
        material = PK_SERVER_DER + pk_client + cid + SALT_GLOBAL
        sig = RSA_PRIV.sign(
            material,
            asym_padding.PSS(mgf=asym_padding.MGF1(hashes.SHA256()), salt_length=32),
            hashes.SHA256(),
        )
        
        #resposta do server ao cliente
        resp = (
            bytes([MSG_HANDSHAKE_RESP])
            + struct.pack("!I", len(PK_SERVER_DER)) + PK_SERVER_DER
            + struct.pack("!I", len(CERT_DER))      + CERT_DER
            + struct.pack("!I", len(sig))            + sig
            + SALT_GLOBAL
        )
        await enviar_frame(writer, resp)
        print(f"    Handshake respondido para {cid.hex()[:8]}...")

        # registra o cliente na tabela de sessoes
        sessions[cid] = dict(
            writer=writer,
            public_key=pk_client,
            seq_recv=-1,
            seq_send=0,
            salt=SALT_GLOBAL,
        )
        print(f"    Sessao registrada: {cid.hex()[:8]}...")

        # manda para o novo cliente as chaves dos peers ja conectados
        for outro_cid, s in list(sessions.items()):
            if outro_cid != cid:
                await enviar_frame(
                    writer,
                    bytes([MSG_PEER_KEY]) + outro_cid + s["public_key"]
                )
                print(f"    Enviou chave de {outro_cid.hex()[:8]}... ao novo cliente")

        # avisa os peers ja conectados que um novo cliente chegou
        anuncio = bytes([MSG_PEER_KEY]) + cid + pk_client
        for outro_cid, s in list(sessions.items()):
            if outro_cid != cid:
                try:
                    await enviar_frame(s["writer"], anuncio)
                    print(f"    Avisou {outro_cid.hex()[:8]}... do novo peer")
                except Exception as e:
                    print(f"    Erro ao avisar peer: {e}")

        #loop esperando mensagens para repassar
        while True:
            raw = await ler_frame(reader)
            if not raw:
                break

            if raw[0] != MSG_E2E:
                print(f"Tipo desconhecido: {raw[0]:#x}")
                continue

            # frame minimo: 1+12+16+16+8+16 = 69 bytes
            if len(raw) < 69:
                print(f"Frame muito curto ({len(raw)}B), descartado")
                continue

            # le o recipient_id na posicao 29 do frame
            recipient_id = raw[29:45]

            if recipient_id in sessions:
                await enviar_frame(sessions[recipient_id]["writer"], raw)
                print(f"  Relay {cid.hex()[:8]}→{recipient_id.hex()[:8]} [{len(raw)}B]")
            else:
                print(f"  Destinatario nao encontrado")


    except asyncio.IncompleteReadError:
        print(f"[-] Cliente desconectou: {cid.hex()[:8] if cid else addr}")
    except Exception as e:
        print(f"[!] Erro: {e}")
    finally:
        if cid and cid in sessions:
            del sessions[cid]
            print(f"    Sessao removida: {cid.hex()[:8]}...")
        try:
            writer.close()
        except Exception:
            pass

async def main():
    print("Servidor iniciado na porta 8888")
    print("Aguardando conexoes...")
    srv = await asyncio.start_server(handle_cliente, "0.0.0.0", 8888)
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
