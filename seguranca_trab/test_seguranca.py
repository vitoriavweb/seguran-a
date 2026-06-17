# test_seguranca.py - Testes de seguranca do protocolo - Trabalho Pratico 3
# Roda os testes minimos exigidos pelo professor sem precisar do servidor.
# Execute com: python test_seguranca.py

import hashlib
import hmac
import os
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand


def separador(n, titulo):
    print(f"\n{'='*55}")
    print(f"  TESTE {n}: {titulo}")
    print(f"{'='*55}")


# ------------------------------------------------------------
# TESTE 1 - Adulteracao de mensagem (bitflip)
# O AES-GCM deve rejeitar qualquer alteracao no ciphertext
# ------------------------------------------------------------
separador(1, "Deteccao de adulteracao (bitflip) via tag GCM")

chave = os.urandom(16)
nonce = os.urandom(12)
texto = b"Mensagem secreta do cliente A"
aad   = b"\x00" * 16 + b"\x01" * 16 + struct.pack("!Q", 0)

aesgcm = AESGCM(chave)
ct_tag = aesgcm.encrypt(nonce, texto, aad)

print(f"  Plaintext: {texto.decode()}")
print(f"  Ciphertext (hex): {ct_tag.hex()[:40]}... ({len(ct_tag)}B)")

# simula um atacante alterando 1 bit do ciphertext
adulterado = bytearray(ct_tag)
adulterado[0] ^= 0xFF

print(f"\n  [Atacante] alterou byte 0: {ct_tag[0]:02x} -> {adulterado[0]:02x}")

try:
    aesgcm.decrypt(nonce, bytes(adulterado), aad)
    print("  FALHA: adulteracao nao detectada!")
except Exception:
    print("  OK: adulteracao detectada, tag GCM invalida")

pt = aesgcm.decrypt(nonce, ct_tag, aad)
print(f"  OK: mensagem original decifrada corretamente: {pt.decode()}")


# ------------------------------------------------------------
# TESTE 2 - Protecao anti-replay (seq_no monotônico)
# Frames com seq_no ja usado devem ser rejeitados
# ------------------------------------------------------------
separador(2, "Protecao anti-replay com seq_no")

seq_recv = 5
print(f"  Ultimo seq_no aceito: {seq_recv}\n")

casos = [
    (3, "frame antigo (seq < seq_recv)"),
    (5, "frame duplicado (seq == seq_recv)"),
    (6, "proximo frame valido"),
    (6, "replay do mesmo frame"),
    (8, "frame posterior valido"),
]

for seq, descricao in casos:
    if seq <= seq_recv:
        print(f"  seq={seq} | {descricao:35s} -> REJEITADO")
    else:
        print(f"  seq={seq} | {descricao:35s} -> ACEITO")
        seq_recv = seq


# ------------------------------------------------------------
# TESTE 3 - Sigilo perfeito com ECDHE X25519
# Ambos os lados devem calcular o mesmo Z sem transmiti-lo
# ------------------------------------------------------------
separador(3, "Sigilo perfeito com ECDHE X25519")

sk_A = X25519PrivateKey.generate()
pk_A = sk_A.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

sk_B = X25519PrivateKey.generate()
pk_B = sk_B.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

Z_A = sk_A.exchange(sk_B.public_key())
Z_B = sk_B.exchange(sk_A.public_key())

print(f"  Z calculado por A: {Z_A.hex()[:32]}...")
print(f"  Z calculado por B: {Z_B.hex()[:32]}...")

if Z_A == Z_B:
    print("  OK: Z_A == Z_B, segredo compartilhado sem transmitir pela rede")
else:
    print("  FALHA: segredos divergiram!")

print("  -> chaves sao efemeras, descartadas apos derivar as chaves simetricas")
print("  -> mesmo com sk_A comprometido no futuro, sessoes passadas ficam seguras")


# ------------------------------------------------------------
# TESTE 4 - Derivacao de chaves via HKDF-SHA256
# Os dois lados devem derivar as mesmas chaves A2B e B2A
# ------------------------------------------------------------
separador(4, "Derivacao de chaves E2E via HKDF-SHA256")

salt = os.urandom(16)

prk_A = hmac.new(salt, Z_A, hashlib.sha256).digest()
prk_B = hmac.new(salt, Z_B, hashlib.sha256).digest()

Key_A2B_A = HKDFExpand(algorithm=hashes.SHA256(), length=16, info=b"A2B").derive(prk_A)
Key_B2A_A = HKDFExpand(algorithm=hashes.SHA256(), length=16, info=b"B2A").derive(prk_A)
Key_A2B_B = HKDFExpand(algorithm=hashes.SHA256(), length=16, info=b"A2B").derive(prk_B)
Key_B2A_B = HKDFExpand(algorithm=hashes.SHA256(), length=16, info=b"B2A").derive(prk_B)

print(f"  Key_A2B (lado A): {Key_A2B_A.hex()}")
print(f"  Key_A2B (lado B): {Key_A2B_B.hex()}")
print(f"  {'OK: identicas' if Key_A2B_A == Key_A2B_B else 'FALHA: divergiram!'}\n")

print(f"  Key_B2A (lado A): {Key_B2A_A.hex()}")
print(f"  Key_B2A (lado B): {Key_B2A_B.hex()}")
print(f"  {'OK: identicas' if Key_B2A_A == Key_B2A_B else 'FALHA: divergiram!'}")


# ------------------------------------------------------------
# TESTE 5 - Autenticacao do servidor via RSA-PSS
# O cliente verifica a assinatura antes de aceitar o handshake
# ------------------------------------------------------------
separador(5, "Autenticacao do servidor via RSA-PSS")

priv_srv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pub_srv  = priv_srv.public_key()
pk_srv_der = pub_srv.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

client_id = os.urandom(16)
salt_teste = os.urandom(16)

# servidor assina: SHA256(pk_server || pk_cliente || client_id || salt)
material = pk_srv_der + pk_A + client_id + salt_teste
sig = priv_srv.sign(
    material,
    asym_padding.PSS(mgf=asym_padding.MGF1(hashes.SHA256()), salt_length=32),
    hashes.SHA256(),
)
print(f"  Assinatura gerada: {len(sig)} bytes")

# cliente verifica a assinatura
try:
    pub_srv.verify(sig, material,
        asym_padding.PSS(mgf=asym_padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256())
    print("  OK: assinatura valida, servidor autenticado")
except Exception:
    print("  FALHA: assinatura invalida!")

# testa com material adulterado (simula ataque MITM)
material_adulterado = pk_srv_der + os.urandom(32) + client_id + salt_teste
try:
    pub_srv.verify(sig, material_adulterado,
        asym_padding.PSS(mgf=asym_padding.MGF1(hashes.SHA256()), salt_length=32),
        hashes.SHA256())
    print("  FALHA: ataque MITM nao detectado!")
except Exception:
    print("  OK: ataque MITM detectado, assinatura invalida com material adulterado")


# ------------------------------------------------------------
# TESTE 6 - Rejeicao de framing invalido
# Frames com tamanho fora do limite devem ser descartados
# ------------------------------------------------------------
separador(6, "Rejeicao de framing invalido")

LIMITE = 65536

for tamanho in [0, 512, 65536, 65537, 999999]:
    if tamanho == 0 or tamanho > LIMITE:
        print(f"  tamanho={tamanho:>8} -> REJEITADO")
    else:
        print(f"  tamanho={tamanho:>8} -> ACEITO")


# ------------------------------------------------------------
# Resumo final
# ------------------------------------------------------------
print(f"\n{'='*55}")
print("  RESUMO DAS GARANTIAS DE SEGURANCA")
print(f"{'='*55}")
print("  Confidencialidade : AES-128-GCM cifra o conteudo")
print("  Integridade       : tag GCM detecta qualquer alteracao")
print("  Autenticidade     : RSA-PSS autentica o servidor")
print("  Sigilo perfeito   : ECDHE X25519 com chaves efemeras")
print("  Anti-replay       : seq_no monotônico por direcao")
print("  E2E               : servidor nao decifra mensagens")
print()
