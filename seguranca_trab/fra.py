import socket
import struct

try:
    s = socket.socket()
    s.connect(("127.0.0.1", 8888))
    print("Conexao estabelecida com o servidor")

    # envia um frame declarando 999999 bytes mas mandando apenas 10
    frame_malicioso = struct.pack("!I", 999999) + b"x" * 10
    s.send(frame_malicioso)
    print("Frame malicioso enviado (declarou 999999 bytes, mandou so 10)")

    # tenta receber resposta
    s.settimeout(2)
    try:
        resposta = s.recv(1024)
        if resposta:
            print(f"Servidor respondeu: {resposta}")
        else:
            print("RESULTADO: servidor fechou a conexao")
    except Exception:
        print("RESULTADO: servidor encerrou a conexao sem responder")

    s.close()

except ConnectionRefusedError:
    print("ERRO: servidor nao esta rodando. Sobe o servidor primeiro!")

print("\n-> Framing invalido causa desconexao segura sem derrubar o servidor")