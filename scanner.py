import socket
import sys
import time
import ipaddress
import errno
import select
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

print("-" * 45)
print("    NETWORK SECURITY SCANNER")
print("=" * 45)

print("Data da Análise:", datetime.now().strftime("%d/%m/%Y %H:%M:%S"))

def validar_ip():
    while True:
        try:
            ip = entrada_com_tempo("\nDigite o endereço IP que deseja analisar: ")

            ipaddress.IPv4Address(ip)
            return ip

        except ipaddress.AddressValueError:
            print("Erro: Endereço IP Inválido. Tente novamente.")


def entrada_com_tempo(mensagem, tempo_limite=15):
    print(mensagem, end="", flush=True)

    entrada, _, _ = select.select([sys.stdin], [], [], tempo_limite)

    if entrada:
        return sys.stdin.readline().strip()

    else:
        print("\nTempo limite de 15 segundos excedido. Encerrando o programa.")
        sys.exit()


def selecionar_portas():
    print("\n=== MODO DE VARREDURA ===")
    print("1 - Portas Conhecidas")
    print("2 - Intervalo Personalizado")
    print("3 - Todas as Portas TCP")

    while True:
        opcao = entrada_com_tempo("\nEscolha o Modo de Varredura: ")

        if opcao in ("1", "2", "3"):
            break

        print("Opção Inválida! Escolha 1, 2 ou 3.")

    if opcao == "1":
        portas = [21, 22, 25, 53, 80, 443, 445, 8000]
        print("Modo Selecionado: Portas Conhecidas")
        return portas

    elif opcao == "2":
        while True:
            try:
                porta_inicial = int(entrada_com_tempo("Digite a Porta Inicial: "))
                porta_final = int(entrada_com_tempo("Digite a Porta Final: "))

            except ValueError:
                print("Erro: Digite apenas números para as portas. Tente novamente.")
                continue

            if not (1 <= porta_inicial <= 65535):
                print("Erro: Porta Inicial Inválida.")
                continue

            if not (1 <= porta_final <= 65535):
                print("Erro: Porta Final Inválida.")
                continue

            if porta_inicial > porta_final:
                print("Erro: A porta inicial não pode ser maior que a final.")
                continue

            break

        print("Modo Selecionado: Intervalo Personalizado")
        portas = list(range(porta_inicial, porta_final + 1))
        return portas

    elif opcao == "3":
        print("Modo Selecionado: Todas as Portas TCP")

        portas = list(range(1, 65536))
        return portas

    else:
        print("Opção Inválida!")

def analisar_uma_porta(ip, porta):

    conexao = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        conexao.settimeout(0.5)

        inicio = time.perf_counter()

        resultado = conexao.connect_ex((ip, porta))

        fim = time.perf_counter()

        tempo_resposta = (fim - inicio) * 1000

        if resultado == 0:
            status = "ABERTA"

        elif resultado == errno.ECONNREFUSED:
            status = "FECHADA"

        else:
            status = "SEM RESPOSTA"

        return porta, status, tempo_resposta, resultado

    finally:
        conexao.close()


def identificar_servico(porta):


    if porta == 8000:
        return "HTTP - Servidor de Teste"

    try:
        servico = socket.getservbyport(porta, "tcp")
        return servico.upper()

    except OSError:
        return "Desconhecido"

def consultar_https(ip, porta):

    contexto = ssl.create_default_context()

    try:
        with socket.create_connection((ip, porta), timeout=2) as conexao:

            with contexto.wrap_socket(conexao, server_hostname=ip) as conexao_tls:

                versao_tls = conexao_tls.version()

                certificado = conexao_tls.getpeercert()

                return versao_tls, certificado

    except (OSError, ssl.SSLError):
        return None


def consultar_banner_http(ip, porta):

    try:
        with socket.create_connection((ip, porta), timeout=0.5) as conexao:

            requisicao = (
                f"HEAD / HTTP/1.1\r\n"
                f"Host: {ip}\r\n"
                f"Connection: Close\r\n\r\n"
            )

            conexao.sendall(requisicao.encode())

            resposta = conexao.recv(1024).decode("utf-8", errors="replace")


            if not resposta.startswith("HTTP/"):
                return "Resposta não identificada como HTTP."

            status_http = resposta.splitlines()[0]

            for linha in resposta.splitlines():

                if linha.lower().startswith("server:"):
                    return status_http, linha.split(":", 1)[1].strip()

        return "Identificação do servidor não encontrada."

    except OSError:
        return "Não foi possível obter informações HTTP."


def analisar_portas(ip, portas):

    abertas = 0
    fechadas = 0
    sem_resposta = 0

    print("\nIniciando análise de portas...")
    print("-" * 45)

    inicio_analise = time.perf_counter()

    with ThreadPoolExecutor(max_workers=100) as executor:

        resultados = executor.map(analisar_uma_porta, [ip] * len(portas), portas)

        for porta, status, tempo_resposta, resultado in resultados:

            servico = identificar_servico(porta)

            if status == "ABERTA":
                print(f"[ABERTA] Porta {porta} - Serviço: {servico} - Tempo: {tempo_resposta:.2f} ms")

                resultado_http = consultar_banner_http(ip, porta)

                if isinstance(resultado_http, tuple):
                    status_http, servidor = resultado_http

                    print("    Protocolo: HTTP")
                    print(f"    Status: {status_http}")
                    print(f"    Servidor: {servidor}")

                else:
                    resultado_https = consultar_https(ip, porta)

                    if isinstance(resultado_https, tuple):
                        versao_tls, certificado = resultado_https

                        print("   Protocolo: HTTPS")
                        print(f"   Versão TLS: {versao_tls}")
                        print("   Certificado: Validado")

                abertas += 1

            elif status == "FECHADA":
                print(f"[FECHADA] Porta {porta} - Serviço: {servico} - Tempo: {tempo_resposta:.2f} ms")
                fechadas += 1

            else:
                print(f"[SEM RESPOSTA] Porta {porta} - Serviço: {servico} - Código: {resultado}")
                sem_resposta += 1

    fim_analise = time.perf_counter()

    tempo_total = fim_analise - inicio_analise

    percentual_abertas = (abertas / len(portas)) * 100

    percentual_fechadas = (fechadas / len(portas)) * 100

    percentual_sem_resposta = (sem_resposta / len(portas)) * 100

    print("\n=== RESUMO DA ANÁLISE ===")
    print("Endereço IP Analisado:", ip)
    print("Portas Analisadas:", len(portas))
    print(f"Portas Abertas: {abertas} ({percentual_abertas:.2f}%)")
    print(f"Portas Fechadas: {fechadas} ({percentual_fechadas:.2f}%)")
    print(f"Portas Sem Resposta: {sem_resposta} ({percentual_sem_resposta:.2f}%)")
    print(f"Tempo Total da Análise: {tempo_total:.4f} segundos")
    print("\n=== AVALIAÇÃO DA VARREDURA ===")

    if abertas == 0:
        print("ALERTA: Nenhuma porta aberta foi identificada.")

    elif abertas == 1:
        print("ALERTA: Foi identificada 1 porta aberta no endereço analisado.")

    else:
        print(f"ALERTA: Foram identificadas {abertas} portas abertas no endereço analisado.")


ip = validar_ip()

print("\nEndereço IP Informado:", ip)

portas = selecionar_portas()

analisar_portas(ip, portas)
