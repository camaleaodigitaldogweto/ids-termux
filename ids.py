import time, subprocess
from triagem import classificar
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler
from http.server import ThreadingHTTPServer

PORTA = 8080
JANELA = 60
MAX_REQ = 30
MAX_ERRO = 10
CAMINHOS = ["/.env", "/admin", "/wp-login",
            "/.git", "/phpmyadmin", "/etc/passwd"]
AGENTES = ["sqlmap", "nikto", "nmap", "nuclei",
           "masscan", "zgrab", "gobuster",
           "gptbot", "claudebot", "strix"]

acessos = defaultdict(deque)
erros = defaultdict(deque)
bloqueados = set()
NL = chr(10)

def registrar(msg):
    linha = time.strftime("%d/%m %H:%M:%S ") + msg
    print(linha)
    with open("ids.log", "a") as f:
        f.write(linha + NL)

def avisar(msg):
    try:
        subprocess.run(["termux-notification",
            "-t", "IDS alerta", "-c", msg],
            timeout=5)
    except Exception:
        pass

def bloquear(ip, motivo):
    if ip in bloqueados:
        return
    bloqueados.add(ip)
    with open("bloqueados.txt", "a") as f:
        f.write(ip + NL)
    registrar("BLOQUEADO " + ip + " - " + motivo)
    avisar("[" + classificar(motivo)[2] + "] " + ip + " " + motivo)

def limpar(fila, agora):
    while fila and agora - fila[0] > JANELA:
        fila.popleft()

class Guarda(BaseHTTPRequestHandler):
    def do_GET(self):
        ip = self.client_address[0]
        agora = time.time()
        if ip in bloqueados:
            self.send_error(403)
            return
        caminho = self.path.lower()
        ua = self.headers.get("User-Agent", "")
        ua = ua.lower()
        acessos[ip].append(agora)
        limpar(acessos[ip], agora)
        registrar(ip + " " + self.path
                  + " | " + ua[:60])
        for c in CAMINHOS:
            if caminho.startswith(c):
                bloquear(ip, "caminho " + c)
        for a in AGENTES:
            if a in ua:
                bloquear(ip, "agente " + a)
        if len(acessos[ip]) > MAX_REQ:
            bloquear(ip, "muitos acessos")
        if ip in bloqueados:
            self.send_error(403)
            return
        if self.path == "/":
            corpo = "ok".encode()
            self.send_response(200)
            self.send_header("Content-Length",
                             str(len(corpo)))
            self.end_headers()
            self.wfile.write(corpo)
            return
        erros[ip].append(agora)
        limpar(erros[ip], agora)
        if len(erros[ip]) > MAX_ERRO:
            bloquear(ip, "muitos erros 404")
        self.send_error(404)

    do_POST = do_GET

    def log_message(self, *args):
        pass

try:
    for linha in open("bloqueados.txt"):
        bloqueados.add(linha.strip())
except FileNotFoundError:
    pass

registrar("IDS ligado na porta " + str(PORTA))
srv = ThreadingHTTPServer(("127.0.0.1", PORTA), Guarda)
srv.serve_forever()
