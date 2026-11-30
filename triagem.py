import csv, re, sys
from collections import Counter

# Triagem automatica dos alertas do ids.py
# Le o ids.log, classifica cada bloqueio no MITRE ATT&CK,
# da uma gravidade e gera relatorio.md e alertas.csv.

MITRE = [
    ("agente", "T1595.002", "Varredura de vulnerabilidades", "Alta"),
    ("caminho /.env", "T1552.001", "Busca de senhas em arquivos", "Alta"),
    ("caminho /.git", "T1552.001", "Busca de senhas em arquivos", "Alta"),
    ("caminho /etc/passwd", "T1083", "Descoberta de arquivos", "Alta"),
    ("caminho", "T1595.003", "Varredura por lista de palavras", "Media"),
    ("muitos erros 404", "T1595.003", "Varredura por lista de palavras", "Media"),
    ("muitos acessos", "T1499", "Excesso de acessos (negacao de servico)", "Media"),
]

PADRAO = re.compile(r"^(\S+ \S+) BLOQUEADO (\S+) - (.+)$")


def classificar(motivo):
    for chave, tecnica, nome, grav in MITRE:
        if motivo.startswith(chave):
            return tecnica, nome, grav
    return "-", "Nao classificado", "Baixa"


def main(arquivo="ids.log"):
    alertas = []
    try:
        linhas = open(arquivo, encoding="utf-8")
    except FileNotFoundError:
        print("Nao achei o " + arquivo + ". Rode o ids.py primeiro.")
        return
    for linha in linhas:
        m = PADRAO.match(linha.strip())
        if not m:
            continue
        quando, ip, motivo = m.groups()
        tecnica, nome, grav = classificar(motivo)
        alertas.append([quando, ip, motivo, tecnica, nome, grav])

    with open("alertas.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["quando", "ip", "motivo", "mitre", "tecnica", "gravidade"])
        w.writerows(alertas)

    por_grav = Counter(a[5] for a in alertas)
    por_tec = Counter(a[3] + " " + a[4] for a in alertas)
    r = ["# Relatorio de triagem", ""]
    r.append("Total de alertas: " + str(len(alertas)))
    r.append("Alta: %d | Media: %d | Baixa: %d" % (
        por_grav["Alta"], por_grav["Media"], por_grav["Baixa"]))
    r += ["", "## Tecnicas MITRE ATT&CK vistas"]
    for t, n in por_tec.most_common():
        r.append("- " + t + ": " + str(n))
    r += ["", "## Alertas", "",
          "| Quando | IP | Motivo | MITRE | Gravidade |",
          "|---|---|---|---|---|"]
    for a in alertas:
        r.append("| %s | %s | %s | %s | %s |" % (a[0], a[1], a[2], a[3], a[5]))
    r += ["", "## Proximo passo (N1)",
          "Alta: escalar para N2 e manter o IP bloqueado.",
          "Media: conferir se o IP e conhecido antes de liberar."]
    with open("relatorio.md", "w", encoding="utf-8") as f:
        f.write("\n".join(r) + "\n")

    print("\n".join(r[:4 + len(por_tec) + 2]))
    print("Gerados: relatorio.md e alertas.csv")


if __name__ == "__main__":
    main(*sys.argv[1:])
