# Mini-SOC no Android (Termux)

Laboratorio de defesa feito no celular, so com ferramentas abertas e custo zero.
Simula o fluxo de um SOC: detectar, bloquear, classificar e proteger o registro.

## As tres partes

| Parte | Arquivo | O que faz |
|---|---|---|
| Detectar e bloquear (IDS/IPS) | `ids.py` | Servidor na porta 8080 que detecta varredura e bloqueia o IP com 403 e alerta no celular |
| Triagem | `triagem.py` | Le o log, classifica cada alerta no MITRE ATT&CK, da gravidade e gera relatorio |
| Integridade do log | `lacre.sh` | Assina o log com ML-DSA-65 (NIST FIPS 204, pos-quantico) e confere se alguem mexeu |

## O que o IDS detecta
- Caminhos sensiveis: /.env, /.git, /admin, /wp-login, /phpmyadmin, /etc/passwd
- Ferramentas de varredura e robos de IA pelo User-Agent: sqlmap, nikto, nmap, nuclei, masscan, gobuster e outros
- Volume: mais de 30 acessos ou 10 erros 404 em 60 segundos

## Triagem MITRE ATT&CK

| Sinal | Tecnica | Gravidade |
|---|---|---|
| Ferramenta de varredura | T1595.002 | Alta |
| /.env ou /.git | T1552.001 | Alta |
| /etc/passwd | T1083 | Alta |
| Outros caminhos e muitos 404 | T1595.003 | Media |
| Muitos acessos | T1499 | Media |

## Como testar
Requisitos: Termux, `pkg install python openssl-tool termux-api`

    python ids.py
    curl localhost:8080/
    curl -A nikto localhost:8080/
    python triagem.py
    bash lacre.sh selar
    bash lacre.sh conferir

Teste do lacre: acrescente uma linha falsa no `ids.log` e rode `bash lacre.sh conferir`.
O resultado muda de "Signature Verified Successfully" para "Signature Verification Failure".

## Limites
- Sem root, o Android nao tem firewall do sistema: o bloqueio vale so para o servidor do script.
- O servidor ouve apenas o proprio aparelho (127.0.0.1).
- Quem tiver o celular e a chave secreta pode reassinar o log. A chave nunca vai para o repositorio.

## Aviso
Projeto de estudo. Use apenas em ambiente proprio.

## O que pratiquei
Deteccao por assinatura e por volume, resposta automatica (IPS), triagem de alertas
com MITRE ATT&CK, criptografia pos-quantica e cuidado com dados sensiveis.
