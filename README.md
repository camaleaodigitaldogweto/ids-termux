# Mini-SOC no Android (Termux)

Laboratório de defesa feito no celular, só com ferramentas abertas e custo zero.
Simula o fluxo de trabalho de um analista de SOC N1: **detectar, bloquear, classificar e proteger o registro**.

> **Em resumo:** IDS/IPS em Python, triagem de alertas com MITRE ATT&CK, relatório para escalonamento e log assinado com criptografia pós-quântica (ML-DSA-65). Roda no Android, sem root, como serviço supervisionado.

## As três partes

| Parte | Arquivo | O que faz |
|---|---|---|
| Detectar e bloquear (IDS/IPS) | `ids.py` | Servidor local que reconhece sinais de varredura, bloqueia a origem e avisa no celular |
| Triagem | `triagem.py` | Lê o log, classifica cada alerta no MITRE ATT&CK, dá gravidade e gera relatório |
| Integridade do log | `lacre.sh` | Assina o log com ML-DSA-65 (NIST FIPS 204) e mostra se alguém mexeu nele |

## O que o IDS observa
- Pedidos a caminhos sensíveis (arquivos de configuração, painéis de administração)
- Ferramentas de varredura conhecidas, identificadas pelo User-Agent
- Volume fora do normal: excesso de acessos ou de erros 404 em pouco tempo

Os limites de volume ficam no topo do `ids.py` e podem ser ajustados.

## Triagem MITRE ATT&CK

| Sinal | Técnica | Gravidade |
|---|---|---|
| Ferramenta de varredura | T1595.002 | Alta |
| Busca de segredos em arquivos | T1552.001 | Alta |
| Descoberta de arquivos do sistema | T1083 | Alta |
| Varredura por lista de palavras | T1595.003 | Média |
| Excesso de acessos | T1499 | Média |

## Exemplo de saída

Alerta registrado pelo IDS (teste no próprio aparelho):

    02/12 10:20:01 BLOQUEADO 127.0.0.1 - agente nikto

Relatório da triagem:

    # Relatorio de triagem
    Total de alertas: 1
    Alta: 1 | Media: 0 | Baixa: 0
    ## Tecnicas MITRE ATT&CK vistas
    - T1595.002 Varredura de vulnerabilidades: 1

Lacre do log:

    bash lacre.sh conferir   ->  Signature Verified Successfully
    (log alterado)           ->  Signature Verification Failure

## Como testar
Requisitos: Termux, `pkg install python openssl-tool termux-api`

    python ids.py
    curl localhost:8080/
    curl -A nikto localhost:8080/
    python triagem.py
    bash lacre.sh selar
    bash lacre.sh conferir

## Escopo e cuidados
- Ambiente de estudo: o servidor ouve só o próprio aparelho (127.0.0.1), nada fica exposto na rede.
- O bloqueio age dentro do script; não altera o firewall do sistema.
- Logs, lista de bloqueios e chaves ficam fora do repositório (`.gitignore`). A chave secreta nunca é publicada.

## Aviso
Projeto de estudo. Use apenas em ambiente próprio.

## O que pratiquei
Detecção por assinatura e por volume, resposta automática (IPS), triagem de alertas
com MITRE ATT&CK, relatório para escalonamento N1 → N2, criptografia pós-quântica,
Linux/Termux e cuidado com dados sensíveis.

## Autor
Roberto Marques de Jesus · Licença MIT
