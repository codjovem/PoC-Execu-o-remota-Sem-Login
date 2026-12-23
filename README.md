# autopwn.py — RufRoot

PoC em Python puro pro **CVE-2026-59726** (apelido *RufRoot*): execução remota de comando sem autenticação no Ruflo MCP Bridge, versões **< 3.16.3**.

## O que é a falha

O `docker-compose.yml` padrão do Ruflo subia o MCP bridge escutando em `0.0.0.0:3001` sem exigir nenhum token, e o toolgroup `devtools` vinha habilitado de fábrica. São 233 ferramentas expostas — entre elas `ruflo__terminal_execute`, que roda comando de shell dentro do container. Qualquer um na rede que alcança a 3001 vira root do container sem credencial nenhuma.

- CWE-306 (missing authentication) + CWE-78 (command injection)
- CVSS 10.0
- Afetado: Ruflo < 3.16.3 no compose padrão
- Corrigido: 3.16.3 (passou a bindar em loopback e a exigir auth no `terminal_execute`)

## O que o script faz

1. `GET /health` — confirma que é um `mcp-bridge` e pega a versão
2. `tools/list` em `/mcp/devtools` sem auth — confirma a CWE-306
3. `tools/call` em `ruflo__terminal_execute` com `id && hostname` — confirma o RCE
4. opcional (`-s`): reverse shell pro seu IP na 4444

## Requisitos

- Python 3.6+
- Zero dependência externa (só stdlib)
- `nc` opcional, só pro passo do shell

## Uso

```bash
python3 autopwn.py 192.168.1.50        # só confirma o RCE
python3 autopwn.py 192.168.1.50 -s     # e já pega shell
