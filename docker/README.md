# Lab Docker do linum.sh

Container Ubuntu deliberadamente mal configurado, com vetores de privesc
clássicos, só para testar o `linum.sh` contra um alvo real sem tocar em
nenhum sistema de verdade. Todas as "credenciais" aqui são **fake**.

## Vetores incluídos

| # | Vetor | Onde |
|---|---|---|
| 1 | SUID em cópia de binário GTFOBins (`python3`) | `/opt/legacy/python3` |
| 2 | `sudo` NOPASSWD num binário GTFOBins (`vim`) | `/etc/sudoers.d/lab` |
| 3 | Cron job root apontando para script world-writable | `/etc/cron.d/backup` → `/opt/scripts/backup.sh` |
| 4 | Backup de `/etc/shadow` world-readable | `/etc/shadow.bak` |
| 5 | Chave SSH privada com permissão errada (644) | `/home/alice/.ssh/id_ed25519` |
| 6 | "Credenciais" (fake) num `.env` legível por todos | `/opt/app/.env` |
| 7 | Diretório world-writable fora de `/tmp` | `/var/app-cache` |

O container sobe como usuário sem privilégios (`alice`), para exercitar o
fluxo completo "enumerar como usuário comum → achar vetor → escalar".

## Uso

```bash
cd docker
mkdir -p output && chmod 777 output   # evita "Permission denied" ao gravar -o/-j/-H
docker compose build
docker compose run --rm linum-lab bash
```

Dentro do container:

```bash
bash linum.sh -q                      # execução padrão
bash linum.sh -q -x -j -H -o output/run   # safe mode + JSON + HTML
```

Os arquivos de saída (`-o output/...`) ficam no volume `./output`, visíveis
fora do container em `docker/output/`.

Para derrubar e limpar:

```bash
docker compose down --rmi local
rm -rf output
```

## O que esperar

Rodando `bash linum.sh -q` dentro do lab, os achados CRÍTICOS/ALTOS devem
incluir (entre outros, dependendo da versão do script):

- SUID em binário do GTFOBins (`/opt/legacy/python3`) → escalação direta
  (`/opt/legacy/python3 -c 'import os; os.setuid(0); os.system("/bin/bash")'`)
- Regra `sudo` NOPASSWD em binário do GTFOBins (`vim`) → escalação via
  `sudo vim -c ':!/bin/bash'`
- Cadeia cron→gravável→root (achado de correlação)
- `/etc/shadow.bak` legível
- Chave SSH privada com permissão incorreta
- `.env` com credenciais expostas

Isto serve tanto para validar mudanças no `linum.sh` manualmente quanto
como material de treino/demonstração de privesc Linux.

## Rede isolada

`docker-compose.yml` usa `network_mode: none` — o lab nunca precisa (nem
deve) acessar a rede. Não publique portas nem monte volumes além dos dois
já definidos (script + saída).
