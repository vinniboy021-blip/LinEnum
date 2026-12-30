# linum.sh

[![tests](https://github.com/vinniboy021-blip/LinEnum/actions/workflows/tests.yml/badge.svg)](https://github.com/vinniboy021-blip/LinEnum/actions/workflows/tests.yml)

Script de enumeração Linux e análise de escalonamento de privilégios, em
**bash puro**, feito para pentest/auditoria de segurança ofensiva autorizada.

Diferente de ferramentas como LinEnum/linpeas clássicas, o `linum.sh` **não
depende de nenhum binário de sistema** além de um punhado de utilitários de
texto POSIX já presentes em qualquer BusyBox. Toda a coleta lê `/proc` e
`/sys` diretamente.

## Por que "zero dependência de sistema"?

Ferramentas de enumeração tradicionais assumem `ps`, `ss`/`netstat`, `ip`,
`systemctl`, `getcap`, `sudo`, `w`, `who`, `uptime`, `last`, `lsblk`,
`column`, `dmesg`, `timeout`, `tree`, `whoami`, `hostname`, `id`... Em
containers minimalistas (Alpine/BusyBox, `scratch`, distroless) e em muitos
hosts endurecidos, boa parte disso simplesmente não existe.

O `linum.sh` evita essa dependência lendo direto de `/proc/<pid>/status`,
`/proc/net/*`, `/sys/class/net/*`, `/proc/self/status`, etc., e reimplementa
em bash puro o que seria `timeout`, `tree`, `dirname`/`basename` e a
decodificação de endereços hex de `/proc/net/tcp`. Só continuam necessários
`awk`, `sed`, `grep`, `sort`, `head`, `tr`, `wc`, `cat`, `stat`, `readlink` e
`find` — presentes em qualquer BusyBox.

## O que ele enumera

- **Identidade**: usuário, UID/GID real e efetivo, grupos, hostname, kernel,
  distro, virtualização, container (Docker/LXC/Kubernetes).
- **Privilégios**: capabilities efetivas (com alerta extra se uma capability
  perigosa estiver ativa *dentro de um container*), `NoNewPrivs`, Seccomp,
  perfil AppArmor do processo atual, grupos de alto risco (`docker`, `lxc`,
  `disk`, `shadow`, `sudo`...), regras `sudoers` (incluindo `NOPASSWD`,
  `env_keep` perigoso, wildcards e binários do GTFOBins liberados via sudo).
- **SUID/SGID**: varredura completa + cruzamento com diretórios graváveis,
  comparação contra um baseline de binários "esperados" (customizável com
  `-B`) e checagem de GTFOBins.
- **Cron/at/anacron**: crontabs de outros usuários legíveis, diretórios de
  cron graváveis, PATH customizado, cadeias cron→gravável→root.
- **systemd units, loader dinâmico (`ld.so.preload`), logrotate, Polkit,
  D-Bus, PAM, cgroup `release_agent`** — vetores clássicos de privesc.
- **Módulos de kernel carregados** (`/proc/modules` vs `/sys/module`, para
  flagrar LKM potencialmente oculto/injetado).
- **Montagens sensíveis** (`/proc/self/mountinfo`): `docker.sock` ou
  filesystem do host montados read-write.
- **CVEs conhecidas por versão**: Baron Samedit (CVE-2021-3156), sudoedit
  (CVE-2023-22809), PwnKit (CVE-2021-4034), Dirty Cow (CVE-2016-5195), Dirty
  Pipe (CVE-2022-0847), Looney Tunables (CVE-2023-4911), OverlayFS Ubuntu.
- **Credenciais** (fora do modo `-x`): chaves SSH privadas,
  `authorized_keys`, credenciais de ferramentas (`.aws`, `.kube`, `.docker`,
  `.npmrc`, `.pgpass`...), históricos de shell, chaveiros GPG, cofre `pass`,
  sessões PHP, token de service account Kubernetes, `/etc/shadow` e afins,
  busca por regex de credenciais em configs, arquivos sensíveis por nome
  (`.env`, `*.pem`, `*.tfstate`, `wp-config.php`...).
- **Correlação**: cadeias de ataque prováveis (ex.: grupo `docker` + binário
  `docker` disponível → root no host).

## Uso

```bash
chmod +x linum.sh
./linum.sh                 # execução completa, interativa (gera log automático)
./linum.sh -q -s           # rápido: pula seções detalhadas e varreduras lentas
./linum.sh -x -j -H        # modo seguro + JSON + relatório HTML navegável
./linum.sh -I              # só identidade (whoami/hostname/uid/gid/kernel)
./linum.sh -D baseline.json  # compara com execução anterior, mostra só o que é NOVO
```

```
uso: ./linum.sh [-q] [-v] [-s] [-j] [-c] [-I] [-x] [-H] [-L N] [-M MB] [-d N]
                 [-T DIR] [-o arquivo] [-t seg] [-B arquivo] [-D arquivo] [-h]
  -q  modo quick (pula seções detalhadas)
  -v  modo verbose (inclui dmesg, virtualização, integridade de binários)
  -s  pula varreduras lentas
  -j  gera JSON com os achados (estruturado por categoria)
  -c  creds-only: roda só o dump de credenciais
  -I  identity-only: roda só a seção IDENTIDADE e sai
  -x  modo safe: nunca expõe conteúdo de credenciais
  -H  também gera relatório HTML
  -L  limite de bytes por arquivo ao expor conteúdo (padrão: 4096; 0 = sem limite)
  -M  teto em MB do dump de credenciais consolidado (padrão: 50; 0 = sem teto)
  -d  profundidade da árvore de diretórios (padrão: 3; 0 = só o topo)
  -T  diretório raiz da árvore (padrão: /)
  -o  arquivo de saída
  -t  timeout em segundos por comando pesado (padrão: 120)
  -B  arquivo com baseline de SUID customizado (um caminho por linha)
  -D  compara achados desta execução com JSON de execução anterior
  -h  esta ajuda
```

### Modo seguro (`-x`)

Quando a autorização do engajamento cobre **identificar vetores de privesc**
mas não **exfiltrar segredos**, use `-x`: toda a lógica de detecção roda
normalmente, mas nenhum conteúdo de credencial é lido/exibido — só o
caminho do arquivo sensível é sinalizado.

### Auditoria contínua (`-j` + `-D`)

```bash
./linum.sh -j -o baseline      # primeira execução, salva baseline.json
# ... tempo depois ...
./linum.sh -D baseline.json    # mostra só achados NOVOS desde o baseline
```

### Relatório HTML (`-H`)

Gera um `.html` autossuficiente (sem CSS/JS externo), com tabela de achados
colorida por severidade e filtro por categoria — útil para anexar a um
relatório de pentest.

## Saídas geradas

| Arquivo | Quando | Conteúdo |
|---|---|---|
| `enum_<user>@<host>_<timestamp>.log` | sempre (ou `-o`) | log completo colorido |
| `*.json` | com `-j` | achados estruturados (`severidade`, `categoria`, `achado`) |
| `*.html` | com `-H` | relatório navegável |
| `*.creds.txt` | se houver dump de credenciais e não `-x` | dump consolidado de segredos |

Todos os arquivos de saída são criados com permissão **600** (somente o dono
lê), e o diretório temporário de trabalho é verificado contra symlink/TOCTOU
antes de ser usado — ver [`SECURITY.md`](SECURITY.md).

## Testes

Funções puras (`ver_lt`, `decode_hex_ip`, `json_esc`, `is_gtfo`,
`finding_category`, `is_baseline_suid`, ...) têm uma suíte
[BATS](https://github.com/bats-core/bats-core) em `tests/`.

```bash
npm install --no-save bats     # ou: instale bats-core pelo seu gerenciador de pacotes
./node_modules/.bin/bats tests/linum.bats
```

A suíte carrega só as funções testadas via `tests/extract_fn.awk` (extração
por contagem de chaves), nunca o script inteiro — ele faz parsing de
`getopts`, `mktemp`, `trap` e `exec>tee`, que têm efeito colateral fora do
contexto real de execução.

Além disso, `tests/integration.bats` roda o `linum.sh` **de ponta a ponta**
contra uma sandbox descartável (nunca contra `/`), pegando regressão que os
testes de função isolada não cobrem:

```bash
./node_modules/.bin/bats tests/integration.bats
```

## Lab Docker

Para testar contra um alvo real (não só sandbox vazia), o repositório
inclui um container Ubuntu deliberadamente vulnerável com vetores de
privesc clássicos (SUID em GTFOBins, sudo NOPASSWD, cron gravável, backup
de shadow exposto, chave SSH com permissão errada, credenciais fake num
`.env`). Veja [`docker/README.md`](docker/README.md).

```bash
cd docker && mkdir -p output && chmod 777 output && docker compose build && docker compose run --rm linum-lab bash
# dentro do container:
bash linum.sh -q
```

## Compatibilidade

Testado em bash ≥ 4 (usa arrays associativos). Em ambientes com `awk`
puramente POSIX (sem `strtonum` do gawk) algumas checagens específicas
(decodificação de capabilities efetivas, rotas IPv6) degradam de forma
silenciosa — o script sempre tenta um fallback e nunca aborta por isso.

## Licença

[MIT](LICENSE).
