# Changelog

## Não lançado

### Adicionado
- Opção `-R DIR`: escopa as varreduras baseadas em find (SUID/SGID,
  graváveis, chaves SSH, busca de credenciais por regex/nome) a um
  subdiretório ou ponto de montagem, em vez de sempre `/`. Não afeta a
  lista de caminhos fixos de sistema (`/etc/shadow`, `~/.aws/...`), que
  continua olhando o sistema real.
- `tests/integration.bats`: suíte que roda o `linum.sh` de ponta a ponta
  (não só funções isoladas) contra uma sandbox descartável — achou 2 bugs
  reais logo na primeira execução (ver "Corrigido" abaixo).
- `docker/`: lab Docker deliberadamente vulnerável (SUID em GTFOBins,
  sudo NOPASSWD, cron gravável, shadow.bak exposto, chave SSH com
  permissão errada, credenciais fake num `.env`) para testar o script
  contra um alvo real sem tocar em nenhum sistema de verdade.
- `CONTRIBUTING.md` com as armadilhas de bash já descobertas no projeto.
- ShellCheck agora é GATE de verdade no CI (antes só reportava).

### Corrigido
- `cred_dump_environ`: `local pid="$1" ef="/proc/$pid/environ"` numa linha
  só expande `$ef` ANTES de `pid` ser efetivamente atribuído nessa mesma
  execução do `local` — `$pid` ainda valia o de fora da função (ou
  unbound sob `set -u`), derrubando o script inteiro com "pid: unbound
  variable" sempre que nenhuma varredura anterior deixava um `pid` global
  residual por acidente. Corrigido separando em dois `local`.
- `"${OUTFILE%.*}.json"` (e variantes para `.html`/`.creds.txt`) cortavam
  no ÚLTIMO PONTO DE QUALQUER COMPONENTE do caminho, não só do nome do
  arquivo — com `-o "$(mktemp -d)/out"` (mktemp gera `tmp.XXXXXXXXXX`,
  que tem ponto), o JSON/HTML saíam no lugar ERRADO (`/tmp/tmp.json` em
  vez de `.../tmp.XXXXXXXXXX/out.json`). Nova função `swap_ext()` troca a
  extensão olhando só o nome do arquivo.
- `finding_category`: categoria "D-Bus" nunca batia com a grafia real
  "D-Bus" usada pelo próprio script (`[Dd]-?[Bb]us` exigia um caractere
  entre o traço e "Bus"); achado pela nova suíte de testes unitários.
- 5 avisos reais do ShellCheck (`-S warning`): 4 variáveis de `read`
  nunca usadas (trocadas por `_`), 1 falso positivo documentado com
  `shellcheck disable` (glob intencional em `BASELINE_GLOBS`).

## v10

### Adicionado
- Modo safe `-x`: nunca expõe conteúdo de credencial, só sinaliza o caminho.
- Relatório HTML autossuficiente `-H` (tabela por severidade, filtro por categoria).
- JSON de achados estruturado por categoria (`sudo`, `suid_sgid`, `cron`,
  `capabilities`, `container`, `cve`, `credenciais`, `gravaveis`,
  `autenticacao`, `outros`).
- Diff entre execuções `-D arquivo.json`: destaca achados novos/resolvidos
  desde um baseline anterior.
- Baseline de SUID customizável `-B arquivo` (adapta a outras distros).
- Teto configurável do dump de credenciais `-M MB` (padrão 50MB).
- Checagem de **Looney Tunables (CVE-2023-4911)** via versão da glibc + SUID do `ld.so`.
- Checagem de **módulos de kernel ocultos** (`/proc/modules` vs `/sys/module`).
- Checagem de **montagens sensíveis** (`/proc/self/mountinfo`: docker.sock, rootfs do host).
- Perfil **AppArmor do processo atual** (`/proc/self/attr/current`).
- Achado crítico quando uma **capability perigosa está ativa dentro de um container**.
- Integridade (size/mtime) de binários críticos sob `-v`.
- Suíte de testes unitários (BATS) para as funções puras do script.
- CI no GitHub Actions (`.github/workflows/tests.yml`): verifica sintaxe,
  roda a suíte BATS e reporta ShellCheck a cada push/PR.

### Corrigido
- `FS_EXCLUDE` como string não sofria word-splitting em bash
  (`${v:+"$v"}` preserva a string como um único argumento) — o `find`
  recebia a exclusão de NFS/CIFS como um argumento inválido e falhava com
  `paths must precede expression` sempre que havia uma montagem de rede.
  Convertido para array bash.
- `json_esc` usava `sed` com `\001` como marcador de newline, que não
  casava o caractere de controle literal e vazava para o JSON de saída
  (`json.decoder.JSONDecodeError: Invalid control character`). Reescrito
  em bash puro.
- Categoria "D-Bus" no `finding_category` usava o padrão de glob
  `[Dd]-?[Bb]us`, cujo `?` exigia um caractere entre o traço e "Bus" — nunca
  batia com a grafia real "D-Bus" usada nas próprias mensagens do script.
- `cred_search`/`find_sensitive_names` não aplicavam a exclusão de
  montagens de rede (só os scans de SUID/graváveis/SSH aplicavam).
- Variáveis de ambiente passadas para `bash -c` via interpolação de string
  (vulnerável a quebra de citação) trocadas por passagem via `env VAR=valor`.
- Diretório temporário de fallback usava `$$` (PID, previsível) — trocado
  por componente aleatório de `/dev/urandom`, com verificação de
  symlink/ownership antes do uso (mitigação de TOCTOU em `/tmp` compartilhado).
- Arquivos de saída (`.log`, `.json`, `.html`, `.creds.txt`) agora sempre
  `600`, independente do umask do ambiente.
- Variável nomeada `local` dentro de função bash (sombra da palavra-chave)
  renomeada para `loc_addr`.

### Melhorado
- `proc_of_inode`/`proc_listen_with_pid`: antes revarria `/proc/*/fd` de
  todo o sistema uma vez *por porta em escuta* — O(portas × processos ×
  fds). Agora constrói um mapa `inode → pid` em uma única passada
  (`build_inode_pid_map`), O(processos × fds) no total.
- As três varreduras `find` da seção "VARREDURA DO FILESYSTEM"
  (SUID/SGID, graváveis, chaves SSH) agora rodam **em paralelo** em vez de
  sequencialmente — tempo de parede cai de até 3×`TIMEOUT` para ~1×`TIMEOUT`
  no pior caso.

## v9

Primeira versão auditada nesta série: script de enumeração/privesc Linux
sem dependência de ferramentas de sistema (`ps`, `ss`, `ip`, `systemctl`,
`getcap`, `sudo`, `w`, `uptime`, `last`, `lsblk`, `column`, `dmesg`,
`timeout`, `tree`, `whoami`, `hostname`, `id`), lendo `/proc` e `/sys`
diretamente.
