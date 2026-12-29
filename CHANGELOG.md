# Changelog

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
