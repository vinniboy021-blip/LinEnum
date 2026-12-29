# Contribuindo

## Antes de abrir um PR

```bash
bash -n linum.sh                              # sintaxe
shellcheck -S warning linum.sh                # deve sair limpo (gate no CI)
npm install --no-save bats@1.11.0
./node_modules/.bin/bats tests/linum.bats        # funções puras
./node_modules/.bin/bats tests/integration.bats  # script ponta a ponta, em sandbox
```

O CI (`.github/workflows/tests.yml`) roda os quatro a cada push/PR.

## Regras do projeto

- **Zero dependência de ferramentas de sistema** (`ps`, `ss`, `ip`,
  `systemctl`, `getcap`, `sudo`, `w`, `uptime`, `last`, `lsblk`, `column`,
  `dmesg`, `timeout`, `tree`, `whoami`, `hostname`, `id`...). Toda nova
  funcionalidade deve ler `/proc`/`/sys` diretamente ou reimplementar em
  bash puro. Só `awk`, `sed`, `grep`, `sort`, `head`, `tr`, `wc`, `cat`,
  `stat`, `readlink` e `find` são aceitos como dependência (presentes em
  qualquer BusyBox).
- **Nunca** use `bash -c "string com variável interpolada"` — injeção de
  comando. Passe dados por variável de ambiente (`env VAR=valor bash -c
  'func'`) com a função lendo `$VAR`, como em `cred_search`.
- **Nunca** combine `local a="$1" b="...$a..."` numa linha só — o bash
  expande todas as atribuições de um `local` antes de aplicar qualquer
  uma delas, então `$a` no segundo valor ainda é o de FORA da função (ou
  unbound sob `set -u`). Separe em duas linhas de `local`.
- **Nunca** corte extensão com `"${caminho%.*}"` direto num caminho
  completo — corta no último ponto de QUALQUER componente do caminho,
  inclusive do diretório (ex.: `mktemp -d` gera `tmp.XXXXXXXXXX`, que tem
  ponto). Use `swap_ext "$caminho" nova_ext`.
- Toda função nova lida por `tests/extract_fn.awk` para testes unitários
  deve ser **pura o bastante para rodar isolada**: sem depender de estado
  criado só pelo script inteiro (getopts, `mktemp`, `trap`), a não ser que
  esse estado também seja montado em `tests/test_helper.bash`.
- Arquivos de saída sempre `600` (`umask 077` + `chmod 600` explícito).
- Qualquer dado dinâmico escrito em JSON/HTML passa por `json_esc`/`html_esc`.

## Testando contra um alvo de verdade

Nunca rode `linum.sh` contra `/` dentro de um ambiente que você não
controla. Use `-R DIR` para escopar as varreduras pesadas a uma árvore
sandbox/imagem montada, ou suba o [lab Docker](README.md#lab-docker) do
próprio repositório.
