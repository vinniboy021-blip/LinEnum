#!/usr/bin/env bats
# Testes unitários das funções puras de linum.sh (BATS).
# Roda com: bats linum.bats
#
# Carrega SÓ as funções testadas (via extract_fn.awk), nunca o script
# inteiro — ele faz parsing de getopts, mktemp, mkdir, trap, exec>tee
# e sairia/falharia fora do contexto real de execução do script.

load 'test_helper.bash'

setup() {
    load_pure_functions
}

# ---------- haveset ----------

@test "haveset: encontra binário existente no PATH" {
    run haveset bash
    [ "$status" -eq 0 ]
}

@test "haveset: falha para binário inexistente" {
    run haveset este-binario-nao-existe-xyz-123
    [ "$status" -ne 0 ]
}

# ---------- p_basename / p_dirname ----------

@test "p_basename: caminho absoluto comum" {
    result="$(p_basename /usr/bin/sudo)"
    [ "$result" = "sudo" ]
}

@test "p_basename: sem barra devolve a própria string" {
    result="$(p_basename arquivo.txt)"
    [ "$result" = "arquivo.txt" ]
}

@test "p_basename: barra no final" {
    result="$(p_basename /etc/cron.d/)"
    [ "$result" = "" ]
}

@test "p_dirname: caminho absoluto comum" {
    result="$(p_dirname /usr/bin/sudo)"
    [ "$result" = "/usr/bin" ]
}

@test "p_dirname: arquivo na raiz" {
    result="$(p_dirname /etc)"
    [ "$result" = "/" ]
}

@test "p_dirname: sem barra devolve ." {
    result="$(p_dirname arquivo.txt)"
    [ "$result" = "." ]
}

# ---------- json_esc ----------

@test "json_esc: escapa aspas duplas" {
    result="$(printf '%s' 'a"b' | json_esc)"
    [ "$result" = 'a\"b' ]
}

@test "json_esc: escapa backslash" {
    result="$(printf '%s' 'a\b' | json_esc)"
    [ "$result" = 'a\\b' ]
}

@test "json_esc: escapa backslash antes de aspas (ordem importa)" {
    # Se a ordem das substituições estivesse errada, um \" viraria \\\"
    # em vez de \\\" -> \" (duplo escape incorreto).
    result="$(printf '%s' '\"' | json_esc)"
    [ "$result" = '\\\"' ]
}

@test "json_esc: escapa newline interno em \\n literal" {
    result="$(printf 'linha1\nlinha2' | json_esc)"
    [ "$result" = 'linha1\nlinha2' ]
}

@test "json_esc: descarta o newline final do \$(cat), não faz parte do valor" {
    result="$(printf 'abc\n' | json_esc)"
    [ "$result" = 'abc' ]
}

@test "json_esc: escapa tab e CR" {
    result="$(printf 'a\tb\rc' | json_esc)"
    [ "$result" = 'a\tb\rc' ]
}

@test "json_esc: string vazia" {
    result="$(printf '' | json_esc)"
    [ "$result" = '' ]
}

@test "json_esc: saída é JSON válido quando embutida numa string" {
    skip_if_no_python
    local esc; esc="$(printf 'linha "citada"\ncom\tcontrole' | json_esc)"
    printf '{"x": "%s"}' "$esc" > "$BATS_TEST_TMPDIR/out.json"
    run python3 -I -c "import json,sys; json.load(open('$BATS_TEST_TMPDIR/out.json'))"
    [ "$status" -eq 0 ]
}

skip_if_no_python() {
    command -v python3 >/dev/null 2>&1 || skip "python3 não disponível para validar JSON"
}

# ---------- ver_lt / ver_ge ----------

@test "ver_lt: versões iguais nunca são 'menor que'" {
    run ver_lt "1.9.5" "1.9.5"
    [ "$status" -ne 0 ]
}

@test "ver_lt: comparação simples de major.minor" {
    run ver_lt "1.8" "1.9"
    [ "$status" -eq 0 ]
}

@test "ver_lt: comparação inversa é falsa" {
    run ver_lt "1.9" "1.8"
    [ "$status" -ne 0 ]
}

@test "ver_lt: sufixo tipo sudo (1.8.31p2)" {
    run ver_lt "1.8.2" "1.8.31p2"
    [ "$status" -eq 0 ]
}

@test "ver_lt: CVE-2021-3156 — 1.8.31p2 NÃO é menor que 1.8.31p2" {
    run ver_lt "1.8.31p2" "1.8.31p2"
    [ "$status" -ne 0 ]
}

@test "ver_lt: número com mais dígitos vence (10 > 9, não string-compare)" {
    run ver_lt "1.9" "1.10"
    [ "$status" -eq 0 ]
}

@test "ver_lt: componentes faltando tratados como 0" {
    run ver_lt "1.2" "1.2.1"
    [ "$status" -eq 0 ]
}

@test "ver_ge: é o inverso exato de ver_lt" {
    run ver_ge "1.9.5p2" "1.9.5p1"
    [ "$status" -eq 0 ]
}

@test "ver_lt: kernel Dirty Cow — 4.4.0 está no range vulnerável" {
    run ver_lt "4.4.0" "4.8.3"
    [ "$status" -eq 0 ]
}

@test "ver_lt: kernel Dirty Cow — 4.9.0 está fora do range" {
    run ver_lt "4.9.0" "4.8.3"
    [ "$status" -ne 0 ]
}

# ---------- decode_hex_ip ----------

@test "decode_hex_ip: IPv4 localhost (little-endian)" {
    # 127.0.0.1 -> bytes invertidos -> 0100007F
    result="$(decode_hex_ip 0100007F)"
    [ "$result" = "127.0.0.1" ]
}

@test "decode_hex_ip: IPv4 0.0.0.0 (todas as portas)" {
    result="$(decode_hex_ip 00000000)"
    [ "$result" = "0.0.0.0" ]
}

@test "decode_hex_ip: IPv4 endereço comum (192.168.1.10)" {
    # 192.168.1.10 -> 0A01A8C0 (bytes invertidos em little-endian)
    result="$(decode_hex_ip 0A01A8C0)"
    [ "$result" = "192.168.1.10" ]
}

@test "decode_hex_ip: entrada de 33 chars cai no default (case *)" {
    result="$(decode_hex_ip 000000000000000000000000000000001)"
    [ "$result" = "000000000000000000000000000000001" ]
}

@test "decode_hex_ip: entrada de exatamente 32 chars formata como IPv6" {
    result="$(decode_hex_ip 00000000000000000000000000000000)"
    [ "$result" = "0000:0000:0000:0000:0000:0000:0000:0000" ]
}

@test "decode_hex_ip: entrada de tamanho inesperado devolve a própria string" {
    result="$(decode_hex_ip ABCD)"
    [ "$result" = "ABCD" ]
}

# ---------- is_gtfo ----------

@test "is_gtfo: binário conhecido (python3)" {
    run is_gtfo /usr/bin/python3
    [ "$status" -eq 0 ]
}

@test "is_gtfo: binário conhecido só pelo basename" {
    run is_gtfo /some/weird/path/vim
    [ "$status" -eq 0 ]
}

@test "is_gtfo: binário NÃO catalogado" {
    run is_gtfo /usr/bin/meu-binario-customizado-xyz
    [ "$status" -ne 0 ]
}

@test "is_gtfo: nc está na lista (netcat)" {
    run is_gtfo /bin/nc
    [ "$status" -eq 0 ]
}

# ---------- finding_category ----------

@test "finding_category: achado de sudo" {
    result="$(finding_category "sudo: ALL liberado sem senha (equivale a root)")"
    [ "$result" = "sudo" ]
}

@test "finding_category: achado de SUID" {
    result="$(finding_category "SUID fora do baseline de binário do GTFOBins: /usr/bin/foo")"
    [ "$result" = "suid_sgid" ]
}

@test "finding_category: achado de cron" {
    result="$(finding_category "Cron (/etc/crontab) referencia arquivo GRAVÁVEL: /x")"
    [ "$result" = "cron" ]
}

@test "finding_category: achado de container/docker" {
    result="$(finding_category "docker.sock GRAVÁVEL — escalada trivial")"
    [ "$result" = "container" ]
}

@test "finding_category: achado sem categoria clara cai em 'outros'" {
    # Mensagem deliberadamente livre de qualquer palavra-chave usada nos
    # outros ramos do case (sudo, SUID, cron, cap, docker, systemd,
    # grupo, CVE, chave/senha/token, GRAVÁVEL, PAM/polkit/dbus).
    result="$(finding_category "nada relevante foi observado por aqui agora")"
    [ "$result" = "outros" ]
}

@test "finding_category: D-Bus (grafia real usada no script) cai em autenticacao" {
    result="$(finding_category "Políticas do D-Bus: possível bypass de política D-Bus")"
    [ "$result" = "autenticacao" ]
}

@test "finding_category: nunca retorna vazio (always matches default case)" {
    result="$(finding_category "")"
    [ -n "$result" ]
}

# ---------- is_baseline_suid ----------

@test "is_baseline_suid: binário padrão (passwd) está no baseline" {
    BASELINE="/usr/bin/passwd /usr/bin/sudo"
    BASELINE_GLOBS=""
    run is_baseline_suid "/usr/bin/passwd"
    [ "$status" -eq 0 ]
}

@test "is_baseline_suid: binário fora do baseline" {
    BASELINE="/usr/bin/passwd /usr/bin/sudo"
    BASELINE_GLOBS=""
    run is_baseline_suid "/usr/bin/nao-esperado"
    [ "$status" -ne 0 ]
}

@test "is_baseline_suid: casa por glob (BASELINE_GLOBS)" {
    BASELINE=""
    BASELINE_GLOBS="/usr/lib/*/utempter/utempter"
    run is_baseline_suid "/usr/lib/x86_64-linux-gnu/utempter/utempter"
    [ "$status" -eq 0 ]
}

@test "is_baseline_suid: baseline customizado vazio não casa nada" {
    BASELINE=""
    BASELINE_GLOBS=""
    run is_baseline_suid "/usr/bin/passwd"
    [ "$status" -ne 0 ]
}
