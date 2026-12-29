#!/usr/bin/env bats
# Testes de integração: rodam linum.sh de ponta a ponta (não só funções
# isoladas como linum.bats) contra uma árvore sandbox descartável, nunca
# contra "/". Pegam regressão de getopts, mktemp, trap, exec>tee e afins —
# tudo que linum.bats não exercita por carregar só funções isoladas.

LINUM_SH="${BATS_TEST_DIRNAME}/../linum.sh"

setup() {
    SANDBOX="$(mktemp -d)"
    mkdir -p "$SANDBOX/etc" "$SANDBOX/home/alice/.ssh" "$SANDBOX/root"
    echo "ssh-rsa AAAAtest" > "$SANDBOX/home/alice/.ssh/id_rsa"
    OUTBASE="$SANDBOX/out"
}

teardown() {
    rm -rf "$SANDBOX"
}

@test "integração: -I (identity-only) sai com status 0 e imprime identidade" {
    # -I ainda passa pelo setup de log (exec>tee "$BASENAME.log" em cwd
    # quando -o não é dado) — roda a partir do sandbox para não sujar o repo.
    run bash -c "cd '$SANDBOX' && bash '$LINUM_SH' -I"
    [ "$status" -eq 0 ]
    [[ "$output" == *"IDENTIDADE"* || "$output" == *"uid="* ]]
}

@test "integração: -h imprime uso e sai com status 0" {
    run bash "$LINUM_SH" -h
    [ "$status" -eq 0 ]
    [[ "$output" == *"uso:"* ]]
}

@test "integração: opção inválida sai com status 1" {
    run bash "$LINUM_SH" -Z
    [ "$status" -eq 1 ]
}

@test "integração: -c e -x juntas são rejeitadas (mutuamente exclusivas)" {
    run bash "$LINUM_SH" -c -x
    [ "$status" -eq 1 ]
    [[ "$output" == *"mutuamente exclusivas"* ]]
}

@test "integração: -R com diretório inexistente é rejeitado" {
    run bash "$LINUM_SH" -R "$SANDBOX/nao-existe-mesmo"
    [ "$status" -eq 1 ]
}

@test "integração: execução completa em sandbox (-q -x -R) termina sem crash" {
    # status 0 já é suficiente para provar que não houve abort por
    # set -u/pipefail: um "X: unbound variable" sempre derruba o script
    # inteiro com status != 0 (normalmente 127) — nunca deixa continuar.
    # Não comparamos $output contra a string "unbound variable" porque a
    # seção de listagem de processos deste próprio script lê /proc/*/cmdline
    # de processos reais (inclusive o do bats/bash rodando este teste), que
    # pode conter essa substring literalmente sem nenhum crash ter ocorrido.
    run timeout 180 bash "$LINUM_SH" -q -x -R "$SANDBOX" -o "$OUTBASE"
    [ "$status" -eq 0 ]
}

@test "integração: -R escopa a busca de chave SSH à subárvore indicada" {
    run timeout 180 bash "$LINUM_SH" -q -x -R "$SANDBOX" -o "$OUTBASE"
    [ "$status" -eq 0 ]
    [[ "$output" == *"$SANDBOX/home/alice/.ssh/id_rsa"* ]]
}

@test "integração: -j gera JSON válido com achados estruturados" {
    run timeout 180 bash "$LINUM_SH" -q -x -j -R "$SANDBOX" -o "$OUTBASE"
    [ "$status" -eq 0 ]
    [ -f "$OUTBASE.json" ]
    run python3 -I -c "
import json
with open('$OUTBASE.json') as f:
    data = json.load(f)
assert isinstance(data.get('achados'), list), 'achados deve ser uma lista'
for a in data['achados']:
    assert 'severidade' in a and 'categoria' in a and 'achado' in a
print('OK')
"
    [ "$status" -eq 0 ]
    [[ "$output" == *"OK"* ]]
}

@test "integração: arquivos de saída são criados com permissão 600" {
    run timeout 180 bash "$LINUM_SH" -q -x -j -R "$SANDBOX" -o "$OUTBASE"
    [ "$status" -eq 0 ]
    # Com -o explícito o nome é usado ao pé da letra (sem acrescentar
    # ".log") — só os derivados (.json/.html/.creds.txt) ganham extensão.
    perm_log=$(stat -c '%a' "$OUTBASE")
    perm_json=$(stat -c '%a' "${OUTBASE}.json")
    [ "$perm_log" = "600" ]
    [ "$perm_json" = "600" ]
}

@test "integração: modo -x nunca grava arquivo .creds.txt" {
    run timeout 180 bash "$LINUM_SH" -q -x -R "$SANDBOX" -o "$OUTBASE"
    [ "$status" -eq 0 ]
    [ ! -f "${OUTBASE}.creds.txt" ]
}
