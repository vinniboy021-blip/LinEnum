# Carrega só as funções puras do linum.sh (não o script inteiro, que tem
# efeitos colaterais: parsing de getopts, mktemp, mkdir, trap, exec>tee).
# Usa extract_fn.awk (contagem de chaves) em vez de sed por range de regex,
# porque funções de uma linha só (ex.: p_basename) não têm uma linha "^}"
# própria e um range sed ingênuo vazaria para a função seguinte.
LINUM_SH="${BATS_TEST_DIRNAME}/../linum.sh"
EXTRACT_AWK="${BATS_TEST_DIRNAME}/extract_fn.awk"

load_fn() {
    local fn="$1"
    # shellcheck disable=SC1090
    source <(awk -v fn="$fn" -f "$EXTRACT_AWK" "$LINUM_SH")
}

load_pure_functions() {
    for fn in haveset p_basename p_dirname json_esc ver_lt ver_ge \
              decode_hex_ip is_gtfo finding_category is_baseline_suid; do
        load_fn "$fn"
    done
    # GTFO_LIST é uma variável global (não parte do corpo da função
    # is_gtfo), definida separadamente no script logo antes dela.
    GTFO_LIST=$(sed -n 's/^GTFO_LIST="\(.*\)"$/\1/p' "$LINUM_SH")
}
