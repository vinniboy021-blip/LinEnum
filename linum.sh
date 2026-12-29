#!/bin/bash
#=============================================================
# linum.sh v10 - Linux Enumeration + Privesc Analysis
#
# ZERO dependência de ferramentas de sistema: ps, ss, netstat, ip,
# ifconfig, route, arp, systemctl, getcap, sudo, w, who, uptime,
# last, lsblk, column, dmesg, timeout, tree, whoami, hostname, id.
# Toda coleta lê /proc e /sys diretamente. Ferramentas de texto POSIX
# (awk, sed, grep, sort, head, tr, wc, cat, stat, readlink, find)
# continuam necessárias — estão em qualquer BusyBox e não têm
# substituto viável em bash puro.
#
# Uso: ./linum.sh [-q] [-v] [-s] [-j] [-c] [-I] [-x] [-H] [-L N] [-d N]
#                  [-T DIR] [-o arq] [-t seg] [-B arq] [-D arq] [-M MB] [-h]
#   -q  quick: pula seções detalhadas, foca em privesc
#   -v  verbose: inclui dmesg, virtualização, integridade de binários, etc.
#   -s  pula varreduras lentas (grep/busca por credenciais, getcap -r /)
#   -j  gera JSON com os achados (estruturado por categoria)
#   -c  creds-only: roda SOMENTE o dump de credenciais
#   -I  identity-only: roda SOMENTE a seção IDENTIDADE e sai
#   -x  modo safe: NUNCA expõe conteúdo de credenciais (pula a seção
#       inteira, mesmo sem -c); use quando a autorização cobre só
#       "identificar vetores de privesc", não "exfiltrar segredos"
#   -H  também gera relatório HTML (arquivo .html ao lado do log/JSON)
#   -L  limite de bytes por arquivo ao expor conteúdo (padrão: 4096; 0 = sem limite)
#   -M  teto em MB para o dump de credenciais consolidado (padrão: 50; 0 = sem teto)
#   -d  profundidade da árvore de diretórios (padrão: 3; 0 = só o topo)
#   -T  diretório raiz da árvore (padrão: /)
#   -o  arquivo de saída
#   -t  timeout em segundos por comando pesado (padrão: 120)
#   -B  arquivo com lista de caminhos SUID "esperados" (um por linha),
#       substitui o baseline embutido (útil para adaptar a outras distros)
#   -D  compara os achados desta execução com um JSON de execução anterior
#       (gerado com -j) e destaca só o que é NOVO
#   -h  esta ajuda
#
# Severidades: CRÍTICO ([!!]) > ALTO ([!]) > MÉDIO ([?])
#
# AVISO LEGAL: este script (fora do modo -x) EXPÕE CONTEÚDO DE
# CREDENCIAIS E ARQUIVOS SENSÍVEIS em texto claro no log. Use apenas em
# pentest/auditoria autorizada, em ambiente controlado, e trate o log
# gerado como material classificado.
#=============================================================

set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
umask 077

# ---------- CORES E DIRETÓRIOS TEMPORÁRIOS ----------
C_GREEN="\033[32m"; C_BLUE="\033[34m"; C_RED="\033[31m"; C_YELLOW="\033[33m"; C_END="\033[0m"
TMPDIR_LINUM=$(mktemp -d /tmp/linum.XXXXXX 2>/dev/null)
if [ -z "$TMPDIR_LINUM" ] || [ ! -d "$TMPDIR_LINUM" ]; then
    # Fallback só é usado se mktemp falhar. Nome com componente aleatório
    # (não previsível como PID) + criação atômica com O_EXCL via `set -C`,
    # para evitar symlink/TOCTOU attack em /tmp compartilhado.
    _rand=$(od -An -N8 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')
    [ -z "$_rand" ] && _rand="$$_$RANDOM$RANDOM"
    TMPDIR_LINUM="/tmp/.linum.$_rand"
    ( umask 077 && mkdir "$TMPDIR_LINUM" ) || {
        echo "ERRO: não foi possível criar diretório temporário seguro ($TMPDIR_LINUM)" >&2
        exit 1
    }
fi
if [ -L "$TMPDIR_LINUM" ] || [ ! -O "$TMPDIR_LINUM" ]; then
    echo "ERRO: diretório temporário suspeito (symlink ou não pertence a mim): $TMPDIR_LINUM" >&2
    exit 1
fi
chmod 700 "$TMPDIR_LINUM" 2>/dev/null
CACHE_SUID="$TMPDIR_LINUM/suid_sgid.txt"
CACHE_WRIT="$TMPDIR_LINUM/writable.txt"
CACHE_SSH="$TMPDIR_LINUM/ssh.txt"
CACHE_CAP="$TMPDIR_LINUM/capabilities.txt"
CACHE_CAP_PARTIAL="$TMPDIR_LINUM/capabilities.partial"
CACHE_SUID_PARTIAL="$TMPDIR_LINUM/suid.partial"
CACHE_WRIT_PARTIAL="$TMPDIR_LINUM/writable.partial"
CACHE_SSH_PARTIAL="$TMPDIR_LINUM/ssh.partial"
SUMMARY_FILE="$TMPDIR_LINUM/summary.txt"
CRED_DUMP_FILE="$TMPDIR_LINUM/creds_dump.txt"
: > "$SUMMARY_FILE" 2>/dev/null
: > "$CRED_DUMP_FILE" 2>/dev/null

# ---------- VARIÁVEIS DE ESTADO ----------
IS_ROOT=0
QUIET=0
VERBOSE=0
SKIP_SLOW=0
JSON=0
CREDS_ONLY=0
IDENTITY_ONLY=0
SAFE_MODE=0
HTML_OUT=0
CRED_LIMIT=4096
CRED_MAX_MB=50
TREE_DEPTH=3
TREE_ROOT="/"
SCAN_ROOT="/"
OUTFILE=""
TIMEOUT=120
BASELINE_FILE=""
DIFF_FILE=""

# ============================================================
# OPÇÕES
# ============================================================
# Imprime a ajuda e sai com o código $1 (padrão 0). Chamada em -h e em
# qualquer erro de parsing de opção.
usage() {
    echo "uso: $0 [-q] [-v] [-s] [-j] [-c] [-I] [-x] [-H] [-L N] [-M MB] [-d N] [-T DIR] [-R DIR] [-o arquivo] [-t seg] [-B arquivo] [-D arquivo] [-h]"
    echo "  -q  modo quick (pula seções detalhadas)"
    echo "  -v  modo verbose (inclui dmesg, virtualização, integridade de binários)"
    echo "  -s  pula varreduras lentas"
    echo "  -j  gera JSON com os achados (estruturado por categoria)"
    echo "  -c  creds-only: roda só o dump de credenciais"
    echo "  -I  identity-only: roda só a seção IDENTIDADE e sai"
    echo "  -x  modo safe: nunca expõe conteúdo de credenciais"
    echo "  -H  também gera relatório HTML"
    echo "  -L  limite de bytes por arquivo ao expor conteúdo (padrão: 4096; 0 = sem limite)"
    echo "  -M  teto em MB do dump de credenciais consolidado (padrão: 50; 0 = sem teto)"
    echo "  -d  profundidade da árvore de diretórios (padrão: 3; 0 = só o topo)"
    echo "  -T  diretório raiz da árvore exibida (padrão: /; só a listagem visual)"
    echo "  -R  diretório raiz das varreduras baseadas em find: SUID/SGID,"
    echo "      graváveis, chaves SSH, busca de credenciais por regex e por nome"
    echo "      (padrão: /; escopa a um subdiretório/ponto de montagem/imagem"
    echo "      montada para análise). NÃO afeta a lista de caminhos fixos de"
    echo "      sistema conhecidos (/etc/shadow, /root/.ssh/..., ~/.aws/...),"
    echo "      que sempre olha o sistema real — fazem sentido só nele"
    echo "  -o  arquivo de saída"
    echo "  -t  timeout em segundos por comando pesado (padrão: 120)"
    echo "  -B  arquivo com baseline de SUID customizado (um caminho por linha)"
    echo "  -D  compara achados desta execução com JSON de execução anterior"
    echo "  -h  esta ajuda"
    exit "${1:-0}"
}
while getopts ":qvsjcIxHo:t:L:M:d:T:R:B:D:h" opt; do
    case "$opt" in
        q) QUIET=1 ;;
        v) VERBOSE=1 ;;
        s) SKIP_SLOW=1 ;;
        j) JSON=1 ;;
        c) CREDS_ONLY=1 ;;
        I) IDENTITY_ONLY=1 ;;
        x) SAFE_MODE=1 ;;
        H) HTML_OUT=1 ;;
        o) OUTFILE="$OPTARG" ;;
        t) TIMEOUT="$OPTARG" ;;
        L) CRED_LIMIT="$OPTARG" ;;
        M) CRED_MAX_MB="$OPTARG" ;;
        d) TREE_DEPTH="$OPTARG" ;;
        T) TREE_ROOT="$OPTARG" ;;
        R) SCAN_ROOT="$OPTARG" ;;
        B) BASELINE_FILE="$OPTARG" ;;
        D) DIFF_FILE="$OPTARG" ;;
        h) usage 0 ;;
        \?) echo "Opção inválida: -$OPTARG" >&2; usage 1 ;;
        :)  echo "Opção -$OPTARG requer argumento" >&2; usage 1 ;;
    esac
done
case "$TIMEOUT" in ''|*[!0-9]*) echo "-t requer inteiro" >&2; usage 1 ;; esac
case "$CRED_LIMIT" in ''|*[!0-9]*) echo "-L requer inteiro" >&2; usage 1 ;; esac
case "$CRED_MAX_MB" in ''|*[!0-9]*) echo "-M requer inteiro" >&2; usage 1 ;; esac
[ -n "$BASELINE_FILE" ] && { [ -r "$BASELINE_FILE" ] || { echo "-B: arquivo não legível: $BASELINE_FILE" >&2; usage 1; }; }
[ -n "$DIFF_FILE" ] && { [ -r "$DIFF_FILE" ] || { echo "-D: arquivo não legível: $DIFF_FILE" >&2; usage 1; }; }
if [ "$CREDS_ONLY" -eq 1 ] && [ "$SAFE_MODE" -eq 1 ]; then
    echo "-c (creds-only) e -x (safe, nunca expõe credenciais) são mutuamente exclusivas" >&2
    usage 1
fi
case "$TREE_DEPTH" in ''|*[!0-9]*) echo "-d requer inteiro" >&2; usage 1 ;; esac
[ -d "$TREE_ROOT" ] || { echo "-T: diretório não existe: $TREE_ROOT" >&2; usage 1; }
[ -d "$SCAN_ROOT" ] || { echo "-R: diretório não existe: $SCAN_ROOT" >&2; usage 1; }
# Normaliza para sem barra final (exceto "/" em si), simplifica a
# concatenação em scan_path() mais abaixo.
[ "$SCAN_ROOT" != "/" ] && SCAN_ROOT="${SCAN_ROOT%/}"

# ============================================================
# UTILIDADES DE BASH PURO
# ============================================================
# Verifica se um binário existe no PATH, sem depender de `which`.
# Junta SCAN_ROOT (opção -R) a um caminho absoluto típico de sistema
# ("/etc" -> "$SCAN_ROOT/etc"), usado para escopar as varreduras pesadas
# (SUID/graváveis/SSH, busca de credenciais/arquivos sensíveis) a um
# subdiretório ou ponto de montagem específico. Com SCAN_ROOT="/" (padrão)
# devolve o caminho como veio, sem custo extra.
scan_path() {
    local p="$1"
    if [ "$SCAN_ROOT" = "/" ]; then printf '%s' "$p"
    else printf '%s' "$SCAN_ROOT$p"; fi
}
# Recebe caminhos absolutos candidatos ("/etc" "/home" ...), aplica
# scan_path() (escopo -R) a cada um e imprime (separados por espaço) só
# os que existem como diretório. Usado para montar SEARCH_DIRS/SENS_DIRS
# sem repetir o mesmo loop "escopa + testa -d" em cada seção de busca.
build_dir_list() {
    local d sp out=""
    for d in "$@"; do
        sp=$(scan_path "$d")
        [ -d "$sp" ] && out="$out $sp"
    done
    printf '%s' "$out"
}
haveset() { command -v "$1" >/dev/null 2>&1; }
# Equivalente a `basename` em bash puro (remove tudo até a última "/").
p_basename() { local p="$1"; echo "${p##*/}"; }
# Equivalente a `dirname` em bash puro: devolve "/" ou "." quando não há
# diretório pai explícito no caminho informado.
p_dirname()  { local p="$1"; case "$p" in */*) p="${p%/*}"; [ -z "$p" ] && p="/" ;; *) p="." ;; esac; echo "$p"; }
# Troca a extensão de um caminho pela extensão $2, olhando só o NOME do
# arquivo (componente final) via p_basename — não "${path%.*}" direto no
# caminho inteiro, que corta no ÚLTIMO PONTO de QUALQUER COMPONENTE,
# inclusive do diretório. Bug real encontrado: com -o "$(mktemp -d)/out"
# (mktemp -d gera "tmp.XXXXXXXXXX", que tem ponto), "${OUTFILE%.*}.json"
# virava "/tmp/tmp.json" em vez de ".../tmp.XXXXXXXXXX/out.json".
swap_ext() {
    local path="$1" newext="$2" dir base
    dir=$(p_dirname "$path"); base=$(p_basename "$path")
    if [ "$dir" = "." ]; then printf '%s.%s' "${base%.*}" "$newext"
    else printf '%s/%s.%s' "$dir" "${base%.*}" "$newext"; fi
}
# Escapa a entrada (stdin) para uso como valor dentro de uma string JSON
# (backslash, aspas, tab, CR, LF). Em bash puro para evitar a pegadinha do
# `sed` com caractere de controle literal; `$(cat)` descarta o newline
# final (que não faz parte do valor) e os internos viram \n.
json_esc() {
    local s
    s=$(cat)
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//$'\t'/\\t}
    s=${s//$'\r'/\\r}
    s=${s//$'\n'/\\n}
    printf '%s' "$s"
}

# ---------- IDENTIDADE (whoami/hostname/uid/gid/kernel) ----------
# Hostname via /proc/sys/kernel/hostname, com fallback para o binário
# `hostname` e, por fim, um valor fixo caso nada esteja disponível.
get_hostname() {
    if [ -r /proc/sys/kernel/hostname ]; then
        local h; h=$(cat /proc/sys/kernel/hostname 2>/dev/null)
        [ -n "$h" ] && { echo "$h"; return; }
    fi
    if haveset hostname; then hostname 2>/dev/null && return; fi
    echo "host-desconhecido"
}
# UID efetivo do processo: usa a variável interna $EUID do bash primeiro
# (sem precisar de `id`), e só então cai para `id -u`.
get_uid() {
    if [ -n "${EUID:-}" ]; then echo "$EUID"; return; fi
    if haveset id; then id -u 2>/dev/null && return; fi
    echo 1
}
# GID efetivo (grupo primário): usa o array $GROUPS do bash, depois `id -g`,
# e por último resolve o GID pela linha correspondente em /etc/passwd.
get_gid() {
    if [ -n "${GROUPS:-}" ]; then
        local g; eval 'g="${GROUPS[0]}"' 2>/dev/null
        [ -n "$g" ] && { echo "$g"; return; }
    fi
    if haveset id; then id -g 2>/dev/null && return; fi
    awk -F: -v u="$(get_uid)" '$3==u{print $4; exit}' /etc/passwd 2>/dev/null
}
# Nome do usuário atual: $USER, depois busca por UID em /etc/passwd,
# depois `whoami`, e por fim cai para "root" ou "uid<N>".
get_username() {
    if [ -n "${USER:-}" ]; then echo "$USER"; return; fi
    local u; u=$(awk -F: -v uid="$(get_uid)" '$3==uid{print $1; exit}' /etc/passwd 2>/dev/null)
    [ -n "$u" ] && { echo "$u"; return; }
    if haveset whoami; then whoami 2>/dev/null && return; fi
    if [ "$(get_uid)" -eq 0 ]; then echo "root"; else echo "uid$(get_uid)"; fi
}
# Versão do kernel via /proc/version (sem `uname`), com `uname -r` como
# fallback.
get_kernel_release() {
    if [ -r /proc/version ]; then sed -n 's/^Linux version \([^ ]*\).*/\1/p' /proc/version 2>/dev/null && return; fi
    if haveset uname; then uname -r 2>/dev/null && return; fi
    echo "desconhecida"
}
# Linha resumida de identidade, usada no cabeçalho do dump de credenciais
# e no sumário final (usuário@host uid=.. gid=.. kernel=..).
whoami_full() {
    printf '%s@%s (uid=%s gid=%s kernel=%s)\n' "$(get_username)" "$(get_hostname)" "$(get_uid)" "$(get_gid)" "$(get_kernel_release)"
}

# ---------- SAÍDA (log automático com user@host) ----------
TS=$(date +%Y%m%d_%H%M%S)
CURRENT_USER=$(get_username)
CURRENT_HOST=$(get_hostname)
BASENAME="enum_${CURRENT_USER}@${CURRENT_HOST}_${TS}"
if [ -n "$OUTFILE" ]; then
    ( umask 077 && : > "$OUTFILE" ) 2>/dev/null
    chmod 600 "$OUTFILE" 2>/dev/null
    exec > >(tee "$OUTFILE") 2>&1
    echo "[*] Saída em: $OUTFILE (permissão 600)"
elif [ -t 1 ] && [ "$QUIET" -eq 0 ]; then
    ( umask 077 && : > "$BASENAME.log" ) 2>/dev/null
    chmod 600 "$BASENAME.log" 2>/dev/null
    exec > >(tee "$BASENAME.log") 2>&1
    echo "[*] Log salvo em: $BASENAME.log (permissão 600)"
fi

# ---------- LOG ----------
# Cabeçalho de seção (azul) impresso no relatório.
section() { echo -e "\n${C_BLUE}========== $1 ==========${C_END}"; }
# Mensagem informativa neutra (verde), não entra no sumário de achados.
info()    { echo -e "${C_GREEN}[*] $1${C_END}"; }
# Achado de severidade CRÍTICA: imprime em vermelho e grava no sumário.
crit()    { echo -e "${C_RED}[!!] $1${C_END}"; echo "CRITICO|$1" >> "$SUMMARY_FILE" 2>/dev/null; }
# Achado de severidade ALTA: imprime em vermelho e grava no sumário.
warn()    { echo -e "${C_RED}[!] $1${C_END}";  echo "ALTO|$1"    >> "$SUMMARY_FILE" 2>/dev/null; }
# Achado de severidade MÉDIA: imprime em amarelo e grava no sumário.
med()     { echo -e "${C_YELLOW}[?] $1${C_END}"; echo "MEDIO|$1" >> "$SUMMARY_FILE" 2>/dev/null; }
# Observação/aviso de execução (amarelo), não é um achado de privesc.
note()    { echo -e "${C_YELLOW}[~] $1${C_END}"; }

# ---------- GRAVABILIDADE ----------
# Gravável PELO USUÁRIO ATUAL (dono/grupo/ACL via o teste -w do shell).
# Sempre falso quando rodando como root, pois root pode escrever em quase
# tudo — nesse caso o que importa é a checagem world-writable abaixo.
is_w() {
    [ "$IS_ROOT" -eq 0 ] || return 1
    [ -w "$1" ] || return 1
    [ "$(readlink -f -- "$1" 2>/dev/null)" = /dev/null ] && return 1
    return 0
}
# Gravável POR QUALQUER USUÁRIO (bit "other write" em rwx/rwx/rwx),
# relevante sobretudo quando já se é root (ver is_any_w).
is_world_w() {
    [ -e "$1" ] || return 1
    [ "$(readlink -f -- "$1" 2>/dev/null)" = /dev/null ] && return 1
    local perms; perms=$(stat -c '%A' -- "$1" 2>/dev/null)
    case "$perms" in ?????w???|????????w?|?????????w) return 0 ;; *) return 1 ;; esac
}
# Gravável por mim (usuário comum) OU, se já sou root, por qualquer um
# (world-writable) — usado em quase todas as checagens de privesc abaixo.
is_any_w() { is_w "$1" && return 0; [ "$IS_ROOT" -eq 1 ] && is_world_w "$1" && return 0; return 1; }

# ---------- VERSÕES ----------
# Compara duas strings de versão estilo Debian/semver (ex.: "1.9.5p2")
# campo a campo, tratando sufixos não numéricos (-,+,~) e letras à parte
# dos dígitos. Retorna verdadeiro (0) se a=="$1" for estritamente menor
# que b=="$2". Usada nas checagens de CVE por versão (sudo, polkit, kernel).
ver_lt() {
    local a="$1" b="$2" i x y xd yd xs ys n
    [ "$a" = "$b" ] && return 1
    local IFS=.
    local -a A B
    read -ra A <<< "$a"; read -ra B <<< "$b"
    n=${#A[@]}; (( ${#B[@]} > n )) && n=${#B[@]}
    for ((i = 0; i < n; i++)); do
        x=${A[i]:-0}; y=${B[i]:-0}
        x=${x%%-*}; y=${y%%-*}; x=${x%%+*}; y=${y%%+*}; x=${x%%~*}; y=${y%%~*}
        xd=${x%%[!0-9]*}; yd=${y%%[!0-9]*}; xd=${xd:-0}; yd=${yd:-0}
        if (( 10#$xd != 10#$yd )); then (( 10#$xd < 10#$yd )) && return 0 || return 1; fi
        xs=${x#"$xd"}; ys=${y#"$yd"}
        if [ "$xs" != "$ys" ]; then
            xs=${xs//[!0-9]/}; ys=${ys//[!0-9]/}; xs=${xs:-0}; ys=${ys:-0}
            if (( 10#$xs != 10#$ys )); then (( 10#$xs < 10#$ys )) && return 0 || return 1; fi
        fi
    done
    return 1
}
ver_ge() { ! ver_lt "$1" "$2"; }

# ---------- GTFOBINS ----------
# Lista fixa de binários catalogados em gtfobins.github.io capazes de
# escapar/elevar privilégio quando executados via sudo, SUID ou capability.
GTFO_LIST="awk gawk bash sh dash zsh env find vi vim rvim nano less more man nmap perl python python3 ruby lua php node tar zip unzip cp mv dd tee gdb ftp git ed expect socat nc ncat wget curl rsync scp make time strace ltrace taskset ionice nice timeout xargs screen tmux docker systemctl journalctl pkexec mysql psql busybox sed cat head tail base64 openssl cpulimit openvpn irb jjs pico ssh-keygen apt apt-get dpkg rpm pip gcc"
# Verifica, pelo nome do arquivo (basename), se é um binário do GTFOBins.
is_gtfo() { local n="${1##*/}" t; for t in $GTFO_LIST; do [ "$t" = "$n" ] && return 0; done; return 1; }

# Devolve todos os achados do sumário já ordenados por severidade
# (CRÍTICO, depois ALTO, depois MÉDIO), deduplicados dentro de cada nível.
sorted_findings() { local s; for s in CRITICO ALTO MEDIO; do grep "^$s|" "$SUMMARY_FILE" 2>/dev/null | sort -u; done; }

# Classifica um texto de achado em uma categoria curta, por palavra-chave,
# para o JSON estruturado (-j) e o relatório HTML (-H). Melhor esforço:
# "outros" quando nada casa.
finding_category() {
    local m="$1"
    case "$m" in
        *[Ss]udo*|*NOPASSWD*|*env_keep*|*env_reset*)      echo "sudo" ;;
        *SUID*|*SGID*|*GTFOBins*)                         echo "suid_sgid" ;;
        *[Cc]ron*|*crontab*|*anacron*|*"at'"*|*timer*)    echo "cron" ;;
        *[Cc]apabilit*|*cap_*)                            echo "capabilities" ;;
        *docker*|*container*|*lxc*|*release_agent*|*kube*|*Kubernetes*) echo "container" ;;
        *ld.so*|*LD_PRELOAD*|*LD_LIBRARY*)                echo "loader" ;;
        *systemd*|*Unit*|*ExecStart*)                     echo "systemd" ;;
        *[Gg]rupo*|*group*)                               echo "grupos" ;;
        *CVE-*|*sudo\ *|*polkit*|*glibc*|*[Kk]ernel*)     echo "cve" ;;
        *[Cc]hav*|*SSH*|*credencial*|*[Cc]redential*|*[Ss]enha*|*password*|*token*|*GPG*) echo "credenciais" ;;
        *GRAVÁVEL*|*gravável*)                            echo "gravaveis" ;;
        *PAM*|*[Pp]olkit*|*[Dd]-[Bb]us*|*[Dd]bus*)        echo "autenticacao" ;;
        *)                                                echo "outros" ;;
    esac
}

# Remove o diretório temporário (e tudo que ele contém, inclusive o dump
# de credenciais em memória) ao sair, normalmente ou por sinal.
cleanup() { rm -rf "$TMPDIR_LINUM" 2>/dev/null; }
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

# ============================================================
# DUMP DE CONTEÚDO DE ARQUIVO SENSÍVEL
# ============================================================
# Teto de tamanho (bytes) do dump consolidado de credenciais, derivado de
# $CRED_MAX_MB (-M). 0 = sem teto. Verificado antes de cada gravação para
# não deixar $CRED_DUMP_FILE crescer sem controle em alvos "ruidosos".
_cred_dump_cap_hit=0
cred_dump_cap_ok() {
    [ "$CRED_MAX_MB" -eq 0 ] && return 0
    [ "$_cred_dump_cap_hit" -eq 1 ] && return 1
    local sz; sz=$(wc -c < "$CRED_DUMP_FILE" 2>/dev/null || echo 0)
    if [ "${sz:-0}" -gt "$((CRED_MAX_MB * 1024 * 1024))" ]; then
        _cred_dump_cap_hit=1
        warn "Teto do dump de credenciais atingido (${CRED_MAX_MB}MB, ajuste com -M) — gravação interrompida"
        return 1
    fi
    return 0
}

# Registra um achado (crit/warn/med conforme $sev) e, fora do modo -x
# (safe), grava o conteúdo do arquivo $f (até $CRED_LIMIT bytes, ou tudo
# se CRED_LIMIT=0) tanto no stdout do relatório quanto no dump consolidado
# de credenciais. Em modo -x só sinaliza o caminho, sem ler o conteúdo.
cred_dump_file() {
    local f="$1" label="$2" sev="$3"
    [ -f "$f" ] || return 0
    [ -r "$f" ] || { note "Existe (não legível): $f"; return 0; }
    case "$sev" in CRITICO) crit "$label: $f" ;; ALTO) warn "$label: $f" ;; *) med "$label: $f" ;; esac
    if [ "$SAFE_MODE" -eq 1 ]; then
        echo "    (conteúdo não exposto — modo -x/safe ativo)"
        return 0
    fi
    if cred_dump_cap_ok; then
        {
            echo "================================================================"
            echo "ARQUIVO: $f"; echo "RÓTULO:  $label"; echo "SEV:     $sev"
            echo "---------------------------------------------------------------"
            if [ "$CRED_LIMIT" -eq 0 ]; then cat -- "$f" 2>/dev/null
            else
                head -c "$CRED_LIMIT" -- "$f" 2>/dev/null
                sz=$(wc -c < "$f" 2>/dev/null || echo 0)
                [ "${sz:-0}" -gt "$CRED_LIMIT" ] && echo && echo "... [TRUNCADO em ${CRED_LIMIT} de ${sz} bytes]"
            fi
            echo
        } >> "$CRED_DUMP_FILE" 2>/dev/null
    fi
    echo "    ----- INÍCIO: $f -----"
    if [ "$CRED_LIMIT" -eq 0 ]; then sed 's/^/    /' -- "$f" 2>/dev/null
    else
        head -c "$CRED_LIMIT" -- "$f" 2>/dev/null | sed 's/^/    /'
        sz=$(wc -c < "$f" 2>/dev/null || echo 0)
        [ "${sz:-0}" -gt "$CRED_LIMIT" ] && echo "    ... [TRUNCADO em ${CRED_LIMIT} de ${sz} bytes]"
    fi
    echo "    ----- FIM: $f -----"
}

# Mesma ideia de cred_dump_file, mas para as variáveis de ambiente de um
# processo de outro usuário lido via /proc/<pid>/environ. Também respeita
# -x (safe) e o teto de -M.
cred_dump_environ() {
    # Dois `local` separados de propósito: numa única linha "local a=X
    # b=...$a..." o bash expande TODOS os valores (inclusive $a) antes de
    # qualquer atribuição ser efetivada, então $a ainda seria o valor de
    # fora da função (ou unbound sob set -u) — não o X recém-atribuído.
    local pid="$1"
    local ef="/proc/$pid/environ"
    [ -r "$ef" ] || return 0
    if [ "$SAFE_MODE" -eq 1 ]; then
        echo "    (environ de pid $pid não exposto — modo -x/safe ativo)"
        return 0
    fi
    if cred_dump_cap_ok; then
        {
            echo "================================================================"
            echo "ENVIRON: pid $pid (uid $(stat -c '%u' "/proc/$pid" 2>/dev/null))"
            echo "---------------------------------------------------------------"
            proc_environ "$pid"; echo
        } >> "$CRED_DUMP_FILE" 2>/dev/null
    fi
    echo "    ----- ENVIRON: pid $pid -----"
    proc_environ "$pid"
    echo "    ----- FIM ENVIRON: pid $pid -----"
}

# ============================================================
# LEITURA DE /proc E /sys
# ============================================================
# /proc/net/{tcp,udp}* grava o endereço IPv4 em hex na ordem de bytes
# nativa da CPU. O caso de 8 hex chars abaixo inverte os bytes, o que é
# correto em CPUs little-endian (x86/x86_64/ARM‑LE — a imensa maioria dos
# alvos reais). Em arquitetura big-endian (ex.: alguns MIPS/PowerPC/s390)
# o IP sairia com os octetos trocados; não há forma portátil de detectar
# a endianness em bash puro sem um binário auxiliar.
decode_hex_ip() {
    local h="$1" a b c d
    case "${#h}" in
        8)
            a=$((16#${h:6:2})); b=$((16#${h:4:2}))
            c=$((16#${h:2:2})); d=$((16#${h:0:2}))
            printf '%d.%d.%d.%d' "$a" "$b" "$c" "$d" ;;
        32)
            printf '%s:%s:%s:%s:%s:%s:%s:%s' \
                "${h:0:4}" "${h:4:4}" "${h:8:4}" "${h:12:4}" \
                "${h:16:4}" "${h:20:4}" "${h:24:4}" "${h:28:4}" ;;
        *) printf '%s' "$h" ;;
    esac
}

# Lista "pid usuário cmdline" de todo processo visível, lendo /proc
# diretamente (substitui `ps aux`). Usuário resolvido via /etc/passwd a
# partir do UID em /proc/<pid>/status; cmdline cai para "[comm]" quando
# vazio (processo kernel/zumbi, sem argv).
proc_list() {
    local p pid uid user cmd
    for p in /proc/[0-9]*; do
        [ -d "$p" ] || continue
        pid=${p#/proc/}
        uid=$(awk '/^Uid:/{print $2; exit}' "$p/status" 2>/dev/null)
        [ -z "$uid" ] && continue
        user=$(awk -F: -v u="$uid" '$3==u{print $1; exit}' /etc/passwd 2>/dev/null)
        [ -z "$user" ] && user="$uid"
        cmd=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)
        [ -z "$cmd" ] && cmd="[$(cat "$p/comm" 2>/dev/null)]"
        printf '%s %s %s\n' "$pid" "$user" "$cmd"
    done
}

# Lista sockets TCP/UDP em estado LISTEN (código "0A") lendo
# /proc/net/{tcp,tcp6,udp,udp6} (substitui `ss`/`netstat`). Devolve
# protocolo, ip:porta decodificados e o inode do socket (usado depois
# por proc_of_inode para achar o PID dono).
proc_listen() {
    # Nome "loc_addr" (não "local") para evitar confusão com a palavra-chave
    # bash `local` usada acima na declaração da própria função.
    local f proto line loc_addr st inode hexip hexport ip port
    for f in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; do
        [ -r "$f" ] || continue
        proto=${f##*/}; proto=${proto^^}
        tail -n +2 "$f" 2>/dev/null | while read -r _ loc_addr _ st _ _ _ _ _ inode _; do
            [ "$st" = "0A" ] || continue
            hexip=${loc_addr%:*}; hexport=${loc_addr#*:}
            # decode_hex_ip assume ordem little-endian (x86/x86_64/ARM‑LE);
            # em arquitetura big-endian o IP decodificado sairia invertido.
            ip=$(decode_hex_ip "$hexip")
            port=$((16#$hexport))
            printf '%-5s %s:%d inode=%s\n' "$proto" "$ip" "$port" "$inode"
        done
    done
}

# Varre /proc/*/fd de TODO processo em UMA ÚNICA PASSADA e preenche o
# array associativo global INODE_PID_MAP (inode -> pid), em vez de
# percorrer /proc/*/fd de novo para cada porta em escuta. A versão antiga
# (uma varredura de todo /proc/*/fd por socket, O(portas × processos × fds))
# virava O(processos × fds) só nesta função, mas ainda repetia esse custo
# uma vez por porta; esta é O(processos × fds) UMA vez no total.
declare -A INODE_PID_MAP
build_inode_pid_map() {
    local p pid fd target inode
    INODE_PID_MAP=()
    for p in /proc/[0-9]*; do
        [ -d "$p/fd" ] || continue
        pid=${p#/proc/}
        for fd in "$p"/fd/*; do
            target=$(readlink -- "$fd" 2>/dev/null)
            case "$target" in
                socket:\[*\])
                    inode=${target#socket:[}; inode=${inode%]}
                    # Em geral há só um dono por socket; mantém o primeiro achado.
                    [ -n "${INODE_PID_MAP[$inode]:-}" ] || INODE_PID_MAP[$inode]="$pid"
                    ;;
            esac
        done
    done
}

# Junta proc_listen() com o mapa inode->pid construído por
# build_inode_pid_map() para mostrar, para cada porta em escuta, qual PID
# a possui (equivalente a `ss -ltnp`/`netstat -ltnp`). Chama
# build_inode_pid_map() a cada invocação para refletir o estado atual.
proc_listen_with_pid() {
    # "loc_addr" em vez de "local" pela mesma razão citada em proc_listen.
    local proto loc_addr inode pid
    build_inode_pid_map
    proc_listen | while read -r proto loc_addr inode; do
        inode=${inode#inode=}
        pid="${INODE_PID_MAP[$inode]:-}"
        printf '%-5s %-22s pid=%s\n' "$proto" "$loc_addr" "${pid:-?}"
    done
}

# Lista interfaces de rede combinando contadores de /proc/net/dev com
# estado/MAC/MTU de /sys/class/net/<iface>/* (substitui `ip link`/`ifconfig`).
proc_netdev() {
    local line iface
    [ -r /proc/net/dev ] || return
    tail -n +3 /proc/net/dev 2>/dev/null | while read -r line; do
        iface=${line%%:*}; iface=${iface// /}
        set -- ${line#*:}
        local state="" mac="" mtu=""
        [ -r "/sys/class/net/$iface/operstate" ] && state=$(cat "/sys/class/net/$iface/operstate" 2>/dev/null)
        [ -r "/sys/class/net/$iface/address" ] && mac=$(cat "/sys/class/net/$iface/address" 2>/dev/null)
        [ -r "/sys/class/net/$iface/mtu" ] && mtu=$(cat "/sys/class/net/$iface/mtu" 2>/dev/null)
        printf '%-12s state=%-8s mac=%-17s mtu=%-5s rx=%s tx=%s\n' \
            "$iface" "${state:-?}" "${mac:-?}" "${mtu:-?}" "${1:-0}" "${9:-0}"
    done
}

# Tabela de rotas IPv4 lida de /proc/net/route (substitui `ip route`/`route -n`).
proc_route() {
    local f=/proc/net/route iface dest gw flags _ _ _ _ mask _
    [ -r "$f" ] || return
    tail -n +2 "$f" 2>/dev/null | while read -r iface dest gw flags _ _ _ _ mask _; do
        printf '%-10s dest=%-15s gw=%-15s mask=%-15s flags=%s\n' \
            "$iface" "$(decode_hex_ip "$dest")" "$(decode_hex_ip "$gw")" \
            "$(decode_hex_ip "$mask")" "$flags"
    done
}

# Tabela ARP lida de /proc/net/arp (substitui `ip neigh`/`arp -n`).
proc_arp() {
    local f=/proc/net/arp ip flags hwaddr dev
    [ -r "$f" ] || return
    tail -n +2 "$f" 2>/dev/null | while read -r ip _ flags hwaddr _ _ dev; do
        printf '%-16s %-17s dev=%-8s flags=%s\n' "$ip" "$hwaddr" "$dev" "$flags"
    done
}

# Lista sessões de login ativas via /proc/<pid>/loginuid (substitui
# `who`/`w`); loginuid == 4294967295 (-1 sem sinal) significa "sem login
# auditado" e é ignorado.
proc_sessions() {
    local p pid uid lu tty
    for p in /proc/[0-9]*; do
        [ -r "$p/loginuid" ] || continue
        lu=$(cat "$p/loginuid" 2>/dev/null)
        [ "$lu" = "4294967295" ] && continue
        pid=${p#/proc/}
        uid=$(awk '/^Uid:/{print $2; exit}' "$p/status" 2>/dev/null)
        tty=$(readlink "$p/fd/0" 2>/dev/null)
        printf 'pid=%-6s uid=%-6s loginuid=%-6s tty=%s\n' "$pid" "$uid" "$lu" "${tty:-?}"
    done
}

# Tempo ligado via /proc/uptime (substitui `uptime`).
proc_uptime() {
    local up h
    read -r up _ < /proc/uptime 2>/dev/null
    up=${up%.*}
    h=$(awk -v u="$up" 'BEGIN{printf "%.1f", u/3600}')
    printf 'uptime: %s segundos (%s horas)\n' "$up" "$h"
}

# Imprime as variáveis de ambiente de um PID lendo /proc/<pid>/environ
# (separado por NUL, não por newline — por isso o `read -d ''`). Omite
# LS_COLORS e a variável interna "_" por serem ruído, não segredo.
proc_environ() {
    local pid="$1" var
    [ -r "/proc/$pid/environ" ] || return
    while IFS= read -r -d '' var; do
        case "$var" in LS_COLORS=*|_=*) continue ;; esac
        printf '    %s\n' "$var"
    done < "/proc/$pid/environ"
}

# Endereços IPv6 configurados, lidos de /proc/net/if_inet6 (substitui
# `ip -6 addr`).
proc_if_inet6() {
    local f=/proc/net/if_inet6 hex plen dev
    [ -r "$f" ] || return
    while read -r hex _ plen _ _ dev; do
        printf '%-12s inet6=%s:%s:%s:%s:%s:%s:%s:%s/%s\n' \
            "$dev" "${hex:0:4}" "${hex:4:4}" "${hex:8:4}" "${hex:12:4}" \
            "${hex:16:4}" "${hex:20:4}" "${hex:24:4}" "${hex:28:4}" "$plen"
    done < "$f"
}

# ============================================================
# ÁRVORE DE DIRETÓRIOS EM BASH PURO
# ============================================================
# Recursão auxiliar de tree_root: imprime o conteúdo de $dir no estilo do
# comando `tree` (├──/└── + indentação), marcando symlinks, diretórios
# ("/") e executáveis ("*"), e descendo recursivamente até $max níveis.
tree_walk() {
    local dir="$1" depth="$2" max="$3" prefix="$4"
    [ -d "$dir" ] || return 0
    [ "$max" -eq 0 ] && return 0
    local entries=() f
    shopt -s nullglob dotglob
    for f in "$dir"/*; do entries+=("$f"); done
    shopt -u nullglob dotglob
    local sorted=()
    if [ "${#entries[@]}" -gt 0 ]; then
        while IFS= read -r f; do sorted+=("$f"); done \
            < <(printf '%s\n' "${entries[@]}" | sort 2>/dev/null)
    fi
    local total=${#sorted[@]} i=0
    for f in "${sorted[@]}"; do
        i=$((i + 1))
        local connector="├── " next_prefix="│   "
        [ "$i" -eq "$total" ] && { connector="└── "; next_prefix="    "; }
        local name="${f##*/}" tag=""
        if [ -L "$f" ]; then
            local target; target=$(readlink -- "$f" 2>/dev/null)
            tag=" -> $target (symlink)"
        elif [ -d "$f" ]; then tag="/"
        elif [ -x "$f" ]; then tag=" *"
        elif [ -r "$f" ]; then tag=""
        else tag=" (sem leitura)"; fi
        printf '%s%s%s%s\n' "$prefix" "$connector" "$name" "$tag"
        if [ -d "$f" ] && [ ! -L "$f" ] && [ "$depth" -lt "$max" ]; then
            tree_walk "$f" "$((depth + 1))" "$max" "$prefix$next_prefix"
        fi
    done
}

# Ponto de entrada da árvore de diretórios: imprime a raiz e delega o
# resto a tree_walk. $max=0 é tratado como "só o topo" pelos chamadores.
tree_root() {
    local dir="$1" max="$2"
    [ -d "$dir" ] || { echo "(diretório inexistente: $dir)"; return; }
    local name="${dir%/}"; [ -z "$name" ] && name="/"
    printf '%s\n' "$name"
    tree_walk "$dir" 1 "$max" ""
}

# ============================================================
# TIMEOUT EM BASH PURO
# ============================================================
# Reimplementação de `timeout` quando o binário não existe: roda "$@" em
# background, lança um "watchdog" que manda SIGTERM e depois SIGKILL após
# $secs, e devolve 124 (mesmo código do `timeout` real) se precisou matar.
tmo_pure() {
    local secs="$1"; shift
    "$@" &
    local pid=$!
    (
        sleep "$secs"
        kill -TERM "$pid" 2>/dev/null
        sleep 1
        kill -KILL "$pid" 2>/dev/null
    ) &
    local wd=$!
    wait "$pid" 2>/dev/null
    local rc=$?
    kill "$wd" 2>/dev/null
    wait "$wd" 2>/dev/null
    [ "$rc" -eq 143 ] && return 124
    return "$rc"
}
# Wrapper usado em todo o script para rodar comandos pesados com limite
# de tempo ($TIMEOUT, ajustável via -t): usa `timeout` se existir, senão
# cai para tmo_pure().
tmo() { if haveset timeout; then timeout "$TIMEOUT" "$@"; else tmo_pure "$TIMEOUT" "$@"; fi; }
# Emite um aviso (não é achado de privesc) quando o código de retorno
# indica timeout (124), avisando que o resultado pode estar incompleto.
chk_rc() { [ "$1" -eq 124 ] && note "Tempo esgotado em: $2 — resultados parciais (ajuste com -t)"; return 0; }

# ============================================================
# REQUISITOS
# ============================================================
MISSING_REQ=""
for t in awk sed grep sort head tr wc cat stat readlink find; do
    haveset "$t" || MISSING_REQ="$MISSING_REQ $t"
done
[ -n "$MISSING_REQ" ] && note "Ferramentas de texto essenciais ausentes:$MISSING_REQ — resultados incompletos"
note "v10: ps/ss/ip/systemctl/getcap/sudo/w/uptime/last/lsblk/column/dmesg/timeout/tree/whoami/hostname/id NÃO são necessários."
[ "$SAFE_MODE" -eq 1 ] && note "Modo -x (safe) ATIVO: nenhum conteúdo de credencial será exposto nesta execução."

# ============================================================
# CONTEXTO
# ============================================================
if [ "$(get_uid)" -eq 0 ]; then
    IS_ROOT=1
    note "Rodando como ROOT — mais dados visíveis (e mais credenciais expostas)"
else
    info "Rodando como usuário comum: $(get_username)"
fi
if [ "$CREDS_ONLY" -eq 1 ]; then note "Modo -c (creds-only): executando apenas o dump de credenciais"; fi
if [ "$IDENTITY_ONLY" -eq 1 ]; then note "Modo -I (identity-only): executando apenas a seção IDENTIDADE e saindo"; fi

# ============================================================
# IDENTIDADE (whoami + hostname + id)
# ============================================================
section "IDENTIDADE"
info "Quem sou eu (whoami):"
echo "  Usuário:     $(get_username)"
echo "  UID:         $(get_uid)"
echo "  GID:         $(get_gid)"
echo "  UID real:    $(awk '/^Uid:/{print $2}' /proc/self/status 2>/dev/null)"
echo "  UID efetivo: $(awk '/^Uid:/{print $3}' /proc/self/status 2>/dev/null)"
echo "  GID real:    $(awk '/^Gid:/{print $2}' /proc/self/status 2>/dev/null)"
echo "  GID efetivo: $(awk '/^Gid:/{print $3}' /proc/self/status 2>/dev/null)"
MY_PRI_GRP=$(awk -F: -v g="$(get_gid)" '$3==g{print $1; exit}' /etc/group 2>/dev/null)
[ -z "$MY_PRI_GRP" ] && MY_PRI_GRP="$(get_gid)"
MY_EXTRA_GRPS=$(awk -F: -v u="$(get_username)" '$4 ~ "(^|,)"u"(,|$)"{printf "%s ", $1}' /etc/group 2>/dev/null)
echo "  Grupo prim.: $MY_PRI_GRP"
echo "  Grupos sec.: ${MY_EXTRA_GRPS:-(nenhum)}"
echo
info "Onde estou (hostname):"
echo "  Hostname:    $(get_hostname)"
DOMAIN=$(awk '/^domain[[:space:]]/{print $2; exit}' /etc/resolv.conf 2>/dev/null)
if [ -n "$DOMAIN" ]; then
    echo "  Domínio:     $DOMAIN"
    echo "  FQDN:        $(get_hostname).$DOMAIN"
else
    echo "  Domínio:     (não configurado)"
    echo "  FQDN:        $(get_hostname)"
fi
echo "  Kernel:      $(get_kernel_release)"
echo "  Arquitetura: $(awk '/^processor/{c++} END{print c+0}' /proc/cpuinfo 2>/dev/null) CPU(s) $(awk '/^model name/{print $0; exit}' /proc/cpuinfo 2>/dev/null | sed 's/^[^:]*: //')"
echo "  Distro:      $(grep -m1 '^PRETTY_NAME=' /etc/os-release 2>/dev/null | sed 's/^PRETTY_NAME=//; s/"//g' || echo 'desconhecida')"
echo "  Boot:        $(awk '/^btime/{print strftime("%Y-%m-%d %H:%M:%S", $2); exit}' /proc/stat 2>/dev/null || echo 'desconhecido')"
echo "  Uptime:      $(proc_uptime)"
echo
info "Linha resumida (para log/cabeçalho):"
echo "  $(whoami_full)"
echo

if [ "$IDENTITY_ONLY" -eq 1 ]; then
    if [ "$JSON" -eq 1 ]; then
        JSONFILE=$(swap_ext "$OUTFILE" json); [ -z "$OUTFILE" ] && JSONFILE="$BASENAME.json"
        ( umask 077
          {
            printf '{\n'
            printf '  "usuario": "%s",\n' "$(get_username | json_esc)"
            printf '  "uid": %s,\n' "$(get_uid)"
            printf '  "gid": %s,\n' "$(get_gid)"
            printf '  "grupo_primario": "%s",\n' "$(printf '%s' "$MY_PRI_GRP" | json_esc)"
            printf '  "grupos_secundarios": "%s",\n' "$(printf '%s' "$MY_EXTRA_GRPS" | json_esc)"
            printf '  "hostname": "%s",\n' "$(get_hostname | json_esc)"
            printf '  "dominio": "%s",\n' "$(printf '%s' "${DOMAIN:-}" | json_esc)"
            printf '  "kernel": "%s",\n' "$(get_kernel_release | json_esc)"
            printf '  "distro": "%s"\n' "$(grep -m1 '^PRETTY_NAME=' /etc/os-release 2>/dev/null | sed 's/^PRETTY_NAME=//; s/"//g' | json_esc)"
            printf '}\n'
          } > "$JSONFILE"
        )
        chmod 600 "$JSONFILE" 2>/dev/null
        info "JSON de identidade: $JSONFILE (permissão 600)"
    fi
    section "CONCLUÍDO (identity-only)"
    exit 0
fi

# ============================================================
# VARREDURA ÚNICA DO FILESYSTEM
# ============================================================
# Calculado uma vez, fora do bloco creds-only, pois também é usado pelas
# varreduras de credenciais/arquivos sensíveis mais adiante (evita hang
# em montagens de rede mesmo com -c ou nessas seções específicas).
# É um ARRAY (não string): "${FS_EXCLUDE[@]}" expande cada token como um
# argumento separado do find. Com string + ${v:+"$v"} o bash NÃO faz
# word-splitting (a aspa dentro da expansão também "gruda" no resultado),
# então o find recebia tudo como um único argumento inválido e falhava
# com "paths must precede expression" sempre que havia NFS/CIFS montado.
FS_EXCLUDE=()
if find "$SCAN_ROOT" -maxdepth 0 -fstype nfs >/dev/null 2>&1; then
    FS_EXCLUDE=( \( -fstype nfs -o -fstype nfs4 -o -fstype cifs -o -fstype smbfs \) -prune -o )
fi
# Forma serializada (cada token escapado com %q) para repassar o array a
# subshells via variável de ambiente, já que arrays não são exportáveis.
FS_EXCLUDE_STR=$(printf '%q ' "${FS_EXCLUDE[@]}")

# Caminhos pseudo-fs/voláteis a podar das varreduras pesadas, relativos a
# SCAN_ROOT (opção -R). Com SCAN_ROOT="/" (padrão) são os literais de
# sempre; escopados a um subdiretório, cobrem o caso de uma árvore que
# tenha seus próprios /proc, /sys etc. montados (ex.: chroot, imagem de
# disco montada para análise).
P_PROC=$(scan_path /proc); P_SYS=$(scan_path /sys); P_DEV=$(scan_path /dev)
P_RUN=$(scan_path /run); P_TMP=$(scan_path /tmp); P_DOCKER=$(scan_path /var/lib/docker)

if [ "$CREDS_ONLY" -eq 0 ]; then
section "VARREDURA DO FILESYSTEM"
note "Coletando SUID/SGID, graváveis e chaves SSH EM PARALELO (timeout ${TIMEOUT}s por varredura; tempo de parede ~1x, não 3x)..."
[ "$SCAN_ROOT" != "/" ] && note "Varreduras escopadas a $SCAN_ROOT (-R)"

# Detecção de -writable (rápida) feita no foreground para manter a ordem
# da nota de aviso antes de disparar as varreduras.
if find /tmp -maxdepth 0 -writable >/dev/null 2>&1; then WR_TEST=(-writable)
else WR_TEST=(-perm -o+w); note "find sem -writable (BusyBox?): usando apenas world-writable"; fi

# As três varreduras são caras e independentes. Rodam em subshells de
# fundo simultâneos, cada qual com seu próprio `tmo` (timeout), gravando
# em seu cache e registrando o código de saída num arquivo .rc (arrays/
# variáveis não voltam de um subshell de fundo; um arquivo, sim). Os
# avisos de timeout/parcial são emitidos depois do `wait`, em ordem fixa,
# para a saída permanecer determinística apesar do paralelismo.
# pipefail (ativo no topo) garante que o 124 do `tmo` atravesse o pipe
# da varredura de graváveis e chegue ao $? capturado no subshell.
(
    tmo find "$SCAN_ROOT" \
        \( -path "$P_PROC" -o -path "$P_SYS" -o -path "$P_DEV" -o -path "$P_RUN" -o -path "$P_TMP" \
           -o -path "$P_DOCKER" \) -prune -o \
        "${FS_EXCLUDE[@]}" \
        \( -perm -4000 -o -perm -2000 \) -type f -print 2>/dev/null > "$CACHE_SUID"
    echo "$?" > "$CACHE_SUID.rc"
) &
PID_SUID=$!

PID_WRIT=""
if [ "$IS_ROOT" -eq 1 ]; then
    : > "$CACHE_WRIT"; echo 0 > "$CACHE_WRIT.rc"
else
    (
        tmo find "$SCAN_ROOT" \
            \( -path "$P_PROC" -o -path "$P_SYS" -o -path "$P_DEV" -o -path "$P_RUN" \
               -o -path "$P_DOCKER" \) -prune -o \
            "${FS_EXCLUDE[@]}" \
            "${WR_TEST[@]}" -print 2>/dev/null \
            | while IFS= read -r p; do
                if [ -L "$p" ] && [ "$(readlink -f -- "$p")" = /dev/null ]; then continue; fi
                printf '%s\n' "$p"
              done > "$CACHE_WRIT"
        echo "$?" > "$CACHE_WRIT.rc"
    ) &
    PID_WRIT=$!
fi

(
    tmo find "$SCAN_ROOT" \
        \( -path "$P_PROC" -o -path "$P_SYS" -o -path "$P_DEV" -o -path "$P_RUN" \
           -o -path "$P_DOCKER" \) -prune -o \
        "${FS_EXCLUDE[@]}" \
        \( -name "id_rsa" -o -name "id_ed25519" -o -name "id_ecdsa" -o -name "authorized_keys" \) \
        -type f -print 2>/dev/null > "$CACHE_SSH"
    echo "$?" > "$CACHE_SSH.rc"
) &
PID_SSH=$!

# Espera as três (PID_WRIT vazio no caso root simplesmente some).
wait $PID_SUID $PID_WRIT $PID_SSH 2>/dev/null

rc=$(cat "$CACHE_SUID.rc" 2>/dev/null); rc=${rc:-0}
[ "$rc" -eq 124 ] && touch "$CACHE_SUID_PARTIAL"; chk_rc "$rc" "varredura SUID/SGID"
rc=$(cat "$CACHE_WRIT.rc" 2>/dev/null); rc=${rc:-0}
[ "$rc" -eq 124 ] && touch "$CACHE_WRIT_PARTIAL"; chk_rc "$rc" "varredura de graváveis"
rc=$(cat "$CACHE_SSH.rc" 2>/dev/null); rc=${rc:-0}
[ "$rc" -eq 124 ] && touch "$CACHE_SSH_PARTIAL"; chk_rc "$rc" "varredura de chaves SSH"

[ -f "$CACHE_SUID_PARTIAL" ] && note "Cache SUID/SGID PARCIAL (timeout)"
[ -f "$CACHE_WRIT_PARTIAL" ] && note "Cache graváveis PARCIAL (timeout)"
[ -f "$CACHE_SSH_PARTIAL" ]  && note "Cache SSH PARCIAL (timeout)"
info "Cache SUID/SGID: $(wc -l < "$CACHE_SUID" 2>/dev/null) | Writable: $(wc -l < "$CACHE_WRIT" 2>/dev/null) | SSH: $(wc -l < "$CACHE_SSH" 2>/dev/null)"
fi

# ============================================================
# PROPRIEDADES DO SISTEMA E SO
# ============================================================
if [ "$CREDS_ONLY" -eq 0 ]; then
section "PROPRIEDADES DO SISTEMA E SO"
info "Identificação:"
echo "  Hostname:    $(get_hostname)"
DOMAIN2=$(awk '/^domain[[:space:]]/{print $2; exit}' /etc/resolv.conf 2>/dev/null)
if [ -n "$DOMAIN2" ]; then
    echo "  FQDN:        $(get_hostname).$DOMAIN2"
    echo "  Domínio:     $DOMAIN2"
else
    echo "  FQDN:        $(get_hostname) (sem domínio configurado)"
fi
echo "  Kernel:      $(get_kernel_release)"
echo "  Arquitetura: $(awk '/^processor/{c++} END{print c+0 " CPU(s)"}' /proc/cpuinfo 2>/dev/null) $(awk '/^model name/{print $0; exit}' /proc/cpuinfo 2>/dev/null | sed 's/^[^:]*: //')"
echo "  CPU cores:   $(grep -c '^processor' /proc/cpuinfo 2>/dev/null)"
echo "  Byte order:  $(awk '/^flags/{for(i=1;i<=NF;i++) if($i=="lm") print "64-bit (x86_64)"; exit}' /proc/cpuinfo 2>/dev/null || echo 'desconhecida')"
echo "  Uptime:      $(proc_uptime)"
BTIME=$(awk '/^btime/{print $2; exit}' /proc/stat 2>/dev/null)
[ -n "$BTIME" ] && echo "  Boot time:   $(date -d "@$BTIME" 2>/dev/null || echo "$BTIME (epoch)")"
echo "  Timezone:    $(cat /etc/timezone 2>/dev/null || readlink /etc/localtime 2>/dev/null | sed 's|.*/zoneinfo/||' || echo 'desconhecido')"
echo "  Locale:      $(locale 2>/dev/null | grep -E '^LANG=' | head -1 || echo 'LANG não definido')"
echo
info "Distribuição:"
if [ -r /etc/os-release ]; then
    grep -E '^(NAME|VERSION|ID|VERSION_ID|PRETTY_NAME|HOME_URL)=' /etc/os-release 2>/dev/null | sed 's/^/  /'
else note "/etc/os-release não presente"; fi
[ -r /etc/issue ] && echo "  /etc/issue: $(head -1 /etc/issue 2>/dev/null)"
echo
info "Memória e swap:"
awk '/^MemTotal:/{printf "  MemTotal:    %s kB (%.1f GiB)\n", $2, $2/1024/1024}' /proc/meminfo 2>/dev/null
awk '/^MemFree:/{printf "  MemFree:     %s kB\n", $2}' /proc/meminfo 2>/dev/null
awk '/^MemAvailable:/{printf "  MemAvailable:%s kB\n", $2}' /proc/meminfo 2>/dev/null
awk '/^SwapTotal:/{printf "  SwapTotal:   %s kB\n", $2}' /proc/meminfo 2>/dev/null
awk '/^SwapFree:/{printf "  SwapFree:    %s kB\n", $2}' /proc/meminfo 2>/dev/null
echo
info "Init system:"
if [ -d /run/systemd/system ]; then
    echo "  systemd (PID 1: $(tr '\0' ' ' < /proc/1/cmdline 2>/dev/null))"
    echo "  versão: $(cat /run/systemd/version 2>/dev/null | head -1 || echo 'desconhecida')"
elif [ -r /proc/1/cmdline ]; then
    echo "  PID 1: $(tr '\0' ' ' < /proc/1/cmdline 2>/dev/null)"
fi
echo
info "Virtualização:"
V=""
[ -r /sys/hypervisor/type ] && V=$(cat /sys/hypervisor/type 2>/dev/null)
if [ -z "$V" ]; then
    case "$(cat /sys/class/dmi/id/product_name 2>/dev/null)" in
        *VMware*) V="VMware" ;; *VirtualBox*) V="VirtualBox" ;;
        *"KVM"*) V="KVM" ;; *"QEMU"*) V="QEMU" ;;
        *"Xen"*) V="Xen" ;; *"Microsoft"*) V="Hyper-V" ;;
    esac
fi
[ -z "$V" ] && case "$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null)" in
    *QEMU*) V="QEMU" ;; *VMware*) V="VMware" ;;
esac
if [ -n "$V" ]; then echo "  Hipervisor:  $V"
else echo "  Hipervisor:  não detectado (provável bare-metal)"; fi
if [ -f /.dockerenv ]; then echo "  Container:   Docker (/.dockerenv)"
elif [ -r /proc/1/cgroup ] && grep -qE "docker|lxc|kubepods|containerd" /proc/1/cgroup 2>/dev/null; then
    echo "  Container:   $(head -1 /proc/1/cgroup)"
fi
echo
info "MAC (Mandatory Access Control):"
if [ -r /sys/fs/selinux/enforce ]; then
    s=$(cat /sys/fs/selinux/enforce 2>/dev/null)
    [ "$s" = "1" ] && echo "  SELinux:     Enforcing" || echo "  SELinux:     Permissive"
elif [ -r /sys/module/apparmor/parameters/enabled ]; then
    s=$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)
    [ "$s" = "Y" ] && echo "  AppArmor:    habilitado" || echo "  AppArmor:    desabilitado"
else echo "  MAC:         nenhum detectado"; fi
# Perfil específico deste processo (modo "enforce"/"complain"/"unconfined"),
# mais granular do que o estado global acima — um processo "unconfined"
# mesmo com AppArmor globalmente habilitado pode ter via livre de privesc.
if [ -r /proc/self/attr/current ]; then
    s=$(cat /proc/self/attr/current 2>/dev/null)
    echo "  Perfil deste processo (AppArmor): ${s:-desconhecido}"
    case "$s" in
        *unconfined*|"") note "Processo atual sem confinamento AppArmor (unconfined)" ;;
        *complain*) med "Processo atual em modo AppArmor 'complain' (não bloqueia, só loga)" ;;
    esac
fi
echo
info "cgroup:"
if [ -r /proc/self/cgroup ]; then
    echo "  cgroup version: $(head -1 /proc/self/cgroup 2>/dev/null | awk -F: '{print ($1=="" ? "v1" : "v2")}')"
    head -5 /proc/self/cgroup 2>/dev/null | sed 's/^/    /'
fi
echo
fi

# ============================================================
# PRIVILÉGIOS E GRUPOS
# ============================================================
if [ "$CREDS_ONLY" -eq 0 ]; then
section "PRIVILÉGIOS E GRUPOS"
info "Identidade do processo atual:"
echo "  UID real:    $(awk '/^Uid:/{print $2}' /proc/self/status 2>/dev/null)"
echo "  UID efetivo: $(awk '/^Uid:/{print $3}' /proc/self/status 2>/dev/null)"
echo "  UID salvo:   $(awk '/^Uid:/{print $4}' /proc/self/status 2>/dev/null)"
echo "  GID real:    $(awk '/^Gid:/{print $2}' /proc/self/status 2>/dev/null)"
echo "  GID efetivo: $(awk '/^Gid:/{print $3}' /proc/self/status 2>/dev/null)"
echo "  GID salvo:   $(awk '/^Gid:/{print $4}' /proc/self/status 2>/dev/null)"
echo "  Usuário:     $(get_username)"
echo "  Umask:       $(umask 2>/dev/null || echo 'desconhecido')"
echo
info "Capabilities efetivas e permitidas do processo:"
awk '/^Cap(Inh|Prm|Eff|Bnd|Amb):/{print "  " $0}' /proc/self/status 2>/dev/null
CAPEFF_HEX=$(awk '/^CapEff:/{print $2}' /proc/self/status 2>/dev/null)
if [ -n "$CAPEFF_HEX" ] && [ "$CAPEFF_HEX" != "0000000000000000" ]; then
    # strtonum() é extensão GNU/gawk — ausente em mawk e no awk do BusyBox.
    # Nesses casos o awk falha e o `|| echo 0` zera silenciosamente a lista
    # de capabilities (sem alertar que a checagem não pôde ser feita).
    CAPEFF_DEC=$(awk -v h="$CAPEFF_HEX" 'BEGIN{printf "%d\n", strtonum("0x" h)}' 2>/dev/null || echo 0)
    if [ "$CAPEFF_DEC" -ne 0 ] 2>/dev/null; then
        CAP_NAMES=("CAP_CHOWN" "CAP_DAC_OVERRIDE" "CAP_DAC_READ_SEARCH" "CAP_FOWNER" "CAP_FSETID" "CAP_KILL" "CAP_SETGID" "CAP_SETUID" "CAP_SETPCAP" "CAP_LINUX_IMMUTABLE" "CAP_NET_BIND_SERVICE" "CAP_NET_BROADCAST" "CAP_NET_ADMIN" "CAP_NET_RAW" "CAP_IPC_LOCK" "CAP_IPC_OWNER" "CAP_SYS_MODULE" "CAP_SYS_RAWIO" "CAP_SYS_CHROOT" "CAP_SYS_PTRACE" "CAP_SYS_PACCT" "CAP_SYS_ADMIN" "CAP_SYS_BOOT" "CAP_SYS_NICE" "CAP_SYS_RESOURCE" "CAP_SYS_TIME" "CAP_SYS_TTY_CONFIG" "CAP_MKNOD" "CAP_LEASE" "CAP_AUDIT_WRITE" "CAP_AUDIT_CONTROL" "CAP_SETFCAP" "CAP_MAC_OVERRIDE" "CAP_MAC_ADMIN" "CAP_SYSLOG" "CAP_WAKE_ALARM" "CAP_BLOCK_SUSPEND" "CAP_AUDIT_READ" "CAP_PERFMON" "CAP_BPF" "CAP_CHECKPOINT_RESTORE")
        echo "  Capabilities ativas (CapEff):"
        # Se estamos em container, certas capabilities efetivas são vetor
        # direto de fuga para o host — sinaliza como achado, não só lista.
        IN_CONTAINER=0
        { [ -f /.dockerenv ] || { [ -r /proc/1/cgroup ] && grep -qE "docker|lxc|kubepods|containerd" /proc/1/cgroup 2>/dev/null; }; } && IN_CONTAINER=1
        i=0
        for cap in "${CAP_NAMES[@]}"; do
            if (( (CAPEFF_DEC >> i) & 1 )); then
                echo "    - $cap"
                if [ "$IN_CONTAINER" -eq 1 ]; then
                    case "$cap" in
                        CAP_SYS_ADMIN|CAP_SYS_MODULE|CAP_SYS_PTRACE|CAP_SYS_RAWIO|CAP_DAC_READ_SEARCH|CAP_BPF)
                            crit "Container com $cap efetiva — vetor de fuga para o host (verificar GTFOBins/exploit)" ;;
                    esac
                fi
            fi
            i=$((i + 1))
        done
    fi
fi
echo
info "No_new_privs:"
awk '/^NoNewPrivs:/{print "  "$0}' /proc/self/status 2>/dev/null || echo "  não disponível"
echo
info "Seccomp:"
awk '/^Seccomp:/{print "  "$0}' /proc/self/status 2>/dev/null || echo "  não disponível"
echo
info "Grupos do usuário atual:"
echo "  Primário:    $MY_PRI_GRP (GID $(get_gid))"
echo "  Secundários:"
awk -F: -v u="$(get_username)" '$4 ~ "(^|,)"u"(,|$)"{printf "    - %s (GID %s)\n", $1, $3}' /etc/group 2>/dev/null
echo "  Groups (kernel): $(awk '/^Groups:/{$1=""; print}' /proc/self/status 2>/dev/null | head -c 200)"
echo
info "Grupos sensíveis (do usuário atual):"
MY_GROUPS_STR=" $MY_PRI_GRP $MY_EXTRA_GRPS "
for grp in docker lxc disk root shadow; do
    case "$MY_GROUPS_STR" in *" $grp "*) warn "Usuário pertence ao grupo de alto risco: $grp" ;; esac
done
for grp in wheel sudo adm video; do
    case "$MY_GROUPS_STR" in *" $grp "*) med "Usuário pertence ao grupo sensível: $grp" ;; esac
done
echo
info "Membros de grupos de alto risco no sistema:"
for grp in docker lxc disk shadow wheel sudo; do
    line=$(grep "^${grp}:" /etc/group 2>/dev/null)
    [ -n "$line" ] && echo "  $line"
done
echo
info "Privilégios de arquivos sensíveis:"
for f in /etc/passwd /etc/shadow /etc/sudoers /etc/gshadow /etc/group; do
    [ -e "$f" ] || continue
    echo "  $(stat -c '%A %U:%G %n' -- "$f" 2>/dev/null)"
done
echo
info "Sudoers — regras efetivas (sem sudo):"
FOUND_SUDO=0
for f in /etc/sudoers /etc/sudoers.d/*; do
    [ -r "$f" ] || continue
    FOUND_SUDO=1
    echo "  ### $f"
    grep -vE '^\s*(#|$)' "$f" 2>/dev/null | sed 's/^/    /'
done
[ "$FOUND_SUDO" -eq 0 ] && note "sudoers não legível"
echo
info "Análise das regras sudo:"
SUDO_ALL=$(cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null)
if echo "$SUDO_ALL" | grep -qE 'NOPASSWD:[[:space:]]*ALL|\)[[:space:]]*ALL[[:space:]]*$'; then
    crit "sudo: ALL liberado sem senha (equivale a root)"
fi
echo "$SUDO_ALL" | grep -q 'SETENV' && med "sudo: SETENV habilitado"
echo "$SUDO_ALL" | grep -qE '^[[:space:]]*\(.*\*' && med "sudo: wildcard em regra de comando"
echo "$SUDO_ALL" | grep -qE 'env_keep.*(LD_PRELOAD|LD_LIBRARY_PATH|BASH_ENV|PYTHONPATH|PERL5LIB)' \
    && warn "sudo: env_keep preserva variável de injeção"
echo "$SUDO_ALL" | grep -q '!env_reset' && warn "sudo: env_reset desabilitado"
echo "$SUDO_ALL" | grep -E '^[[:space:]]*\(' | grep -oE '/[^ ,]+' | sort -u | while read -r cmd; do
    is_gtfo "$cmd" && warn "sudo permite binário do GTFOBins (escape possível): $cmd"
done
echo
info "Processos com UID 0 (além do init):"
printf '  %-7s %-8s %s\n' "PID" "USER" "CMD"
proc_list | awk '$2=="root"{printf "  %-7s %-8s %s\n", $1, $2, substr($0, index($0,$3))}' | head -30
echo
info "Processos com UID diferente do usuário atual:"
printf '  %-7s %-8s %s\n' "PID" "USER" "CMD"
proc_list | awk -v me="$(get_username)" '$2 != me {printf "  %-7s %-8s %s\n", $1, $2, substr($0, index($0,$3))}' | head -30
echo
fi

# ============================================================
# INTERFACES DE REDE
# ============================================================
if [ "$CREDS_ONLY" -eq 0 ]; then
section "INTERFACES DE REDE"
info "Interfaces (via /proc/net/dev + /sys/class/net):"
proc_netdev
echo
info "Endereços IPv4 (via /proc/net/fib_trie):"
if [ -r /proc/net/fib_trie ]; then
    awk '
        /^\s*\|--\s+[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/ {
            addr=$2; getline; getline
            if ($0 ~ /LOCAL/) print "  IPv4: " addr
        }
    ' /proc/net/fib_trie 2>/dev/null | sort -u
else note "/proc/net/fib_trie não legível"; fi
echo
info "Endereços IPv6 (via /proc/net/if_inet6):"
proc_if_inet6
echo
info "Rotas (via /proc/net/route):"
proc_route
echo
info "Tabela ARP (via /proc/net/arp):"
proc_arp
echo
info "DNS e hosts:"
echo "  /etc/resolv.conf:"
grep -vE '^\s*(#|$)' /etc/resolv.conf 2>/dev/null | sed 's/^/    /' || echo "    (vazio ou ilegível)"
echo "  /etc/hosts:"
grep -vE '^\s*(#|$)' /etc/hosts 2>/dev/null | sed 's/^/    /' || echo "    (vazio ou ilegível)"
echo
info "Portas em escuta (via /proc/net/tcp*):"
proc_listen_with_pid
echo
info "Contagem de interfaces UP vs DOWN:"
up=0; down=0; other=0
for d in /sys/class/net/*; do
    [ -d "$d" ] || continue
    s=$(cat "$d/operstate" 2>/dev/null)
    case "$s" in up) up=$((up + 1)) ;; down) down=$((down + 1)) ;; *) other=$((other + 1)) ;; esac
done
echo "  UP: $up | DOWN: $down | outros: $other"
echo
info "Rotas IPv6 (via /proc/net/ipv6_route):"
if [ -r /proc/net/ipv6_route ]; then
    # strtonum (gawk) de novo aqui; em awk sem suporte a linha inteira falha
    # silenciosamente e a seção sai vazia — ver nota em CAPEFF_DEC acima.
    awk '{
        printf "  dest=%s/%d src=%s/%d gw=%s metric=%s ref=%s use=%s if=%s\n", \
            $1, strtonum("0x" $2), $3, strtonum("0x" $4), $5, $6, $7, $8, $10
    }' /proc/net/ipv6_route 2>/dev/null | head -20
else note "/proc/net/ipv6_route não legível"; fi
echo
fi

# ============================================================
# ESTRUTURA DE DIRETÓRIOS EM ÁRVORE
# ============================================================
if [ "$CREDS_ONLY" -eq 0 ]; then
section "ESTRUTURA DE DIRETÓRIOS (árvore, sem 'tree')"
info "Raiz: $TREE_ROOT | Profundidade: $TREE_DEPTH (use -d N para ajustar, -T DIR para raiz)"
echo
if [ "$TREE_DEPTH" -eq 0 ]; then tree_root "$TREE_ROOT" 1
else tree_root "$TREE_ROOT" "$TREE_DEPTH"; fi
echo
info "Árvore de diretórios interessantes para privesc (profundidade 2):"
for d in /home /root /opt /srv /var/www /tmp /etc; do
    [ -d "$d" ] || continue
    echo "  $d:"
    tree_root "$d" 2 2>/dev/null | tail -n +2 | sed 's/^/    /' | head -40
done
echo
fi

# ============================================================
# CHECKLIST RÁPIDO
# ============================================================
if [ "$CREDS_ONLY" -eq 0 ]; then
section "CHECKLIST RÁPIDO"
info "1) Identidade e grupos:"
echo "uid=$(get_uid) user=$(get_username) gid=$(get_gid) primary_group=$MY_PRI_GRP"
echo "grupos secundários: $MY_EXTRA_GRPS"
echo
info "2) sudo sem senha:"
if haveset sudo; then SUDO_OUT=$(sudo -n -l 2>/dev/null); else SUDO_OUT=""; fi
if [ -z "$SUDO_OUT" ]; then note "sudo sem senha indisponível ou sudoers não legível"
else echo "$SUDO_OUT"; fi
echo
info "3) Binários SUID:"
while read -r f; do [ -u "$f" ] && echo "  $f"; done < "$CACHE_SUID"
echo
info "4) Binários SGID:"
while read -r f; do [ -g "$f" ] && echo "  $f"; done < "$CACHE_SUID"
echo
info "5) Capabilities concedidas a binários (-r /):"
if [ "$SKIP_SLOW" -eq 1 ]; then note "getcap pulado (-s)"
elif haveset getcap; then
    tmo getcap -r / 2>/dev/null > "$CACHE_CAP"
    rc=$?; [ "$rc" -eq 124 ] && touch "$CACHE_CAP_PARTIAL"; chk_rc "$rc" "getcap -r /"
    cat "$CACHE_CAP" 2>/dev/null
elif haveset python3; then
    note "getcap ausente — tentando via python3"
    python3 -c '
import os
for root, dirs, files in os.walk("/"):
    if root.startswith(("/proc","/sys","/dev","/run","/var/lib/docker")):
        dirs[:] = []; continue
    for f in files:
        p = os.path.join(root, f)
        try:
            os.getxattr(p, "security.capability"); print(p)
        except OSError:
            pass
' 2>/dev/null | tmo tee "$CACHE_CAP" >/dev/null
    cat "$CACHE_CAP" 2>/dev/null
else
    note "getcap e python3 ausentes — capabilities NÃO verificadas"
    echo "INCOMPLETO" > "$CACHE_CAP_PARTIAL"
fi
echo
info "6) Cron do sistema:"
cat /etc/crontab 2>/dev/null
ls -la /etc/cron.* 2>/dev/null
echo
info "7) Processos rodando como root (via /proc, sem ps):"
printf '%-7s %-8s %s\n' "PID" "USER" "CMD"
proc_list | awk '$2=="root"{printf "%-7s %-8s %s\n", $1, $2, substr($0, index($0,$3))}'
echo
info "8) Kernel e distro:"
[ -r /proc/version ] && cat /proc/version 2>/dev/null
cat /etc/os-release 2>/dev/null
echo
info "9) Diretórios graváveis por qualquer usuário (cache):"
while read -r d; do [ -d "$d" ] && echo "  $d"; done < "$CACHE_WRIT" | grep -v '^  /proc'
echo
fi

# ============================================================
# REDE (resumo)
# ============================================================
if [ "$QUIET" -eq 0 ] && [ "$CREDS_ONLY" -eq 0 ]; then
section "REDE (resumo)"
info "Interfaces:"; proc_netdev
info "Rotas:"; proc_route
info "ARP:"; proc_arp
info "Conexões ativas:"
for f in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; do
    [ -r "$f" ] || continue
    proto=${f##*/}; proto=${proto^^}
    tail -n +2 "$f" 2>/dev/null | while read -r _ local _ st _ _ _ _ _ inode _; do
        [ "$st" = "0A" ] && continue
        hexip=${local%:*}; hexport=${local#*:}
        printf '%-5s %s:%d state=%s inode=%s\n' "$proto" "$(decode_hex_ip "$hexip")" "$((16#$hexport))" "$st" "$inode"
    done
done
fi

# ============================================================
# PROCESSOS E SERVIÇOS
# ============================================================
section "PROCESSOS E SERVIÇOS"
info "Processos (via /proc, sem ps):"
printf '%-7s %-10s %s\n' "PID" "USER" "CMD"
proc_list | head -50
echo
if [ "$QUIET" -eq 0 ] && [ "$CREDS_ONLY" -eq 0 ]; then
info "Serviços rodando (systemd via /run/systemd/system + /proc):"
if [ -d /run/systemd/system ]; then
    for unit in /etc/systemd/system/*.service /usr/lib/systemd/system/*.service /lib/systemd/system/*.service; do
        [ -e "$unit" ] || continue
        bin=$(grep -m1 "^ExecStart" "$unit" 2>/dev/null | sed 's/^ExecStart *= *//' | awk '{print $1}' | sed 's/^[-@]*//; s/^"//; s/"$//')
        [ -n "$bin" ] || continue
        for p in /proc/[0-9]*; do
            [ -r "$p/cmdline" ] || continue
            c=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)
            case "$c" in *"$bin"*) printf '  RODANDO: %s (pid %s)\n' "$unit" "${p#/proc/}"; break ;; esac
        done
    done
else note "systemd não presente"; fi
echo
info "Serviços (SysV):"; ls -la /etc/init.d/ 2>/dev/null
echo
fi

# ============================================================
# SYSTEMD UNITS MODIFICÁVEIS
# ============================================================
section "SYSTEMD UNITS (privesc)"
is_any_w /etc/systemd/system && crit "/etc/systemd/system GRAVÁVEL — criar unit = execução como root"
info "Units de serviços com arquivo GRAVÁVEL:"
FOUND_UNIT=0
for unit in /etc/systemd/system/*.service /usr/lib/systemd/system/*.service /lib/systemd/system/*.service; do
    [ -e "$unit" ] || continue
    if is_any_w "$unit"; then crit "Unit GRAVÁVEL: $unit — editar ExecStart = root"; FOUND_UNIT=1; fi
done
[ "$FOUND_UNIT" -eq 0 ] && info "Nenhuma unit gravável"
info "Units com ExecStart apontando para binário gravável:"
FOUND_EXEC=0
for unit in /etc/systemd/system/*.service /usr/lib/systemd/system/*.service /lib/systemd/system/*.service; do
    [ -e "$unit" ] || continue
    bin=$(grep -m1 "^ExecStart" "$unit" 2>/dev/null | sed 's/^ExecStart *= *//' | awk '{print $1}' | sed 's/^[-@]*//; s/^"//; s/"$//')
    if [ -n "$bin" ] && [ -e "$bin" ] && is_any_w "$bin"; then
        crit "Unit $unit executa binário GRAVÁVEL: $bin"; FOUND_EXEC=1
    fi
done
[ "$FOUND_EXEC" -eq 0 ] && info "Nenhum ExecStart gravável"
echo

# ============================================================
# TAREFAS AGENDADAS
# ============================================================
section "TAREFAS AGENDADAS"
info "Crontab do usuário atual:"
if haveset crontab; then crontab -l 2>/dev/null || note "Sem crontab para $(get_username)"
else
    [ -r "/var/spool/cron/crontabs/$(get_username)" ] && cat "/var/spool/cron/crontabs/$(get_username)" 2>/dev/null || \
    [ -r "/var/spool/cron/$(get_username)" ] && cat "/var/spool/cron/$(get_username)" 2>/dev/null || \
    note "crontab ausente e spool não legível"
fi
echo
info "Spools de cron de outros usuários:"
for sp in /var/spool/cron/crontabs/* /var/spool/cron/*; do
    [ -f "$sp" ] || continue
    if [ -r "$sp" ] && [ "${sp##*/}" != "$(get_username)" ]; then
        warn "Crontab de outro usuário LEGÍVEL: $sp"
        cred_dump_file "$sp" "Crontab de outro usuário" "ALTO"
    fi
done
[ -d /var/spool/cron/crontabs ] && is_any_w /var/spool/cron/crontabs && \
    warn "/var/spool/cron/crontabs GRAVÁVEL — possível crontab de terceiros"
echo
info "PATH definido em crontabs:"
grep -h "^PATH" /etc/crontab /etc/cron.d/* 2>/dev/null || note "Nenhum PATH custom em crontabs"
echo
info "ANÁLISE: cron de root com alvos/diretórios GRAVÁVEIS:"
for cronline in /etc/crontab /etc/cron.d/*; do
    [ -e "$cronline" ] && [ -r "$cronline" ] || continue
    grep -E "^[0-9*@]" "$cronline" 2>/dev/null | grep -oE "/[A-Za-z0-9_./-]+" | sort -u | while read -r target; do
        if [ -e "$target" ] && is_any_w "$target"; then crit "Cron ($cronline) referencia arquivo GRAVÁVEL: $target"; fi
        d=$(p_dirname "$target")
        if [ -e "$d" ] && is_any_w "$d"; then crit "Cron ($cronline) executa em diretório GRAVÁVEL: $d"; fi
    done
done
for d in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly; do
    [ -d "$d" ] && is_any_w "$d" && crit "Diretório de cron GRAVÁVEL: $d"
done
while read -r f; do case "$f" in /etc/cron*) crit "Script de cron GRAVÁVEL: $f" ;; esac; done < "$CACHE_WRIT"
echo
info "Timers e units de usuário:"
for d in "$HOME/.config/systemd/user" /etc/systemd/user; do
    [ -d "$d" ] || continue
    ls -la "$d"
    is_any_w "$d" && warn "Diretório de units de usuário GRAVÁVEL: $d"
done
echo
info "Tarefas 'at' e anacron:"
for d in /var/spool/cron/atjobs /var/spool/at; do
    [ -d "$d" ] || continue
    ls -la "$d" 2>/dev/null
    is_any_w "$d" && warn "Diretório de jobs 'at' GRAVÁVEL: $d"
    for jf in "$d"/*; do [ -f "$jf" ] && [ -r "$jf" ] && cred_dump_file "$jf" "Job 'at' legível" "MEDIO"; done
done
if [ -r /etc/anacrontab ]; then
    cat /etc/anacrontab
    is_any_w /etc/anacrontab && crit "/etc/anacrontab GRAVÁVEL — persistência como root"
else note "/etc/anacrontab não presente ou não legível"; fi
echo

# ============================================================
# ANÁLISE CRUZADA DE SUID / SGID
# ============================================================
section "ANÁLISE CRUZADA DE SUID / SGID"
if [ -n "$BASELINE_FILE" ]; then
    note "Usando baseline SUID customizado: $BASELINE_FILE"
    BASELINE=$(grep -vE '^\s*(#|$)' "$BASELINE_FILE" 2>/dev/null | tr '\n' ' ')
    BASELINE_GLOBS=""
else
BASELINE="/usr/bin/passwd /usr/bin/chfn /usr/bin/chsh /usr/bin/chage /usr/bin/gpasswd
/usr/bin/newgrp /usr/bin/su /usr/bin/sudo /usr/bin/mount /usr/bin/umount
/usr/bin/pkexec /usr/bin/crontab /usr/bin/ssh-agent /usr/bin/at /usr/bin/staprun
/usr/bin/fusermount /usr/bin/fusermount3 /usr/bin/expiry
/bin/mount /bin/umount /bin/su /usr/sbin/unix_chkpwd /usr/sbin/pam_extrausers_chkpwd
/usr/lib/openssh/ssh-keysign /usr/libexec/polkit-agent-helper-1 /usr/lib/polkit-1/polkit-agent-helper-1
/usr/lib/dbus-1.0/dbus-daemon-launch-helper /usr/lib/snapd/snap-confine
/usr/bin/write /usr/bin/wall"
BASELINE_GLOBS="/usr/lib/*/utempter/utempter"
fi
# Verdadeiro se $1 é um caminho SUID "esperado" de uma instalação padrão
# (passwd, sudo, mount, ...). Usado para destacar só o que foge do comum
# na seção "3) SUID fora do baseline".
is_baseline_suid() {
    local f="$1" g
    echo "$BASELINE" | tr ' ' '\n' | grep -qxF "$f" && return 0
    # shellcheck disable=SC2254 # $g É para casar como glob (não literal);
    # citá-lo quebraria o próprio recurso de BASELINE_GLOBS.
    for g in $BASELINE_GLOBS; do case "$f" in $g) return 0 ;; esac; done
    return 1
}
info "1) SUID/SGID + GRAVÁVEL:"
FOUND=0
while read -r f; do
    if { [ -u "$f" ] || [ -g "$f" ]; } && is_any_w "$f"; then crit "SUID/SGID GRAVÁVEL: $f"; FOUND=1; fi
done < "$CACHE_SUID"
[ "$FOUND" -eq 0 ] && info "Nenhum binário SUID/SGID gravável"
info "2) SUID/SGID em diretório GRAVÁVEL:"
FOUND=0
while read -r f; do
    if { [ -u "$f" ] || [ -g "$f" ]; } && is_any_w "$(p_dirname "$f")"; then warn "SUID/SGID em diretório GRAVÁVEL: $f"; FOUND=1; fi
done < "$CACHE_SUID"
[ "$FOUND" -eq 0 ] && info "Nenhum SUID/SGID em diretório gravável"
info "3) SUID fora do baseline:"
FOUND=0
while read -r f; do
    [ -u "$f" ] || continue
    is_baseline_suid "$f" && continue
    FOUND=1
    if is_gtfo "$f"; then warn "SUID fora do baseline de binário do GTFOBins: $f"
    else med "SUID não-padrão: $f"; fi
done < "$CACHE_SUID"
[ "$FOUND" -eq 0 ] && info "Somente SUIDs padrão encontrados"
echo

# ============================================================
# ARQUIVOS GRAVÁVEIS INTERESSANTES
# ============================================================
section "ARQUIVOS GRAVÁVEIS INTERESSANTES"
info "Configurações em /etc graváveis:"
FOUND=0
while read -r f; do
    case "$f" in
        /etc/passwd|/etc/shadow|/etc/sudoers|/etc/sudoers.d/*|/etc/profile|/etc/profile.d/*|/etc/bash.bashrc|/etc/ld.so.preload)
            crit "Arquivo crítico GRAVÁVEL: $f"; FOUND=1 ;;
        /etc/*) warn "Config em /etc GRAVÁVEL: $f"; FOUND=1 ;;
    esac
done < "$CACHE_WRIT"
[ "$FOUND" -eq 0 ] && info "Nada crítico em /etc gravável"
info "Sudoers:"
for f in /etc/sudoers /etc/sudoers.d/*; do
    [ -e "$f" ] || continue
    is_any_w "$f" && crit "Arquivo sudoers GRAVÁVEL: $f"
    [ -r "$f" ] && grep -q "NOPASSWD" "$f" 2>/dev/null && warn "Regra NOPASSWD em: $f"
    [ -r "$f" ] && cred_dump_file "$f" "Arquivo sudoers" "ALTO"
done
is_any_w /etc/sudoers.d && crit "/etc/sudoers.d GRAVÁVEL — nova regra sudo = root"
echo
info "Arquivos interessantes graváveis:"
while read -r f; do
    case "$f" in
        "$HOME"/*) continue ;;
        *cron*|*profile*|*bashrc*|*motd*|*.service|*.sh|*passwd*|*shadow*)
            [ -e "$f" ] && med "Arquivo interessante gravável: $f" ;;
    esac
done < "$CACHE_WRIT"
echo

# ============================================================
# CAPABILITIES
# ============================================================
section "CAPABILITIES"
if [ "$SKIP_SLOW" -eq 1 ]; then note "Análise de capabilities pulada (-s)"
elif [ -f "$CACHE_CAP_PARTIAL" ]; then
    note "Cache de capabilities PARCIAL"
    if [ -s "$CACHE_CAP" ]; then
        while read -r line; do
            case "$line" in
                *cap_sys_admin*|*cap_sys_module*) crit "Capability crítica: $line" ;;
                *cap_setuid*|*cap_setgid*|*cap_dac_read_search*|*cap_dac_override*|*cap_chown*|*cap_fowner*)
                    warn "Capability perigosa: $line (verificar GTFOBins)" ;;
            esac
        done < "$CACHE_CAP"
    fi
elif [ -s "$CACHE_CAP" ]; then
    while read -r line; do
        case "$line" in
            *cap_sys_admin*|*cap_sys_module*) crit "Capability crítica: $line" ;;
            *cap_setuid*|*cap_setgid*|*cap_dac_read_search*|*cap_dac_override*|*cap_chown*|*cap_fowner*)
                warn "Capability perigosa: $line (verificar GTFOBins)" ;;
        esac
    done < "$CACHE_CAP"
else info "Nenhuma capability concedida a binários"; fi
echo

# ============================================================
# LOADER DINÂMICO
# ============================================================
section "LOADER DINÂMICO"
if [ -f /etc/ld.so.preload ]; then
    warn "/etc/ld.so.preload existe:"; cat /etc/ld.so.preload
    is_any_w /etc/ld.so.preload && crit "/etc/ld.so.preload GRAVÁVEL — hijack imediato"
    cred_dump_file /etc/ld.so.preload "/etc/ld.so.preload" "ALTO"
else info "Sem /etc/ld.so.preload"; fi
echo
info "ld.so.conf.d gravável:"
FOUND=0
while read -r f; do
    case "$f" in /etc/ld.so.conf.d/*|/etc/ld.so.conf) warn "ld.so config gravável: $f"; FOUND=1 ;; esac
done < "$CACHE_WRIT"
[ "$FOUND" -eq 0 ] && info "ld.so.conf.d íntegro"
echo
if [ -n "${LD_LIBRARY_PATH:-}" ]; then med "LD_LIBRARY_PATH: $LD_LIBRARY_PATH"; else info "LD_LIBRARY_PATH: <vazio>"; fi
[ -n "${LD_PRELOAD:-}" ] && med "LD_PRELOAD: $LD_PRELOAD"
echo

# ============================================================
# LOGROTATE
# ============================================================
section "LOGROTATE"
if [ -f /etc/logrotate.conf ]; then
    info "logrotate.conf presente"
    grep -lE "postrotate|prerotate" /etc/logrotate.d/* 2>/dev/null | while read -r lr; do
        [ -e "$lr" ] && is_any_w "$lr" && warn "Config logrotate GRAVÁVEL (vetor logrotten): $lr"
    done
else note "logrotate não instalado"; fi
echo

# ============================================================
# MECANISMOS ADICIONAIS DE PRIVESC
# ============================================================
section "MECANISMOS ADICIONAIS DE PRIVESC"
info "cgroup release_agent:"
FOUND=0
for ra in /sys/fs/cgroup/*/release_agent /sys/fs/cgroup/release_agent; do
    [ -e "$ra" ] || continue
    if [ -w "$ra" ] 2>/dev/null; then
        crit "cgroup release_agent GRAVÁVEL: $ra — possível fuga de container"; FOUND=1
    fi
done
[ "$FOUND" -eq 0 ] && info "Nenhum release_agent de cgroup gravável"
echo
info "Regras do Polkit:"
for pd in /etc/polkit-1/rules.d /usr/share/polkit-1/rules.d; do
    [ -d "$pd" ] || continue
    is_any_w "$pd" && crit "Diretório de regras do Polkit GRAVÁVEL: $pd"
done
echo
info "Políticas do D-Bus:"
[ -d /etc/dbus-1/system.d ] && is_any_w /etc/dbus-1/system.d && \
    warn "/etc/dbus-1/system.d GRAVÁVEL — possível bypass de política D-Bus"
echo
info "PAM:"
[ -d /etc/pam.d ] && is_any_w /etc/pam.d && crit "/etc/pam.d GRAVÁVEL — backdoor de autenticação"
[ -e /etc/security/limits.conf ] && is_any_w /etc/security/limits.conf && med "/etc/security/limits.conf GRAVÁVEL"
echo

# ============================================================
# ARQUIVOS SENSÍVEIS — DUMP COMPLETO
# ============================================================
section "ARQUIVOS SENSÍVEIS — DUMP COMPLETO DE CREDENCIAIS"
if [ "$SAFE_MODE" -eq 1 ]; then
    note "Modo -x (safe) ativo: arquivos sensíveis serão apenas SINALIZADOS pelo caminho, sem expor conteúdo"
fi
info "Limite de bytes por arquivo: $CRED_LIMIT (use -L 0 para sem limite)"

info "Chaves SSH privadas e authorized_keys (CONTEÚDO EXPOSTO):"
if [ -s "$CACHE_SSH" ]; then
    while read -r f; do
        case "$f" in
            */.ssh/id_rsa|*/.ssh/id_ed25519|*/.ssh/id_ecdsa)
                [ -r "$f" ] && cred_dump_file "$f" "Chave SSH privada" "CRITICO" ;;
            */authorized_keys)
                [ -r "$f" ] && cred_dump_file "$f" "authorized_keys" "ALTO" ;;
        esac
    done < "$CACHE_SSH"
else info "Nenhuma chave SSH encontrada no cache"; fi
echo

info "Arquivos de credenciais de ferramentas (CONTEÚDO EXPOSTO):"
CRED_FILES=".aws/credentials .aws/config .kube/config .docker/config.json .git-credentials .netrc
.pgpass .my.cnf .npmrc .pypirc .s3cfg .config/rclone/rclone.conf
.config/gcloud/application_default_credentials.json .config/gh/hosts.yml .azure/accessTokens.json .vault-token
.ssh/config .ssh/known_hosts .terraformrc .config/hub .config/heroku .config/databricks"
for h in /root /home/* "$HOME"; do
    [ -d "$h" ] || continue
    for rel in $CRED_FILES; do
        f="$h/$rel"
        [ -f "$f" ] || continue
        if [ -r "$f" ]; then cred_dump_file "$f" "Credencial de ferramenta" "CRITICO"
        else note "Arquivo de credenciais existe (não legível): $f"; fi
    done
done
echo

info "Históricos de shell e clientes (CONTEÚDO EXPOSTO):"
HIST_FILES=".bash_history .sh_history .zsh_history .mysql_history .psql_history \
.sqlite_history .python_history .node_repl_history .rediscli_history .mongorc.js \
.irb_history .gdb_history .viminfo .lesshst .wget-hsts .cshrc .tcshrc"
for h in /root /home/* "$HOME"; do
    [ -d "$h" ] || continue
    for relh in $HIST_FILES; do
        hf="$h/$relh"
        [ -r "$hf" ] || continue
        cred_dump_file "$hf" "Histórico" "ALTO"
    done
done
echo

info "Chaves GPG e cofres de senha (CONTEÚDO EXPOSTO):"
for h in /root /home/* "$HOME"; do
    [ -d "$h" ] || continue
    if [ -d "$h/.gnupg/private-keys-v1.d" ] && [ -r "$h/.gnupg/private-keys-v1.d" ]; then
        warn "Diretório de chaves GPG privadas LEGÍVEL: $h/.gnupg/private-keys-v1.d"
        for kf in "$h/.gnupg/private-keys-v1.d"/*.key; do
            [ -f "$kf" ] && cred_dump_file "$kf" "Chave GPG privada" "CRITICO"
        done
    fi
    [ -r "$h/.gnupg/secring.gpg" ] && cred_dump_file "$h/.gnupg/secring.gpg" "Chaveiro GPG legado" "CRITICO"
    if [ -d "$h/.password-store" ] && [ -r "$h/.password-store" ]; then
        warn "Cofre pass(1) LEGÍVEL: $h/.password-store"
        find "$h/.password-store" -type f -name '*.gpg' 2>/dev/null | while read -r pf; do
            cred_dump_file "$pf" "Senha do cofre pass" "ALTO"
        done
    fi
done
echo

info "Sessões PHP (CONTEÚDO EXPOSTO):"
for d in /var/lib/php/sessions /var/lib/php5/sessions; do
    [ -d "$d" ] || continue
    cnt=$(find "$d" -maxdepth 1 -name 'sess_*' -type f 2>/dev/null | wc -l)
    if [ "${cnt:-0}" -gt 0 ]; then
        med "Sessões PHP em $d: $cnt arquivo(s)"
        is_any_w "$d" && warn "Diretório de sessões PHP GRAVÁVEL: $d"
        find "$d" -maxdepth 1 -name 'sess_*' -type f 2>/dev/null | while read -r sf; do
            [ -r "$sf" ] && cred_dump_file "$sf" "Sessão PHP" "ALTO"
        done
    fi
done
echo

info "Arquivos de config sensíveis (CONTEÚDO EXPOSTO):"
for f in /etc/shadow /etc/sudoers /etc/shadow- /etc/passwd- /etc/shadow.bak /etc/passwd.bak \
         /etc/security/opasswd /etc/mysql/debian.cnf \
         /root/.ssh/authorized_keys /var/log/auth.log /var/log/secure \
         /etc/apache2/.htpasswd /etc/mysql/my.cnf /etc/vsftpd.conf /etc/samba/smb.conf \
         /etc/openvpn/server.conf /var/lib/mysql/mysql/user.MYD \
         /etc/gshadow /etc/group- /etc/gshadow- \
         /etc/ssh/sshd_config /etc/ssh/ssh_config \
         /etc/redis/redis.conf /etc/redis.conf \
         /etc/mongod.conf /etc/postgresql/*/main/pg_hba.conf \
         /etc/ppp/chap-secrets /etc/ppp/pap-secrets \
         /etc/radiusclient-ng/radiusclient.conf \
         /etc/openldap/ldap.conf /etc/ldap.conf; do
    [ -r "$f" ] || continue
    case "$f" in
        /etc/shadow|/etc/sudoers|/etc/shadow-|/etc/passwd-|/etc/shadow.bak|/etc/passwd.bak|/etc/security/opasswd|/etc/mysql/debian.cnf|/etc/gshadow|/etc/gshadow-)
            cred_dump_file "$f" "Arquivo sensível" "CRITICO" ;;
        *) cred_dump_file "$f" "Arquivo sensível" "ALTO" ;;
    esac
done
for f in /var/backups/passwd.bak /var/backups/shadow.bak /var/backups/group.bak; do
    [ -r "$f" ] && cred_dump_file "$f" "Backup sensível" "CRITICO"
done
echo

info "Credenciais em configs (grep regex — CONTEÚDO EXPOSTO):"
CRED_RE='(password|passwd|api[_-]?key|secret|token|auth)[[:space:]]*[:=]'
if [ "$SKIP_SLOW" -eq 1 ]; then note "Busca de credenciais em configs pulada (-s)"
else
    SEARCH_DIRS=$(build_dir_list /etc /var/www /opt /srv /home /root /usr/local/etc /usr/local/app)
    cred_search() {
        local dirs="$LINUM_DIRS" re="$LINUM_RE" excl=()
        [ -n "${LINUM_EXCL:-}" ] && eval "excl=( $LINUM_EXCL )"
        # shellcheck disable=SC2086
        find $dirs "${excl[@]}" -maxdepth 5 -type f -size -2048k -print 2>/dev/null \
        | while IFS= read -r cf; do grep -IniE "$re" "$cf" 2>/dev/null; done
    }
    export -f cred_search
    # Variáveis passadas via ambiente (não interpoladas na string do -c),
    # evitando que aspas simples em valores dinâmicos quebrem a citação.
    tmo env LINUM_DIRS="$SEARCH_DIRS" LINUM_RE="$CRED_RE" LINUM_EXCL="$FS_EXCLUDE_STR" \
        bash -c 'cred_search' \
        | grep -vE "\.md5|\.so|\.pyc|password_hash|pam_password|password_required|password requisite|password sufficient" \
        > "$TMPDIR_LINUM/cred_grep.txt"
    if [ -s "$TMPDIR_LINUM/cred_grep.txt" ]; then
        wc -l < "$TMPDIR_LINUM/cred_grep.txt" | xargs -I{} echo "    {} linha(s) encontrada(s)"
        if [ "$SAFE_MODE" -eq 1 ]; then
            note "Modo -x (safe): mostrando só os ARQUIVOS, não o conteúdo/valor das credenciais"
            cut -d: -f1 "$TMPDIR_LINUM/cred_grep.txt" | sort -u | sed 's/^/    /'
        elif cred_dump_cap_ok; then
            head -200 "$TMPDIR_LINUM/cred_grep.txt" | sed 's/^/    /'
            {
                echo "================================================================"
                echo "CREDENCIAIS EM CONFIGS (grep regex)"
                echo "---------------------------------------------------------------"
                head -5000 "$TMPDIR_LINUM/cred_grep.txt"; echo
            } >> "$CRED_DUMP_FILE" 2>/dev/null
        fi
        warn "Credenciais em configs encontradas"
    else info "Nenhuma credencial em configs encontrada"; fi
fi
echo

info "Arquivos sensíveis por nome (CONTEÚDO EXPOSTO):"
if [ "$SKIP_SLOW" -eq 1 ]; then note "Busca por nome pulada (-s)"
else
    SENS_DIRS=$(build_dir_list /etc /var/www /opt /srv /home /root /var/backups /backup /tmp /usr/local)
    find_sensitive_names() {
        local dirs="$LINUM_DIRS" excl=()
        [ -n "${LINUM_EXCL:-}" ] && eval "excl=( $LINUM_EXCL )"
        find $dirs "${excl[@]}" -maxdepth 5 -type f \
            \( -iname 'wp-config.php' -o -iname 'settings.php' -o -iname '.env' \
               -o -iname 'appsettings*.json' -o -iname 'docker-compose*.yml' \
               -o -iname 'docker-compose*.yaml' -o -iname '*.tfstate' \
               -o -iname '*.sql' -o -iname '*.sql.gz' \
               -o -iname 'config.php' -o -iname 'configuration.php' \
               -o -iname 'local.settings.json' -o -iname 'secrets.yml' \
               -o -iname 'secrets.yaml' -o -iname 'credentials.json' \
               -o -iname '*.pem' -o -iname '*.p12' -o -iname '*.pfx' \
               -o -iname '*.jks' -o -iname '*.keystore' \
               -o -iname 'id_rsa' -o -iname 'id_ed25519' -o -iname 'id_ecdsa' \
               -o -iname '*.kdbx' -o -iname '*.psafe3' \) \
            2>/dev/null
    }
    export -f find_sensitive_names
    tmo env LINUM_DIRS="$SENS_DIRS" LINUM_EXCL="$FS_EXCLUDE_STR" \
        bash -c 'find_sensitive_names' | head -200 | while read -r ff; do
        if [ -r "$ff" ]; then cred_dump_file "$ff" "Arquivo sensível por nome" "ALTO"
        else note "Arquivo potencialmente sensível existe (não legível): $ff"; fi
    done
fi
echo

info "Credenciais de montagem CIFS/NFS em /etc/fstab (CONTEÚDO EXPOSTO):"
if [ -r /etc/fstab ]; then
    grep -nE 'credentials=|password=' /etc/fstab 2>/dev/null | sed 's/^/    /'
    grep -oE 'credentials=[^, ]+' /etc/fstab 2>/dev/null | sed 's/^credentials=//' | sort -u | while read -r credf; do
        [ -r "$credf" ] && cred_dump_file "$credf" "Credencial de montagem" "CRITICO"
    done
else note "/etc/fstab não legível"; fi
echo

info "Credenciais de rede WiFi (CONTEÚDO EXPOSTO):"
if [ -d /etc/NetworkManager/system-connections ]; then
    for nc in /etc/NetworkManager/system-connections/*; do
        [ -e "$nc" ] || continue
        [ -r "$nc" ] && cred_dump_file "$nc" "Conexão NetworkManager" "CRITICO"
    done
fi
for wc in /etc/wpa_supplicant/wpa_supplicant.conf /etc/wpa_supplicant.conf; do
    [ -r "$wc" ] && cred_dump_file "$wc" "wpa_supplicant.conf" "CRITICO"
done
echo

info "Variáveis de ambiente de outros processos (CONTEÚDO EXPOSTO):"
if [ "$SKIP_SLOW" -eq 1 ]; then note "Varredura de /proc/*/environ pulada (-s)"
else
    my_uid=$(get_uid); n=0; found_env=0
    for ef in /proc/[0-9]*/environ; do
        n=$((n + 1)); [ "$n" -gt 2000 ] && { note "Mais de 2000 processos — interrompido"; break; }
        [ -r "$ef" ] || continue
        epid=${ef#/proc/}; epid=${epid%/environ}
        eowner=$(stat -c '%u' "/proc/$epid" 2>/dev/null); [ -z "$eowner" ] && continue
        if [ "$IS_ROOT" -eq 1 ]; then [ "$eowner" = "0" ] && continue
        else [ "$eowner" = "$my_uid" ] && continue; fi
        cred_dump_environ "$epid"; found_env=1
    done
    [ "$found_env" -eq 0 ] && info "Nenhum /proc/*/environ de outro usuário legível"
fi
echo

info "Perfis de login e motd:"
ls -la /etc/profile.d/ 2>/dev/null
is_any_w /etc/profile.d && crit "/etc/profile.d GRAVÁVEL"
if [ -d /etc/update-motd.d ]; then
    ls -la /etc/update-motd.d/
    is_any_w /etc/update-motd.d && warn "/etc/update-motd.d GRAVÁVEL"
fi
for pf in /etc/profile.d/*.sh /etc/update-motd.d/*; do
    [ -f "$pf" ] && [ -r "$pf" ] && cred_dump_file "$pf" "Script de perfil/motd" "MEDIO"
done
echo

# ============================================================
# AMBIENTE
# ============================================================
section "AMBIENTE"
info "PATH atual:"; echo "$PATH" | tr ':' '\n'
info "Diretórios do PATH graváveis:"
echo "$PATH" | tr ':' '\n' | while read -r p; do
    [ -n "$p" ] && [ -e "$p" ] && is_any_w "$p" && warn "Diretório do PATH GRAVÁVEL: $p"
done
echo
info "Variáveis de ambiente do processo atual:"
proc_environ "$$" 2>/dev/null || env 2>/dev/null | grep -viE "^LS_COLORS|^_=" | sed 's/^/    /'
echo
info "Container?"
if [ -f /.dockerenv ]; then warn "Docker container confirmado"
elif [ -r /proc/1/cgroup ] && grep -qE "docker|lxc|kubepods|containerd" /proc/1/cgroup 2>/dev/null; then
    warn "cgroup indica container: $(head -1 /proc/1/cgroup)"
else info "Sem indícios de container"; fi
echo
info "Docker socket:"
if [ -S /var/run/docker.sock ]; then
    ls -la /var/run/docker.sock
    is_any_w /var/run/docker.sock && crit "docker.sock GRAVÁVEL — escalada trivial"
    [ -r /var/run/docker.sock ] && warn "docker.sock LEGÍVEL"
else info "Sem docker.sock"; fi
echo
info "Token Kubernetes:"
K8S_TOKEN=/var/run/secrets/kubernetes.io/serviceaccount/token
if [ -r "$K8S_TOKEN" ]; then
    warn "Service account token LEGÍVEL: $K8S_TOKEN"
    cred_dump_file "$K8S_TOKEN" "Token de service account Kubernetes" "CRITICO"
    [ -r /var/run/secrets/kubernetes.io/serviceaccount/ca.crt ] && \
        cred_dump_file /var/run/secrets/kubernetes.io/serviceaccount/ca.crt "CA cert" "MEDIO"
    [ -r /var/run/secrets/kubernetes.io/serviceaccount/namespace ] && \
        cred_dump_file /var/run/secrets/kubernetes.io/serviceaccount/namespace "Namespace" "MEDIO"
elif [ -e "$K8S_TOKEN" ]; then note "Token existe (não legível)"
else info "Sem token Kubernetes"; fi
echo
info "/dev/shm:"
if [ -d /dev/shm ]; then
    cnt=$(find /dev/shm -maxdepth 1 -type f 2>/dev/null | wc -l)
    if [ "${cnt:-0}" -gt 0 ]; then
        med "/dev/shm contém $cnt arquivo(s)"
        find /dev/shm -maxdepth 1 -type f -perm -o+w 2>/dev/null | while read -r shf; do
            warn "Arquivo world-writable em /dev/shm: $shf"
        done
        find /dev/shm -maxdepth 1 -type f -readable 2>/dev/null | while read -r shf; do
            cred_dump_file "$shf" "Arquivo em /dev/shm" "MEDIO"
        done
    else info "/dev/shm vazio"; fi
else note "/dev/shm não presente"; fi
echo

# ============================================================
# SOFTWARE E CVEs
# ============================================================
section "SOFTWARE E VULNERABILIDADES"
info "Ferramentas disponíveis:"
for tool in gcc g++ python python3 perl ruby php nc ncat socat wget curl git nmap \
            dig tcpdump gdb strace ltrace openssl tmux screen base64 tar; do
    haveset "$tool" && echo "  $tool: $(command -v "$tool")"
done
echo
if [ "$VERBOSE" -eq 1 ]; then
    info "Integridade (size/mtime) de binários críticos — compare manualmente com o esperado da distro:"
    for b in /bin/su /usr/bin/su /usr/bin/sudo /bin/login /usr/bin/login \
             /usr/sbin/sshd /usr/bin/passwd /usr/bin/ssh /bin/bash /usr/bin/bash; do
        [ -e "$b" ] || continue
        stat -c '  %n  size=%s  mtime=%y  %A %U:%G' -- "$b" 2>/dev/null
    done
    echo
fi
info "Versões críticas:"
KFULL=$(get_kernel_release | sed 's/[-+].*//')
echo "  Kernel: $(get_kernel_release)"
SUDO_VER=""
if haveset sudo; then SUDO_VER=$(sudo -V 2>/dev/null | sed -n 's/^Sudo version \([0-9][0-9.p]*\).*/\1/p' | head -1); fi
if [ -z "$SUDO_VER" ] && [ -r /var/lib/dpkg/status ]; then
    SUDO_VER=$(awk '/^Package: sudo$/,/^$/' /var/lib/dpkg/status 2>/dev/null | sed -n 's/^Version: \([0-9][0-9.p]*\).*/\1/p' | head -1)
fi
if [ -z "$SUDO_VER" ]; then note "sudo versão não identificada"
else
    echo "  sudo $SUDO_VER"
    if { ver_ge "$SUDO_VER" "1.8.2" && ver_lt "$SUDO_VER" "1.8.31p2"; } || \
       { ver_ge "$SUDO_VER" "1.9.0" && ver_lt "$SUDO_VER" "1.9.5p2"; }; then
        crit "sudo $SUDO_VER — possivelmente vulnerável ao Baron Samedit (CVE-2021-3156)"
    fi
    if ver_ge "$SUDO_VER" "1.8.0" && ver_lt "$SUDO_VER" "1.9.12p2"; then
        warn "sudo $SUDO_VER — possivelmente vulnerável ao sudoedit (CVE-2023-22809)"
    fi
fi
if [ -x /usr/bin/pkexec ]; then
    PK_VER=""
    if [ -r /var/lib/dpkg/status ]; then
        for pkg in policykit-1 polkitd polkit; do
            v=$(awk -v p="Package: $pkg" '$0==p{f=1} f&&/^Version:/{print $2; exit}' /var/lib/dpkg/status 2>/dev/null)
            [ -n "$v" ] && { PK_VER="$v"; break; }
        done
    fi
    PK_VER=$(echo "$PK_VER" | sed 's/^[0-9]*://; s/[-+~].*//')
    if [ -z "$PK_VER" ]; then note "pkexec presente, versão do polkit não identificada"
    elif ver_lt "$PK_VER" "0.120"; then warn "polkit $PK_VER (< 0.120) — CVE-2021-4034 (PwnKit)"
    else info "polkit $PK_VER (>= 0.120) — fora do range do PwnKit"; fi
fi
echo
info "Dirty Cow (CVE-2016-5195):"
if ver_lt "$KFULL" "2.6.22"; then info "Kernel $KFULL anterior a 2.6.22 — fora do range"
elif ver_lt "$KFULL" "4.8.3"; then warn "Kernel $KFULL no range do Dirty Cow"
else info "Kernel $KFULL fora do range"; fi
echo
info "Dirty Pipe (CVE-2022-0847):"
if ver_lt "$KFULL" "5.8"; then info "Kernel $KFULL anterior a 5.8 — fora do range"
elif ver_lt "$KFULL" "5.16.11"; then warn "Kernel $KFULL no range potencial do Dirty Pipe"
else info "Kernel $KFULL fora do range"; fi
echo
info "OverlayFS Ubuntu:"
if grep -qi '^ID=ubuntu' /etc/os-release 2>/dev/null; then
    if grep -qw overlay /proc/filesystems 2>/dev/null; then
        note "Ubuntu com OverlayFS — verificar manualmente CVE-2021-3493/2023-2640/2023-32629"
    else info "Ubuntu, sem OverlayFS carregado"; fi
else info "Não é Ubuntu"; fi
echo

info "Looney Tunables (CVE-2023-4911 — glibc ld.so GLIBC_TUNABLES):"
GLIBC_VER=""
LDSO=""
for cand in /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /lib64/ld-linux-x86-64.so.2 \
            /lib/ld-linux.so.2 /usr/lib/ld-linux.so.2; do
    [ -x "$cand" ] && { LDSO="$cand"; break; }
done
if [ -n "$LDSO" ]; then
    # Saída típica: "ld.so (Ubuntu GLIBC 2.39-...) stable release version 2.39."
    GLIBC_VER=$("$LDSO" --version 2>/dev/null | sed -n '1s/.*version \([0-9][0-9.]*\)\..*/\1/p')
fi
if [ -z "$GLIBC_VER" ] && [ -r /var/lib/dpkg/status ]; then
    GLIBC_VER=$(awk '/^Package: libc6$/,/^$/' /var/lib/dpkg/status 2>/dev/null | sed -n 's/^Version: \([0-9][0-9.]*\).*/\1/p' | head -1)
fi
if [ -z "$GLIBC_VER" ]; then
    note "Versão da glibc não identificada — checar manualmente (CVE-2023-4911, distros com glibc 2.34–2.38)"
elif ver_ge "$GLIBC_VER" "2.34" && ver_lt "$GLIBC_VER" "2.39"; then
    if [ -n "$LDSO" ] && [ -u "$LDSO" ]; then
        crit "glibc $GLIBC_VER (2.34–2.38) com $LDSO SUID — Looney Tunables (CVE-2023-4911) provavelmente explorável"
    else
        warn "glibc $GLIBC_VER no range do Looney Tunables (CVE-2023-4911) — verificar binários SUID que usam GLIBC_TUNABLES"
    fi
else
    info "glibc $GLIBC_VER fora do range conhecido do Looney Tunables"
fi
echo

# ============================================================
# MÓDULOS DE KERNEL (possível rootkit/LKM)
# ============================================================
section "MÓDULOS DE KERNEL CARREGADOS"
if [ -r /proc/modules ]; then
    MOD_COUNT=$(wc -l < /proc/modules 2>/dev/null)
    info "Total de módulos carregados: ${MOD_COUNT:-0}"
    # Todo módulo em /proc/modules deveria ter uma entrada correspondente
    # em /sys/module/<nome>. A ausência não é prova definitiva de rootkit
    # (pode ser timing, built-in, etc.), mas é um forte indício de módulo
    # escondido/injetado manualmente e vale investigação manual.
    HIDDEN_MOD=0
    while read -r modname rest; do
        [ -n "$modname" ] || continue
        if [ ! -d "/sys/module/$modname" ]; then
            warn "Módulo em /proc/modules sem entrada em /sys/module: $modname (possível LKM oculto/rootkit)"
            HIDDEN_MOD=1
        fi
    done < /proc/modules
    [ "$HIDDEN_MOD" -eq 0 ] && info "Nenhuma discrepância /proc/modules vs /sys/module"
    if [ "$VERBOSE" -eq 1 ]; then
        info "Lista completa de módulos:"
        sed 's/^/  /' /proc/modules
    fi
else
    note "/proc/modules não legível — kernel sem suporte a módulos ou acesso restrito"
fi
echo

# ============================================================
# MONTAGENS PRIVILEGIADAS (/proc/self/mountinfo)
# ============================================================
section "MONTAGENS SENSÍVEIS"
if [ -r /proc/self/mountinfo ]; then
    info "Montagens graváveis que expõem recursos sensíveis do host:"
    FOUND_MNT=0
    while read -r mline; do
        mp=$(echo "$mline" | awk '{print $5}')
        opts=$(echo "$mline" | awk -F' - ' '{print $1}' | awk '{print $NF}')
        case "$mp" in
            /|/proc|/sys|/dev|/run|/tmp|/var/lib/docker*) continue ;;
        esac
        case "$opts" in *rw*)
            case "$mp" in
                /var/run/docker.sock|*docker.sock)
                    crit "docker.sock montado em $mp (rw) — fuga de container quase certa" ; FOUND_MNT=1 ;;
                /host|/hostfs|/rootfs|/mnt/host*)
                    crit "Filesystem do HOST montado (rw) em $mp — fuga de container trivial" ; FOUND_MNT=1 ;;
                /var/run/secrets/kubernetes.io*) : ;; # já tratado na seção AMBIENTE
                *) : ;;
            esac
        ;; esac
    done < /proc/self/mountinfo
    [ "$FOUND_MNT" -eq 0 ] && info "Nenhuma montagem sensível óbvia encontrada (revisão automática é heurística, não substitui leitura manual de /proc/self/mountinfo)"
else
    note "/proc/self/mountinfo não legível"
fi
echo

# ============================================================
# LOGS
# ============================================================
if [ "$QUIET" -eq 0 ] && [ "$CREDS_ONLY" -eq 0 ]; then
section "LOGS"
info "Sessões ativas (via /proc/*/loginuid):"
proc_sessions
echo
info "Autenticação (últimas linhas):"
tail -30 /var/log/auth.log 2>/dev/null || tail -30 /var/log/secure 2>/dev/null || note "Sem acesso a logs de auth"
echo
if [ "$VERBOSE" -eq 1 ]; then
    info "Kernel log:"
    if [ -r /dev/kmsg ]; then head -30 /dev/kmsg 2>/dev/null || note "/dev/kmsg não legível"
    elif haveset dmesg; then dmesg 2>/dev/null | tail -30
    else note "Sem /dev/kmsg legível nem dmesg"; fi
    echo
fi
fi

# ============================================================
# CORRELAÇÃO
# ============================================================
section "CORRELAÇÃO: CADEIAS DE ATAQUE PROVÁVEIS"
CHAIN_FOUND=0
if grep -q "pertence ao grupo de alto risco: docker" "$SUMMARY_FILE" 2>/dev/null && haveset docker; then
    warn "CADEIA: grupo 'docker' + binário docker -> root no host"; CHAIN_FOUND=1
fi
if grep -q "pertence ao grupo de alto risco: lxc" "$SUMMARY_FILE" 2>/dev/null && haveset lxc-create; then
    warn "CADEIA: grupo 'lxc' + lxc-create -> container LXC privilegiado"; CHAIN_FOUND=1
fi
if grep -qE "ld\.so\.preload GRAVÁVEL|LD_PRELOAD definido" "$SUMMARY_FILE" 2>/dev/null && [ -s "$CACHE_SUID" ]; then
    warn "CADEIA: LD_PRELOAD/ld.so.preload + SUID -> código como dono do SUID"; CHAIN_FOUND=1
fi
if grep -qE "docker\.sock (GRAVÁVEL|LEGÍVEL)" "$SUMMARY_FILE" 2>/dev/null; then
    warn "CADEIA: docker.sock -> container privilegiado = root"; CHAIN_FOUND=1
fi
if grep -qE "systemd/system GRAVÁVEL|Unit .* executa binário GRAVÁVEL|Unit GRAVÁVEL" "$SUMMARY_FILE" 2>/dev/null; then
    warn "CADEIA: unit/ExecStart gravável -> código como root"; CHAIN_FOUND=1
fi
if grep -qE "sudoers.* GRAVÁVEL|sudoers\.d GRAVÁVEL" "$SUMMARY_FILE" 2>/dev/null; then
    warn "CADEIA: sudoers gravável -> 'ALL ALL=(ALL) NOPASSWD: ALL' = root"; CHAIN_FOUND=1
fi
if grep -qE "cron.* GRAVÁVEL|crontabs GRAVÁVEL" "$SUMMARY_FILE" 2>/dev/null; then
    warn "CADEIA: cron gravável -> job como dono do cron"; CHAIN_FOUND=1
fi
if awk '/^CapEff:/{print $2}' /proc/self/status 2>/dev/null | grep -qE '[1-9a-fA-F]'; then
    warn "CADEIA: processo atual tem capabilities efetivas (CapEff != 0) — verificar privesc direto"
    CHAIN_FOUND=1
fi
[ "$CHAIN_FOUND" -eq 0 ] && info "Nenhuma combinação conhecida detectada"
echo

# ============================================================
# DUMP CONSOLIDADO DE CREDENCIAIS
# ============================================================
section "CREDENCIAIS EXPOSTAS — DUMP CONSOLIDADO"
if [ -s "$CRED_DUMP_FILE" ]; then
    info "Arquivo consolidado: $CRED_DUMP_FILE ($(wc -c < "$CRED_DUMP_FILE" 2>/dev/null) bytes, $(wc -l < "$CRED_DUMP_FILE" 2>/dev/null) linhas)"
    {
        echo "================================================================"
        echo "Dump gerado por: $(whoami_full)"
        echo "Timestamp:       $TS"
        echo "================================================================"
        echo
        cat "$CRED_DUMP_FILE"
    } > "$CRED_DUMP_FILE.hdr" 2>/dev/null && mv "$CRED_DUMP_FILE.hdr" "$CRED_DUMP_FILE" 2>/dev/null
    grep '^RÓTULO:' "$CRED_DUMP_FILE" 2>/dev/null | sort | uniq -c | sort -rn | sed 's/^/    /'
    echo
    if [ -n "$OUTFILE" ]; then
        CRED_OUT=$(swap_ext "$OUTFILE" "creds.txt")
        ( umask 077 && cp "$CRED_DUMP_FILE" "$CRED_OUT" ) 2>/dev/null
        chmod 600 "$CRED_OUT" 2>/dev/null
        [ -f "$CRED_OUT" ] && info "Dump consolidado salvo em: $CRED_OUT (permissão 600)"
    elif [ -t 1 ] && [ "$QUIET" -eq 0 ]; then
        CRED_OUT="$BASENAME.creds.txt"
        ( umask 077 && cp "$CRED_DUMP_FILE" "$CRED_OUT" ) 2>/dev/null
        chmod 600 "$CRED_OUT" 2>/dev/null
        [ -f "$CRED_OUT" ] && info "Dump consolidado salvo em: $CRED_OUT (permissão 600)"
    fi
else
    info "Nenhuma credencial foi exposta"
fi

# ============================================================
# SUMÁRIO DE ACHADOS
# ============================================================
section "SUMÁRIO DE ACHADOS (priorizado)"
echo "  $(whoami_full)"
echo
if [ -s "$SUMMARY_FILE" ]; then
    sorted_findings | while IFS='|' read -r sev msg; do
        case "$sev" in
            CRITICO) echo -e "${C_RED}[CRÍTICO] $msg${C_END}" ;;
            ALTO)    echo -e "${C_YELLOW}[ALTO]    $msg${C_END}" ;;
            MEDIO)   echo "[MÉDIO]    $msg" ;;
        esac
    done
    echo
    C_N=$(grep -c '^CRITICO|' "$SUMMARY_FILE" 2>/dev/null); C_N=${C_N:-0}
    A_N=$(grep -c '^ALTO|'    "$SUMMARY_FILE" 2>/dev/null); A_N=${A_N:-0}
    M_N=$(grep -c '^MEDIO|'   "$SUMMARY_FILE" 2>/dev/null); M_N=${M_N:-0}
    info "Totais — crítico: $C_N | alto: $A_N | médio: $M_N"
else
    info "Nenhum achado automático"
fi
echo

# ---------- DIFF COM EXECUÇÃO ANTERIOR (-D) ----------
# Compara os achados atuais com os de um JSON gerado antes (com -j) e
# lista só o que é NOVO. Extrai o texto de cada achado do JSON anterior
# sem parser de JSON de verdade (grep do campo "achado"), suficiente para
# os achados de uma linha que o script gera.
if [ -n "$DIFF_FILE" ]; then
    section "DIFF COM BASELINE ($DIFF_FILE)"
    PREV_FINDINGS="$TMPDIR_LINUM/prev_findings.txt"
    CUR_FINDINGS="$TMPDIR_LINUM/cur_findings.txt"
    grep -oE '"achado"[[:space:]]*:[[:space:]]*"([^"\\]|\\.)*"' "$DIFF_FILE" 2>/dev/null \
        | sed 's/^"achado"[[:space:]]*:[[:space:]]*"//; s/"$//' \
        | sed 's/\\"/"/g; s/\\\\/\\/g' | sort -u > "$PREV_FINDINGS"
    sorted_findings | cut -d'|' -f2- | sort -u > "$CUR_FINDINGS"
    if [ ! -s "$PREV_FINDINGS" ]; then
        note "Nenhum achado extraível do JSON anterior ($DIFF_FILE) — ele foi gerado com -j?"
    fi
    # Usa echo colorido direto (não crit/info) para NÃO regravar no
    # SUMMARY_FILE — senão o JSON gerado depois recontaria estes itens.
    NEW_N=0
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        if ! grep -qxF "$line" "$PREV_FINDINGS" 2>/dev/null; then
            echo -e "${C_RED}[NOVO]      $line${C_END}"
            NEW_N=$((NEW_N + 1))
        fi
    done < "$CUR_FINDINGS"
    GONE_N=0
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        if ! grep -qxF "$line" "$CUR_FINDINGS" 2>/dev/null; then
            echo -e "${C_GREEN}[SUMIU]     $line${C_END}"
            GONE_N=$((GONE_N + 1))
        fi
    done < "$PREV_FINDINGS"
    echo -e "${C_BLUE}Diff — novos: $NEW_N | sumiram: $GONE_N${C_END}"
    echo
fi

if [ "$JSON" -eq 1 ]; then
    if [ -n "$OUTFILE" ]; then JSONFILE=$(swap_ext "$OUTFILE" json); else JSONFILE="$BASENAME.json"; fi
    ID_USER=$(get_username | json_esc)
    ID_HOST=$(get_hostname | json_esc)
    ID_UID=$(get_uid)
    ID_GID=$(get_gid)
    ( umask 077
      {
        printf '{\n'
        printf '  "identidade": {\n'
        printf '    "usuario": "%s",\n' "$ID_USER"
        printf '    "hostname": "%s",\n' "$ID_HOST"
        printf '    "uid": %s,\n' "$ID_UID"
        printf '    "gid": %s\n' "$ID_GID"
        printf '  },\n'
        printf '  "achados": [\n'
      } > "$JSONFILE"
      sorted_findings | while IFS='|' read -r sev msg; do
          cat=$(finding_category "$msg")
          printf '%s\t%s\t%s\n' "$sev" "$cat" "$msg"
      done | awk -F'\t' '
          BEGIN { n = 0 }
          {
              msg = $3
              gsub(/\\/, "\\\\", msg); gsub(/"/, "\\\"", msg)
              gsub(/\t/, "\\t", msg); gsub(/\r/, "\\r", msg); gsub(/\n/, "\\n", msg)
              if (n++) printf ",\n"
              printf "    {\"severidade\": \"%s\", \"categoria\": \"%s\", \"achado\": \"%s\"}", $1, $2, msg
          }
          END { print "" }' >> "$JSONFILE"
      {
        printf '  ]\n'
        printf '}\n'
      } >> "$JSONFILE"
    )
    chmod 600 "$JSONFILE" 2>/dev/null
    info "JSON com achados: $JSONFILE (permissão 600)"
fi

# ---------- RELATÓRIO HTML (-H) ----------
# Gera um HTML autossuficiente (sem CSS/JS externo) com os achados em
# tabela, coloridos por severidade e com filtro por categoria. Escapa
# &, <, > e aspas de cada texto antes de injetar, para o achado não poder
# quebrar/injetar markup no relatório.
if [ "$HTML_OUT" -eq 1 ]; then
    if [ -n "$OUTFILE" ]; then HTMLFILE=$(swap_ext "$OUTFILE" html); else HTMLFILE="$BASENAME.html"; fi
    html_esc() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'; }
    HC_N=$(grep -c '^CRITICO|' "$SUMMARY_FILE" 2>/dev/null); HC_N=${HC_N:-0}
    HA_N=$(grep -c '^ALTO|'    "$SUMMARY_FILE" 2>/dev/null); HA_N=${HA_N:-0}
    HM_N=$(grep -c '^MEDIO|'   "$SUMMARY_FILE" 2>/dev/null); HM_N=${HM_N:-0}
    ( umask 077
      {
        cat <<'HTMLHEAD'
<!DOCTYPE html>
<html lang="pt-br"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>linum.sh — Relatório</title>
<style>
  body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:0;background:#0d1117;color:#e6edf3}
  header{padding:1.2rem 1.5rem;background:#161b22;border-bottom:1px solid #30363d}
  h1{margin:0;font-size:1.3rem} .meta{color:#8b949e;font-size:.85rem;margin-top:.3rem}
  .wrap{padding:1.5rem;max-width:1100px;margin:0 auto}
  .tiles{display:flex;gap:1rem;flex-wrap:wrap;margin-bottom:1.2rem}
  .tile{flex:1;min-width:150px;padding:1rem;border-radius:8px;border:1px solid #30363d;background:#161b22}
  .tile .n{font-size:2rem;font-weight:700} .crit .n{color:#ff7b72}.alto .n{color:#d29922}.medio .n{color:#58a6ff}
  table{width:100%;border-collapse:collapse;font-size:.9rem}
  th,td{text-align:left;padding:.55rem .7rem;border-bottom:1px solid #30363d;vertical-align:top}
  th{color:#8b949e;font-weight:600;position:sticky;top:0;background:#161b22}
  tr.CRITICO td:first-child{color:#ff7b72;font-weight:700}
  tr.ALTO td:first-child{color:#d29922;font-weight:700}
  tr.MEDIO td:first-child{color:#58a6ff;font-weight:700}
  .cat{display:inline-block;padding:.1rem .5rem;border-radius:999px;background:#21262d;color:#8b949e;font-size:.75rem}
  .filters{margin:.8rem 0}.filters button{background:#21262d;color:#e6edf3;border:1px solid #30363d;border-radius:6px;padding:.3rem .7rem;margin:.15rem;cursor:pointer}
  .filters button.active{background:#1f6feb;border-color:#1f6feb}
  code{color:#79c0ff}
</style></head><body>
HTMLHEAD
        printf '<header><h1>linum.sh — Relatório de Enumeração / Privesc</h1>'
        printf '<div class="meta">Identidade: <code>%s</code> &middot; Timestamp: %s</div></header>\n' \
            "$(whoami_full | html_esc)" "$TS"
        printf '<div class="wrap">\n'
        printf '<div class="tiles"><div class="tile crit"><div class="n">%s</div>CRÍTICO</div>' "$HC_N"
        printf '<div class="tile alto"><div class="n">%s</div>ALTO</div>' "$HA_N"
        printf '<div class="tile medio"><div class="n">%s</div>MÉDIO</div></div>\n' "$HM_N"
        printf '<div class="filters"><button class="active" onclick="flt(this,\x27all\x27)">Todos</button>'
        sorted_findings | while IFS='|' read -r _ msg; do finding_category "$msg"; done | sort -u \
            | while read -r c; do
                printf '<button onclick="flt(this,\x27%s\x27)">%s</button>' "$c" "$c"
              done
        printf '</div>\n'
        printf '<table><thead><tr><th>Severidade</th><th>Categoria</th><th>Achado</th></tr></thead><tbody>\n'
        sorted_findings | while IFS='|' read -r sev msg; do
            cat=$(finding_category "$msg")
            printf '<tr class="%s" data-cat="%s"><td>%s</td><td><span class="cat">%s</span></td><td>%s</td></tr>\n' \
                "$sev" "$cat" "$sev" "$cat" "$(printf '%s' "$msg" | html_esc)"
        done
        cat <<'HTMLTAIL'
</tbody></table></div>
<script>
function flt(btn,c){
  document.querySelectorAll('.filters button').forEach(b=>b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('tbody tr').forEach(function(tr){
    tr.style.display = (c==='all'||tr.getAttribute('data-cat')===c) ? '' : 'none';
  });
}
</script></body></html>
HTMLTAIL
      } > "$HTMLFILE"
    )
    chmod 600 "$HTMLFILE" 2>/dev/null
    info "Relatório HTML: $HTMLFILE (permissão 600)"
fi

section "CONCLUÍDO"
echo "  Identidade: $(whoami_full)"
echo
info "Próximos passos:"
echo "  1. Revisar os achados CRÍTICOS e ALTOS primeiro"
echo "  2. Tratar o log e *.creds.txt como material CLASSIFICADO (modo -x não gera creds)"
echo "  3. Binários com escape possível -> https://gtfobins.github.io"
echo "  4. Enumeração profunda: linpeas (https://github.com/peass-ng/PEASS-ng)"
echo "  5. Para auditoria contínua: salve o JSON (-j) e compare depois com -D arquivo.json"
echo "  6. Relatório navegável: -H (HTML com filtro por categoria)"
echo