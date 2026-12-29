# Extrai a definição completa de uma função bash "name() { ... }" de um
# arquivo, por contagem de chaves (funciona com função em uma linha só
# ou em várias linhas). Uso: awk -v fn=nome -f extract_fn.awk arquivo.sh
BEGIN { depth = 0; started = 0; opened = 0 }
started == 0 && $0 ~ "^" fn "\\(\\)[[:space:]]*\\{" { started = 1 }
started == 1 {
    print
    line = $0
    o = gsub(/\{/, "{", line)
    c = gsub(/\}/, "}", line)
    depth += o - c
    if (o > 0) opened = 1
    if (opened == 1 && depth == 0) exit
}
