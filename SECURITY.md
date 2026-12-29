# Postura de segurança do linum.sh

Este script é uma ferramenta ofensiva (enumeração/privesc) e, por natureza,
lê e exibe material sensível do host alvo. Este documento registra as
decisões de design que mitigam riscos acidentais do próprio script — não
substitui o bom senso operacional de quem o executa.

## Escopo de uso

Use apenas em ambiente sob autorização explícita: pentest contratado, CTF,
laboratório próprio ou equivalente. Nunca execute contra um sistema sem
permissão do dono.

## Proteções embutidas

- **Arquivos de saída (`.log`, `.json`, `.html`, `.creds.txt`) sempre `600`.**
  `umask 077` é setado no início do script e reforçado com `chmod 600`
  explícito após cada arquivo criado, mesmo que o umask do ambiente seja
  mais permissivo.
- **Diretório temporário resistente a symlink/TOCTOU.** `mktemp -d` é
  preferido; se falhar, o fallback usa um nome com componente aleatório
  (nunca o PID, que é previsível) e verifica, antes de usar o diretório,
  que ele não é um symlink e pertence ao usuário atual.
- **Teto de tamanho do dump de credenciais** (`-M`, padrão 50MB) — evita
  que uma varredura "ruidosa" encha o disco do operador.
- **Modo safe (`-x`)**: desliga totalmente a exposição de conteúdo de
  credencial (SSH, `.aws`, histórico de shell, `/etc/shadow`, grep de
  segredos em configs...), mantendo a detecção de vetores de privesc. Use
  quando a autorização cobre identificação, não exfiltração.
- **Escape de JSON e HTML em todo dado dinâmico** injetado nos relatórios
  (`json_esc`, `html_esc`), para que um achado com aspas, backslash ou
  `<`/`>` no texto não corrompa o arquivo de saída nem injete markup.
- **Exclusão de montagens de rede (NFS/CIFS/SMBFS)** das varreduras
  pesadas (`find /`), para não travar a execução nem transbordar para
  filesystems remotos fora do escopo do alvo.

## Reportando um problema

Se você encontrar um bug de segurança no próprio script (não no alvo que
ele enumera), abra uma issue descrevendo o cenário e, se possível, a saída
de `bash -n linum.sh` e a versão do bash/kernel usados.
