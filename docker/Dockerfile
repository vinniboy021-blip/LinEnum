# Lab deliberadamente vulnerável para testar o linum.sh de ponta a ponta,
# com vetores de privesc clássicos (SUID em binário GTFOBins, sudo
# NOPASSWD, cron gravável, backup de shadow exposto, chave SSH com
# permissão errada, "credenciais" em arquivo de config). Todos os
# segredos aqui são FAKE, só para o scanner achar — nunca use um valor
# real num lab como este.
#
# Uso: ver docker/README.md ou a seção "Lab Docker" do README principal.
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        sudo vim openssh-client python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Usuários do lab (senhas fracas de propósito — isto roda só localmente,
# isolado, nunca exposto).
RUN useradd -m -s /bin/bash alice && useradd -m -s /bin/bash bob \
    && echo 'alice:alice' | chpasswd && echo 'bob:bob' | chpasswd

# 1) SUID num binário real do GTFOBins (python3), fora do PATH "oficial"
#    — padrão clássico de "script de automação esquecido com SUID".
RUN mkdir -p /opt/legacy \
    && cp "$(readlink -f "$(command -v python3)")" /opt/legacy/python3 \
    && chmod 4755 /opt/legacy/python3

# 2) sudo NOPASSWD num binário do GTFOBins (vim) para o usuário alice.
RUN printf 'alice ALL=(ALL) NOPASSWD: /usr/bin/vim\n' > /etc/sudoers.d/lab \
    && chmod 440 /etc/sudoers.d/lab

# 3) cron job "rodando como root" cujo script é gravável por qualquer um
#    (cron não precisa estar de pé para o linum.sh sinalizar isto — ele só
#    lê /etc/cron.d e as permissões do script referenciado).
RUN mkdir -p /opt/scripts \
    && printf '#!/bin/sh\n# tarefa de rotina do lab\ntrue\n' > /opt/scripts/backup.sh \
    && chmod 777 /opt/scripts/backup.sh \
    && printf '*/5 * * * * root /opt/scripts/backup.sh\n' > /etc/cron.d/backup \
    && chmod 644 /etc/cron.d/backup

# 4) backup de /etc/shadow deixado world-readable (erro de configuração
#    clássico, geralmente de um script de manutenção malfeito).
RUN cp /etc/shadow /etc/shadow.bak && chmod 644 /etc/shadow.bak

# 5) chave SSH privada da alice com permissão errada (deveria ser 600).
RUN mkdir -p /home/alice/.ssh \
    && ssh-keygen -t ed25519 -N '' -C lab -f /home/alice/.ssh/id_ed25519 >/dev/null \
    && chmod 644 /home/alice/.ssh/id_ed25519 \
    && chown -R alice:alice /home/alice/.ssh

# 6) "credenciais" (todas FAKE) num .env legível por qualquer um —
#    clássico de app implantada sem cuidado.
RUN mkdir -p /opt/app \
    && printf 'DATABASE_PASSWORD=FAKE_LAB_PASSWORD_DO_NOT_USE\nAPI_SECRET=FAKE_LAB_SECRET_DO_NOT_USE\n' > /opt/app/.env \
    && chmod 644 /opt/app/.env

# 7) diretório world-writable fora de /tmp (cache de app mal configurado).
RUN mkdir -p /var/app-cache && chmod 777 /var/app-cache

# /opt/linum: onde o docker-compose.yml monta o linum.sh (ro) e a pasta
# de saída (rw) — criado e dono de alice antes do USER para o volume
# bind-mount não nascer como root:root inacessível.
RUN mkdir -p /opt/linum/output && chown -R alice:alice /opt/linum

WORKDIR /opt/linum
USER alice
CMD ["sleep", "infinity"]
