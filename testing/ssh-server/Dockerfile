# A blank OpenSSH server for trying `shield ssh`. Not for real use: the password
# is public and root login is off, but anyone who can reach the port can log in.
#
#   podman build -t localhost/ssh-server testing/ssh-server
#   podman run -d --rm --name shield-ssh -p 2222:22 localhost/ssh-server
#   ssh -p 2222 sshuser@localhost        # password: shieldpassword
FROM docker.io/library/alpine:3.22

ARG SSH_USER=sshuser
ARG SSH_PASSWORD=shieldpassword

RUN apk add --no-cache openssh-server openssh-sftp-server \
    && adduser -D -s /bin/sh "$SSH_USER" \
    && echo "$SSH_USER:$SSH_PASSWORD" | chpasswd \
    && mkdir -p /home/$SSH_USER/.ssh \
    && chown -R "$SSH_USER:$SSH_USER" /home/$SSH_USER/.ssh \
    && chmod 700 /home/$SSH_USER/.ssh \
    && printf '%s\n' \
        'PermitRootLogin no' \
        'PasswordAuthentication yes' \
        'PubkeyAuthentication yes' \
        > /etc/ssh/sshd_config.d/shield.conf

EXPOSE 22

# Host keys are generated on first start, so every container has its own.
CMD ["sh", "-c", "ssh-keygen -A && exec /usr/sbin/sshd -D -e"]
