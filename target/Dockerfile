FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# openssh-server = the service under attack; rsyslog = writes /var/log/auth.log
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server rsyslog sudo ca-certificates less nano vim-tiny coreutils procps iproute2 && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /var/run/sshd /var/log && \
    # verbose auth logging (records the source IP + user on every attempt)
    sed -ri 's/^#?LogLevel.*/LogLevel VERBOSE/' /etc/ssh/sshd_config && \
    sed -ri 's/^#?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config && \
    sed -ri 's/^#?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config && \
    sed -ri 's/^#?UsePAM.*/UsePAM yes/' /etc/ssh/sshd_config && \
    # rsyslog in a container: drop the kernel-log module (no /proc/kmsg) and
    # make the log files world-readable so Splunk (a different uid) can tail them
    sed -ri 's@^module\(load="imklog"@#module(load="imklog"@' /etc/rsyslog.conf || true && \
    # run rsyslog as root (don't drop to the syslog user) so it can write auth.log
    # on the empty shared volume; FileCreateMode 0644 keeps the file readable by Splunk
    sed -ri 's@^\$PrivDropToUser@#$PrivDropToUser@; s@^\$PrivDropToGroup@#$PrivDropToGroup@' /etc/rsyslog.conf && \
    # keep every attempt as its own event (don't collapse identical lines into
    # "message repeated N times") so each failed login is a separate event in Splunk
    sed -ri 's@^\$RepeatedMsgReduction on@$RepeatedMsgReduction off@' /etc/rsyslog.conf && \
    printf '$FileCreateMode 0644\n$umask 0022\n$RepeatedMsgReduction off\n' > /etc/rsyslog.d/99-mode.conf

COPY create_users.sh /opt/create_users.sh
COPY entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/create_users.sh /opt/entrypoint.sh && /opt/create_users.sh

EXPOSE 22
ENTRYPOINT ["/opt/entrypoint.sh"]
