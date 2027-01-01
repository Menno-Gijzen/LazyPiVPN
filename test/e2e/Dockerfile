# One image for the server, the client and the target of the end-to-end test.
# PiVPN itself is installed by run.sh, because its installer needs a running systemd.
FROM debian:trixie
ARG PIVPN_COMMIT=dc449dff210d96631d543dbeff6294e639d0a41b
ENV container=docker
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus sudo ca-certificates curl git iproute2 iptables \
      openvpn openssl dnsmasq-base procps psmisc python3 tmux locales-all \
      bind9-dnsutils grepcidr whiptail net-tools bsdextrautils bash-completion bsdmainutils iptables-persistent \
    && rm -rf /var/lib/apt/lists/* /usr/sbin/policy-rc.d
# nothing here needs a console or hardware
RUN systemctl mask getty.target console-getty.service systemd-udevd.service systemd-logind.service \
      systemd-networkd-wait-online.service systemd-resolved.service apt-daily.timer apt-daily-upgrade.timer \
    && useradd -m -s /bin/bash pi \
    && cp /usr/sbin/dnsmasq /usr/local/bin/pihole-FTL
# the installer makes a shallow clone, so it gets a local repository with the pinned commit
RUN git init -q /usr/local/share/pivpn && cd /usr/local/share/pivpn \
    && git fetch -q --depth 1 https://github.com/pivpn/pivpn.git "$PIVPN_COMMIT" \
    && git checkout -q -b pinned FETCH_HEAD
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
