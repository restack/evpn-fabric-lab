ARG HOST_BASE=nicolaka/netshoot:v0.15
ARG FRR_BASE=quay.io/frrouting/frr:10.7.1
FROM ${HOST_BASE} AS tools
FROM ${FRR_BASE}

COPY --from=tools /bin/ping /usr/local/bin/ping
COPY --from=tools /usr/bin/tcpdump /usr/local/bin/tcpdump
COPY --from=tools /usr/lib/libpcap.so.1* /usr/lib/

RUN sed -i 's/^bgpd=no$/bgpd=yes/' /etc/frr/daemons \
 && grep -qx 'bgpd=yes' /etc/frr/daemons \
 && touch /etc/frr/vtysh.conf \
 && ping -V \
 && tcpdump --version
