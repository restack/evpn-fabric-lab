ARG HOST_BASE=nicolaka/netshoot:v0.15
ARG FRR_BASE=quay.io/frrouting/frr:10.7.1
FROM ${HOST_BASE} AS tools
FROM ${FRR_BASE}

RUN --mount=type=bind,from=tools,target=/mnt \
    cp -a /mnt/bin/ping /mnt/usr/bin/tcpdump /usr/local/bin/ \
 && cp -pL /mnt/usr/lib/libpcap.so.1 /usr/lib/ \
 && sed -i 's/^bgpd=no$/bgpd=yes/' /etc/frr/daemons \
 && grep -qx 'bgpd=yes' /etc/frr/daemons \
 && touch -d @0 /etc/frr/vtysh.conf /etc/frr/daemons /etc/frr /etc /usr/local/bin /usr/lib \
 && ping -V \
 && tcpdump --version
