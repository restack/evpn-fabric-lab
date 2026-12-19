ARG FRR_IMAGE=evpn-fabric-lab/frr:10.7.1-1
FROM ${FRR_IMAGE} AS build
RUN apk add --no-cache autoconf automake bison build-base flex libtool linux-headers gawk perl \
    json-c-dev libcap-dev c-ares-dev python3-dev readline-dev rtrlib-dev lua5.3-dev \
    elfutils-dev protobuf-c-dev protobuf-c-compiler py3-sphinx pkgconf libmnl-dev

WORKDIR /src
ARG FRR_SOURCE
ARG FRR_SOURCE_SHA256
ADD --checksum=sha256:${FRR_SOURCE_SHA256} ${FRR_SOURCE} /tmp/frr.tar.gz
RUN tar -xzf /tmp/frr.tar.gz --strip-components=1 \
 && ./bootstrap.sh \
 && ./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var \
    --sbindir=/usr/lib/frr --libdir=/usr/lib --enable-rpki --enable-vtysh \
    --enable-multipath=64 --enable-vty-group=frrvty --enable-user=frr --enable-group=frr \
    --enable-pcre2posix --enable-scripting --with-pkg-extra-version=_git

COPY *.patch /tmp/
RUN for change in /tmp/*.patch; do patch -p1 -F0 < "$change" || exit 1; done \
 && make -j4 zebra/zebra bgpd/bgpd \
 && strip zebra/.libs/zebra bgpd/.libs/bgpd \
 && touch -d @0 zebra/.libs/zebra bgpd/.libs/bgpd

WORKDIR /iproute2
ARG IPROUTE2_SOURCE
ARG IPROUTE2_SOURCE_SHA256
ADD --checksum=sha256:${IPROUTE2_SOURCE_SHA256} ${IPROUTE2_SOURCE} /tmp/iproute2.tar.xz
RUN tar -xJf /tmp/iproute2.tar.xz --strip-components=1 \
 && make -j4 SUBDIRS="lib ip" && strip ip/ip && touch -d @0 ip/ip

FROM ${FRR_IMAGE}
ARG FRR_SOURCE_SHA256
ARG IPROUTE2_SOURCE_SHA256
LABEL org.evpn-fabric-lab.zebra.source-sha256=${FRR_SOURCE_SHA256} \
      org.evpn-fabric-lab.iproute2.source-sha256=${IPROUTE2_SOURCE_SHA256}
COPY --from=build /src/zebra/.libs/zebra /usr/lib/frr/zebra
COPY --from=build /src/bgpd/.libs/bgpd /usr/lib/frr/bgpd
COPY --from=build /iproute2/ip/ip /usr/local/sbin/ip
RUN /usr/lib/frr/zebra -v | grep -Fx 'zebra version 10.7.1_git' \
 && /usr/lib/frr/bgpd -v | grep -Fx 'bgpd version 10.7.1_git' \
 && ip link add type bond help 2>&1 | grep -w lacp_strict
