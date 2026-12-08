# SIP softphone (pjsua z projektu PJSIP) + tcpdump pro odposlech
FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential curl ca-certificates && rm -rf /var/lib/apt/lists/*
ARG PJ_VERSION=2.14.1
RUN curl -fsSL https://github.com/pjsip/pjproject/archive/refs/tags/${PJ_VERSION}.tar.gz | tar xz
WORKDIR /pjproject-${PJ_VERSION}
# bez zvukové karty, videa a TLS: SIP jde záměrně nešifrovaně, média přes SRTP
RUN ./configure --disable-video --disable-sound --disable-ssl \
        --disable-speex-codec --disable-speex-aec --disable-gsm-codec \
        --disable-ilbc-codec --disable-g722-codec --disable-g7221-codec \
        --disable-opus --disable-l16-codec \
    && make dep && make -j"$(nproc)" \
    && cp pjsip-apps/bin/pjsua-* /usr/local/bin/pjsua

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends tcpdump \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local/bin/pjsua /usr/local/bin/pjsua
