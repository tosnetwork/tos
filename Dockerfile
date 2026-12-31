# Use pre-built builder image with Clang 21 already installed. It is published
# for linux/amd64 and linux/arm64 by .github/workflows/build-builder-image.yml;
# local equivalent: docker build -f Dockerfile.builder --target builder-24 -t tos-builder:ubuntu-24.04 .
# No external script downloads at build time.
FROM ghcr.io/tosnetwork/tos-builder:ubuntu-24.04 AS builder
ENV CCACHE_DISABLE=1

WORKDIR /
RUN mkdir tos
WORKDIR /tos

COPY ./ ./

RUN mkdir build && \
        cd build && \
        cmake -GNinja -DCMAKE_BUILD_TYPE=Release -DPORTABLE=1 -DTOS_ARCH= -DTOS_USE_JEMALLOC=ON .. && \
        ninja storage-daemon storage-daemon-cli toslibjson fift func gen_fif validator-engine validator-engine-console \
    generate-random-id dht-server lite-client tol rldp-http-proxy dht-server proxy-liteserver create-state \
    blockchain-explorer emulator toslibjson http-proxy dht-ping-servers dht-resolve \
    tos-pq-consensus-key tos-pq-vote tos-rpc tos-wallet-index && \
        python3 /tos/scripts/check-test-switches.py --build /tos/build validator-engine/validator-engine && \
        cmake -S /tos/crypto/pq/tools -B /tos/build-pq-key -GNinja -DCMAKE_BUILD_TYPE=Release \
        -DOPENSSL_ROOT_DIR=/tos/build/third-party/openssl -DOPENSSL_USE_STATIC_LIBS=TRUE && \
        ninja -C /tos/build-pq-key tos-pq-key

FROM ubuntu:24.04
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update && \
    apt-get install -y wget curl libatomic1 openssl libsodium-dev libmicrohttpd-dev liblz4-dev libjemalloc-dev htop \
    net-tools netcat-openbsd iptraf-ng jq tcpdump pv plzip && \
    rm -rf /var/lib/apt/lists/*

RUN mkdir -p /var/tos-work/db /var/tos-work/scripts /usr/share/tos/smartcont/auto /usr/lib/fift/

COPY --from=builder /tos/build/storage/storage-daemon/storage-daemon /usr/local/bin/
COPY --from=builder /tos/build/storage/storage-daemon/storage-daemon-cli /usr/local/bin/
COPY --from=builder /tos/build/lite-client/lite-client /usr/local/bin/
COPY --from=builder /tos/build/validator-engine/validator-engine /usr/local/bin/
COPY --from=builder /tos/build/services/tos-rpc /usr/local/bin/
COPY --from=builder /tos/build/services/tos-wallet-index /usr/local/bin/
COPY --from=builder /tos/build/validator-engine-console/validator-engine-console /usr/local/bin/
COPY --from=builder /tos/build/utils/generate-random-id /usr/local/bin/
COPY --from=builder /tos/build/blockchain-explorer/blockchain-explorer /usr/local/bin/
COPY --from=builder /tos/build/crypto/create-state /usr/local/bin/
COPY --from=builder /tos/build/utils/proxy-liteserver /usr/local/bin/
COPY --from=builder /tos/build/dht-server/dht-server /usr/local/bin/
COPY --from=builder /tos/build/dht/dht-ping-servers /usr/local/bin/
COPY --from=builder /tos/build/dht/dht-resolve /usr/local/bin/
COPY --from=builder /tos/build/rldp-http-proxy/rldp-http-proxy /usr/local/bin/
COPY --from=builder /tos/build/http/http-proxy  /usr/local/bin/
COPY --from=builder /tos/build/toslib/libtoslibjson.so /usr/local/bin/
COPY --from=builder /tos/build/emulator/libemulator.so /usr/local/bin/
COPY --from=builder /tos/build/tol/tol /usr/local/bin/
COPY --from=builder /tos/build/crypto/fift /usr/local/bin/
COPY --from=builder /tos/build/crypto/func /usr/local/bin/
COPY --from=builder /tos/build/crypto/pq/tos-pq-consensus-key /usr/local/bin/
COPY --from=builder /tos/build/crypto/tos-pq-vote /usr/local/bin/
COPY --from=builder /tos/build-pq-key/tos-pq-key /usr/local/bin/
COPY --from=builder /tos/crypto/smartcont/* /usr/share/tos/smartcont/
COPY --from=builder /tos/build/crypto/smartcont/auto/* /usr/share/tos/smartcont/auto/
COPY --from=builder /tos/crypto/fift/lib/* /usr/lib/fift/

WORKDIR /var/tos-work/db
COPY ./docker/init.sh ./docker/import-snapshot.sh ./docker/validator-role.sh ./docker/control.template /var/tos-work/scripts/
RUN chmod +x /var/tos-work/scripts/init.sh /var/tos-work/scripts/import-snapshot.sh /var/tos-work/scripts/validator-role.sh

ENTRYPOINT ["/var/tos-work/scripts/init.sh"]
