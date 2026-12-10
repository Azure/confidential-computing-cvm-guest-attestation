# Build and run the AzureAttestSKR unit tests on Ubuntu 22.04.
# Kept separate from ../Dockerfile so the production image build never runs tests.
#
# Usage (from repo root):
#   docker build -f cvm-securekey-release-app/tests/Dockerfile .

FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# Same build dependencies as ../Dockerfile, plus GoogleTest.
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake ca-certificates wget \
        libcurl4-openssl-dev \
        nlohmann-json3-dev \
        libssl-dev \
        zlib1g-dev \
        libjsoncpp-dev \
        libboost-all-dev \
        libgtest-dev \
    && rm -rf /var/lib/apt/lists/*

# AttestationUtil.cpp includes and links the attestation client library.
ARG ATTESTATION_DEB_URL=https://packages.microsoft.com/repos/azurecore/pool/main/a/azguestattestation1/azguestattestation1_1.1.2_amd64.deb
RUN wget -q "${ATTESTATION_DEB_URL}" -O /tmp/azguestattestation1.deb \
    && dpkg -i /tmp/azguestattestation1.deb || true \
    && apt-get update && apt-get install -f -y --no-install-recommends \
    && rm -f /tmp/azguestattestation1.deb \
    && rm -rf /var/lib/apt/lists/* \
    && ldconfig

WORKDIR /repo/cvm-securekey-release-app
COPY cvm-securekey-release-app/ .
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DSKR_PORTABLE_DEPLOY=ON -DSKR_BUILD_TESTS=ON \
    && cmake --build build \
    && cd build && ctest --output-on-failure
