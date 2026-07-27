FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential bison flex bc cpio kmod \
      libelf-dev libssl-dev zstd xz-utils curl ca-certificates \
      python3 rsync file \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /work
