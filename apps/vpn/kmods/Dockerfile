# Build environment for build.sh, so local and CI builds use the same host tools. The cross compiler comes from
# the reMarkable SDK that build.sh downloads (pinned by checksum in firmware.toml), not from this image.
#   docker build -t rm-kmods apps/vpn/kmods
#   docker run --rm --label rm-kmods -u "$(id -u):$(id -g)" -v "$PWD:/work" rm-kmods 3.29.1.0  # from repo root
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

# Host tools for kbuild (gcc for scripts/, flex/bison for kconfig, bc, libelf/libssl headers, openssl for the module signing key), python3 >= 3.11
# for tomllib in kmods.py, and file/xz/zstd for the Yocto SDK installer.
# The upgrade pulls bookworm-security fixes the pinned base image predates (zlib, glibc, pam), since Debian does not
# republish the digest for every security update.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends \
      bc bison ca-certificates cpio curl file flex gcc libc6-dev libelf-dev libssl-dev make openssl perl python3 xz-utils zstd \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /work
ENTRYPOINT ["apps/vpn/kmods/build.sh"]
