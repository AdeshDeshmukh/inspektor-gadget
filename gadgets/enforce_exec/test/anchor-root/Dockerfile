# Copyright 2026 The Inspektor Gadget authors
# SPDX-License-Identifier: Apache-2.0
#
# The root anchor kernel-test image (amd64): a static busybox at /bin/busybox
# with its applets, the helper at /h/k and its i386 build at /h/k32.
# Build: make enforce-exec-anchor-root-image (see README.md).

# The pinned Debian trixie image of the product object build.
ARG BASE=debian@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6

FROM ${BASE} AS build
RUN apt-get update && \
	apt-get install -y --no-install-recommends busybox-static gcc gcc-multilib libc6-dev
COPY k.c /src/k.c
RUN set -e; \
	mkdir -p /out/bin /out/h /out/w /out/tmp /out/etc; \
	gcc -static -O2 -o /out/h/k /src/k.c; \
	gcc -m32 -static -O2 -o /out/h/k32 /src/k.c; \
	bb=$(command -v busybox); cp "$bb" /out/bin/busybox; \
	for a in $("$bb" --list); do [ -e "/out/bin/$a" ] || ln -s busybox "/out/bin/$a"; done

FROM scratch
COPY --from=build /out/ /
