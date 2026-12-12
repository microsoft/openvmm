# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

# Use a digest-pinned image of the guest architecture for reproducible bundles.
ARG BASE_IMAGE=ubuntu:24.04
FROM ${BASE_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends \
    git ripgrep findutils coreutils dash tar
