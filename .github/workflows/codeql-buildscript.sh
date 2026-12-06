#!/usr/bin/env bash
set -eu

sudo apt-get update && sudo apt-get -y install libevent-dev
cmake -B build -S . -DAUTO_INSTALL_DEPS=OFF
cmake --build build -j"$(nproc)"
