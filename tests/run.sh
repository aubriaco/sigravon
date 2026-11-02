#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
bin=$(mktemp /tmp/blockchain-regression.XXXXXX)
trap 'rm -f "$bin"' EXIT
${CXX:-g++} -std=c++17 -pthread tests/regression.cpp src/blockchain/*.cpp src/blockchain/net/*.cpp src/blockchain/storage/*.cpp -lssl -lcrypto -o "$bin"
"$bin"
