#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
test_build=$(mktemp -d /tmp/blockchain-tests.XXXXXX)
trap 'rm -rf "$test_build"' EXIT
"${CXX:-g++}" -std=c++17 -fPIC -shared -pthread \
    src/blockchain/*.cpp src/blockchain/net/*.cpp src/blockchain/storage/*.cpp \
    -lssl -lcrypto -o "$test_build/libblockchain.so"
for test_name in regression c_interop signed_data trusted_signers; do
    "${CXX:-g++}" -std=c++17 -pthread -Isrc "tests/$test_name.cpp" \
        -L"$test_build" -lblockchain -lcrypto -Wl,-rpath,"$test_build" -o "$test_build/$test_name"
    "$test_build/$test_name"
done
