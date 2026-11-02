# Project Blockchain

This project is for SolusekTV youtube videos found at:

Channel:
<https://www.youtube.com/@SolusekTV>

Playlist:
<https://www.youtube.com/playlist?list=PLLqlAuRkTHYwsZR8yNOTZFzacp2EPmOtt>

## Build and regression checks

Requires Linux/POSIX, a C++17 compiler, OpenSSL development headers, and pthreads.

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Without CMake, run `./tests/run.sh`.
