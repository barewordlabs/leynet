# Desktop SDK conformance

Run the matrix on a native host for the archive's operating system and
processor. Use Python 3.11 or newer. The archive needs its adjacent
`.sha256` file from `infra/scripts/package.py`.

```sh
python3 -B infra/scripts/check-sdk-matrix.py /path/to/leynet-sdk-0.1.0-aarch64-apple-darwin.tar.gz \
  --report /path/to/new-sdk-matrix.json
```

The matrix uses the archive inventory for this checkout, checks the checksum
and SBOM version, and verifies the shared library target. It loads the SDK
through isolated Python, checks the loader's actual library path and
`leynet/v1` version, and resolves the public header's functions. macOS also
checks the dylib install name. The report records the archive, header, shared
library, fixture digests and tool paths.

The existing consumer entry points run with `--sdk` from a temporary
fixture-only directory. The Python virtual environment has no installed
packages. The harness drops inherited runtime override variables and uses the
unpacked SDK for binding sources, headers and the shared library. Kotlin
checks that JNA loaded that library and that the binding classes came from its
freshly compiled JAR. The runner compiles the consumers and the Node-API
addon against that library. No Rust toolchain is required.

| Lane | Evidence required |
| --- | --- |
| Python | Packaged guide samples, ABI structures and status names, live pairing, channels, streaming RPC, verified file transfer, durable topics and recovery, callback failures and asyncio cancellation. |
| Node | Strict TypeScript compilation, Node-API loading from the package, pairing, channels, streaming RPC, verified transfers, recovery and durable topics, blocked-call closure, worker teardown and callback failures. |
| Python ↔ Node | Pairing in separate processes, bidirectional 64 KiB channel exchange, two verified file transfers and streaming RPC from Node to Python. |
| C | The packaged guide, including invalid sends, receipt validation and shutdown errors, plus application messages, blocked RPC cancellation, raw host packet exchange, constrained fan-out, durable writer retirement and owner succession. |
| Swift | Profile reopen and malformed input rejection, live pairing and channel/RPC exchange, cancellation and recovery, and five round-trip file exchanges with C. |
| Kotlin JVM | Checked JNA and class origins, live pairing, cancellation and blocked waiter release, recovery and topic progress, verified transfer receipts and profile reopen. |

Linux and macOS need a C compiler, Node.js with Node-API headers, and the
TypeScript compiler on `PATH`. Set `NODE_HEADERS_DIR` when the headers
are installed separately. Swift runs on macOS with Apple's command line
tools. Windows runs the Python and Kotlin JVM lanes. The current C and
Python–Node integration fixtures use POSIX sockets, so the C, Swift, Node,
and Python–Node rows report `NOT RUN` on Windows.

Kotlin needs JDK 17 or newer and the pinned dependencies from `kotlin.py`.
The runner can fetch those dependencies from Maven Central. For an offline
run, set `LEYNET_KOTLIN_OFFLINE` to a directory containing the pinned JARs.
Missing prerequisites for applicable rows fail the run. The Python and Node
reports require named passing cases and successful suite summaries with zero
skips. Other lanes require the existing fixture completion evidence and a
successful process exit.

Exit 0 means all applicable rows passed. Exit 1 means a verification or
required consumer failed. Exit 2 includes an archive whose target does not
match the host. In that case the archive checks still run and the consumer
rows report `NOT RUN`. The report also marks static linkage, Python wheels,
npm, iOS, Android, WebAssembly, Secure Enclave and PKCS #11 as `NOT RUN`.
Their dedicated product or adapter checks supply those results.

When building Linux packages, put GNU `readelf` or `llvm-readelf` on
`PATH`. The Python wheel uses a minimum tag of `manylinux_2_28` and raises
it when the bundled shared library imports newer glibc symbols. For a
2.28-compatible wheel, build against that runtime and check the resulting
tag. The Node release packager checks both the addon and the shared library
against its documented glibc 2.35 ceiling. A successful install on the
build host alone cannot establish compatibility with older systems.
