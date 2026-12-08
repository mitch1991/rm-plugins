# rm-vpn.so (xovi extension)

QML type `RmVpn 1.0` (`import com.rmvpn 1.0`) that bridges the stock UI to `rm-vpnd` over `/run/rm-vpn.sock`
(DESIGN §5.3). It is a socket client only: no network logic. No key is kept in a property, signal or log, and the `RmVpn` type only passes
secrets on to the daemon. The request buffers are ordinary Qt containers and are not wiped when freed: a limit of this
layer, which holds a key only while a request is being built and sent.

- `Protocol.{h,cpp}`: the JSON-lines wire format of `crates/rm-common/src/ipc.rs` (QtCore only). `ClientError` codes (`client:*`) are kept apart from the daemon's
  error codes.
- `RmVpn.{h,cpp}`: the QML type. Each request uses its own connection to the socket and has a 10 s timeout. The reader
  gives up with `client:too_long` once 64 KiB arrive without a newline, and a request over that size fails with
  `client:too_long` before any socket is opened. If the daemon cannot be reached or gives a broken reply, `state`
  becomes `unavailable`. Daemon errors only emit `commandFailed(code, message)`.
- `main.cpp`: xovi entry points (`_xovi_construct` registers the type, `_xovi_shouldLoad` refuses non-GUI processes).
- `tests/`: Qt Test suites, run without a display: `qmake6 tests/tests.pro && make check` (Qt 6). CI job `xovi-ext-test`.

- `cross-build.sh <version>`: builds `rm-vpn.so` for the device with the SDK of that `firmware.toml` entry (the SDK's
  `qmake6`, Qt 6, mkspec `linux-oe-g++`) into `out/xovi-ext/<version>-<device>/`. It checks the result: AArch64 shared object,
  no INTERP, RPATH/RUNPATH or text relocations, xovi sections present, needed libraries all in the SDK's target sysroot. Run it in
  the `apps/vpn/kmods` image (`docker run ... --entrypoint apps/vpn/xovi-ext/cross-build.sh rm-kmods 3.29.1.0`), or in
  CI with the manual workflow `xovi-ext` (artifact `rm-vpn-<version>`).

`cross-build.sh` passes the plugin naming (`rm-vpn.so`) and `-z text` to qmake itself; `rm-vpn.pro` only needs
`TEMPLATE = lib` and `TARGET = rm-vpn`.
