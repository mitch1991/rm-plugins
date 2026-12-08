# rm-vpn.so (xovi extension)

QML type `RmVpn 1.0` (`import com.rmvpn 1.0`) that bridges the stock UI to `rm-vpnd` over `/run/rm-vpn.sock`
(DESIGN §5.3). It is a socket client only: no network logic. No key is kept in a property, signal or log, and the `RmVpn` type only passes
secrets on to the daemon. The request buffers are ordinary Qt containers and are not wiped when freed: a limit of this
layer, which holds a key only while a request is being built and sent.

- `Protocol.{h,cpp}`: the JSON-lines wire format of `crates/rm-common/src/ipc.rs` (QtCore only). `ClientError` codes (`client:*`) are kept apart from the daemon's
  error codes. The socket reader in `RmVpn` (T15b) must enforce the size limit while reading.
- `tests/`: Qt Test suites, run without a display: `qmake6 tests/tests.pro && make check` (Qt 6). CI job `xovi-ext-test`.

The QML type itself (`RmVpn`) and the xovi entry points follow in T15b; the cross-build with the reMarkable SDK in T15c.
