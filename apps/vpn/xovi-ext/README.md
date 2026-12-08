# rm-vpn.so (xovi extension)

QML type `RmVpn 1.0` (`import com.rmvpn 1.0`) that bridges the stock UI to `rm-vpnd` over `/run/rm-vpn.sock`
(DESIGN §5.3). It is a socket client only: no network logic, and keys never stay in a property or log.

- `Protocol.{h,cpp}`: the JSON-lines wire format of `crates/rm-common/src/ipc.rs` (QtCore only).
- `tests/`: Qt Test suites, run without a display: `qmake tests/tests.pro && make check`. CI job `xovi-ext-test`.

The QML type itself (`RmVpn`) and the xovi entry points follow in T15b; the cross-build with the reMarkable SDK in T15c.
