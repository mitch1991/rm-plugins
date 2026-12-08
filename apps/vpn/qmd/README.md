# UI patches (qt-resource-rebuilder)

[qmldiff](https://github.com/asivery/qmldiff) patches against xochitl's QML, one directory per software version
(DESIGN §5.4). Each `.qmd` starts with `VERSION <software version>`. qt-resource-rebuilder passes `IMG_VERSION`
from `/etc/os-release` to qmldiff, and qmldiff drops every change of a file whose versions don't match, so an
unknown version loads no patches.

## 3.29.1.0

- `rm-vpn.qmd`: adds a `Loader` for the VPN tile to `QuickSettingsWindow.qml`, inside `ColumnLayout#_toggleGrid`
  after the stock toggle grid (airplane mode, screen share, orientation lock) and above the brightness column.
  The tile is a row (toggle + status text), not a cell of the two-column toggle grid, because a grid cell has no room
  for the status and the grid is filled by the application in C++.
- `VpnTile.qml`: the tile. Off / Connecting / On (handshake age) / Error, tap toggles (Error and Connecting turn the
  VPN off), long press opens Settings, disabled with "Set up VPN in Settings" without a profile (then a tap on the
  text opens Settings), "Home network" hint (information only). Uses `RmVpn` from `rm-vpn.so`.
- `rm-vpn.qmd` also patches the Settings view (`/qml/device/view/settings/Settings.qml`): a "VPN" `SidebarItem` after
  `settingsRepeater` (the sidebar model is C++, so no model row can be added) and a `Loader` for the page after
  `payloadLoader`. The stock page `switch` returns `null` for unknown pages, so the VPN tab is page `1000`, a number
  `SettingsModel.SettingsPage` does not use; the tile's long press opens Settings with `{ index: 1000 }`.
- `VpnSettings.qml`: the VPN tab. Status (state, server, handshake, traffic, home network) and key pair (generate on
  the tablet, public key as text; replacing it needs a second tap). The profile form, test connection, home networks
  and advanced settings follow (docs/vpn/TASKS.md T17).

Installed paths on the tablet (`tools/deploy.sh`, T18). The tile path carries the software version like the patch,
because the tile uses that version's xochitl types; T18 installs each version's tile next to the others:

| File | Path |
|---|---|
| `rm-vpn.qmd` | `/home/root/xovi/exthome/qt-resource-rebuilder/rm-vpn-3.29.1.0.qmd` |
| `VpnTile.qml` | `/home/root/xovi/exthome/rm-vpn/3.29.1.0/VpnTile.qml` |
| `VpnSettings.qml` | `/home/root/xovi/exthome/rm-vpn/3.29.1.0/VpnSettings.qml` |

The tile is loaded from disk instead of being inlined in the patch: if `VpnTile.qml` or `rm-vpn.so` is missing, the
Loader only logs an error and the stock panel keeps working. Importing `com.rmvpn` in the patch would break the whole
quick settings window instead.

The patch binds `windowNavigator` of the window's `BaseView` (`id: root`) to the tile. Polling (5 s) runs only
while the tile, or the VPN tab, and its window are visible.

## Tests

`tests/tst_vpntile.qml` and `tst_vpnsettings.qml` run the tile and the tab against test doubles of `RmVpn`, `QuickSettingsToggle` and `ark.controls` (`tests/stubs`), in CI job `qmd-test`:

    QT_QPA_PLATFORM=offscreen qmltestrunner -import tests/stubs -input tests

Applying the patch needs xochitl's QML, which is not in this repository (docs/vpn/XOVI-DEVICE.md). Check it by hand
after each change, with the QML carved from that version's `xochitl`:

    qmldiff apply-diffs --version 3.29.1.0 <qml root> <out> 3.29.1.0/rm-vpn.qmd

`<qml root>` holds the files at `qt/qml/xofm/modules/settings/qml/QuickSettingsWindow.qml` and
`qml/device/view/settings/Settings.qml`. The output must report `1 diff(s) applied` for each; with any other
`--version` nothing is written.
