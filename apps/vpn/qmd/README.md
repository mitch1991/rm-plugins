# UI patches (qt-resource-rebuilder)

[qmldiff](https://github.com/asivery/qmldiff) patches against xochitl's QML, one directory per software version
(DESIGN §5.4). Each `.qmd` starts with `VERSION <software version>`. qt-resource-rebuilder passes `IMG_VERSION`
from `/etc/os-release` to qmldiff, and qmldiff drops every change of a file whose versions don't match, so an
unknown version loads no patches.

CI (`qmd-syntax`, `tools/qmd-check.sh`) parses every `.qmd` here (not under `tests/`) with qmldiff at the commit pinned by
qt-resource-rebuilder. This is a syntax check only: hash and identifier validity is verified on the device.

## xochitl Qt quirks

- No `Accessible` attached type: using it fails with "Non-existent attached object" and the Loader hides the whole
  component. Do not use `Accessible.*` in any patch.
- The C++ icon loader does not accept `file://` URLs for `iconSource`: pass a plain absolute path.

## 3.29.1.0

- `rm-vpn.qmd`: adds a `Loader` for the VPN tile to `QuickSettingsWindow.qml`, inside `ColumnLayout#_toggleGrid`
  after the stock toggle grid (airplane mode, screen share, orientation lock) and above the brightness column.
  The tile is a row below the grid, not a cell of the two-column toggle grid, because the grid is filled by the
  application in C++.
- `VpnTile.qml`: the tile. A single button with no text (globe icon `vpn-network.svg`, installed next to it): selected
  for On / Connecting / Error, tap toggles (Error and Connecting turn the VPN off), long press opens Settings,
  without a profile or daemon a tap or long press opens Settings. Status, errors and the home hint are in the Settings tab. Uses `RmVpn` from `rm-vpn.so`.
- `rm-vpn.qmd` also patches the Settings view (`/qml/device/view/settings/Settings.qml`): a "VPN" `SidebarItem` after
  `settingsRepeater` (the sidebar model is C++, so no model row can be added) and a `Loader` for the page after
  `payloadLoader`. The stock page `switch` returns `null` for unknown pages, so the VPN tab is page `1000`, a number
  `SettingsModel.SettingsPage` does not use; the tile's long press opens Settings with `{ index: 1000 }`.
- `VpnSettings.qml`: the VPN tab. Status (state, server, handshake, traffic, home network), key pair (generate on the
  tablet, public key as text; replacing it needs a second tap), server and tunnel fields with live validation
  (`VpnValidate.js`, the daemon's rules from `profile.rs` and `keys.rs`) and Save. The pre-shared key is never shown;
  an empty field keeps the saved one, and "Remove pre-shared key" removes it on the next Save. Test connection brings
  the tunnel up (only when off; on, connecting or error is only watched), waits up to 20 s for a handshake, reports it
  with the DNS servers or the reason, and takes down only a tunnel it started. Home networks: mark the current one, list
  and remove (information only). Advanced: kill switch, keepalive (25 s or off, saved on its own from the saved
  profile) and the USB SSH commands for the log, status, repair and uninstall. The QR code follows (docs/vpn/TASKS.md
  T17f).

Installed paths on the tablet (`tools/deploy.sh`, T18). The tile path carries the software version like the patch,
because the tile uses that version's xochitl types; T18 installs each version's tile next to the others:

| File | Path |
|---|---|
| `rm-vpn.qmd` | `/home/root/xovi/exthome/qt-resource-rebuilder/rm-vpn-3.29.1.0.qmd` |
| `VpnTile.qml` | `/home/root/xovi/exthome/rm-vpn/3.29.1.0/VpnTile.qml` |
| `VpnSettings.qml` | `/home/root/xovi/exthome/rm-vpn/3.29.1.0/VpnSettings.qml` |
| `VpnValidate.js` (used by the tab) | `/home/root/xovi/exthome/rm-vpn/3.29.1.0/VpnValidate.js` |
| `vpn-network.svg` (tile icon) | `/home/root/xovi/exthome/rm-vpn/3.29.1.0/vpn-network.svg` |
| `vpn-network-error.svg` (tile icon, error / failed command) | `/home/root/xovi/exthome/rm-vpn/3.29.1.0/vpn-network-error.svg` |
| `VpnFormat.js` (used by the tab) | `/home/root/xovi/exthome/rm-vpn/3.29.1.0/VpnFormat.js` |

The tile is loaded from disk instead of being inlined in the patch: if `VpnTile.qml` or `rm-vpn.so` is missing, the
Loader only logs an error and the stock panel keeps working. Importing `com.rmvpn` in the patch would break the whole
quick settings window instead.

The patch binds `windowNavigator` of the window's `BaseView` (`id: root`) to the tile. Polling (5 s) runs only
while the tile, or the VPN tab, and its window are visible.

## Tests

`tests/tst_vpntile.qml`, `tst_vpnsettings.qml` and `tst_vpnvalidate.qml` run the tile, the tab and the validation against test doubles of `RmVpn`, `QuickSettingsToggle` and `ark.controls` (`tests/stubs`), in CI job `qmd-test`:

    QT_QPA_PLATFORM=offscreen qmltestrunner -import tests/stubs -input tests

Applying the patch needs xochitl's QML, which is not in this repository (docs/vpn/XOVI-DEVICE.md). Check it by hand
after each change, with the QML carved from that version's `xochitl`:

    qmldiff apply-diffs --version 3.29.1.0 <qml root> <out> 3.29.1.0/rm-vpn.qmd

`<qml root>` holds the files at `qt/qml/xofm/modules/settings/qml/QuickSettingsWindow.qml` and
`qml/device/view/settings/Settings.qml`. The output must report `1 diff(s) applied` for each; with any other
`--version` nothing is written.

The Settings code is inlined into xochitl's `Settings.qml`, so a name that does not resolve there breaks the whole
Settings view, not just the VPN tab. `qmlformat` only checks the syntax, so for each new software version also check
in that version's `Settings.qml`:

- `import ark.tokens as ArkTokens` and `import ark.controls as ArkControls` are there.
- `showLabels` is a root property, used by the stock Back item in `settingsColumn`.
- `sidebarTimer`, `settingsSidebar`, `settingsColumn`, `settingsRepeater` and `payloadLoader` are ids in the file.
- `_selectedPage` is a `property int`, `onOpened` sets it straight from the `index` argument, and the
  `payloadLoader` switch returns `null` for an unknown page.
- `1000` is not a `SettingsModel.SettingsPage` value.

CI job `qmd-test` checks that the page number in `rm-vpn.qmd` and in `VpnTile.qml` match.
