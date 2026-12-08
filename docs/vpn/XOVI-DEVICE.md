# xovi on 3.29.1.0: install notes and QML map (T14)

Done on a real Paper Pro: `IMG_VERSION="3.29.1.0"`, kernel `6.12.49+git-imx8mm-ferrari-geadc2c7b4701`
(matches `firmware.toml`). `/etc/version` is only a build timestamp, so read the software version from
`/etc/os-release`.

The xochitl QML itself is reMarkable's proprietary source and is **not** in this repo. Only resource paths and
object names are recorded here.

## Install steps (input for the T20 guide)

1. Download `xovi-aarch64.tar.gz` from the `rm-xovi-extensions` releases (not the `xovi` repo: its releases carry only
   `xovi-aarch64.so`, and `xovi/start` then fails with "No such file or directory"). Stable v19 was used.
2. Extract into `/home/root`: `tar -xzvf xovi-aarch64.tar.gz -C /home/root`. This includes qt-resource-rebuilder, so no
   separate install.
3. Run `xovi/rebuild_hashtable`. It needs the device password, takes a while and must be **re-run after every
   firmware update**. Output: `/home/root/xovi/exthome/qt-resource-rebuilder/hashtab`.
4. `xovi/start` starts xochitl with xovi. `xovi/stock` returns to stock without a reboot. A reboot also returns to
   stock. Never make xovi start on boot (an encrypted tablet can bootloop).
5. Community patches (`.qmd`) go in `/home/root/xovi/exthome/qt-resource-rebuilder/`; clear the qml cache after
   `.qrr` changes.

## Dumping the QML

qt-resource-rebuilder has no dump facility: its only environment switch is `QMLDIFF_HASHTAB_CREATE`, and the hashtab
holds hashes, not source. The source was recovered by copying `/usr/bin/xochitl` to a PC and carving the embedded
Qt resources: plain text resources, plus zstd frames (about 800 in this build, 593 QML files found). Resources are
stored without names, so files were identified by content. Do this per firmware version when writing patches.

## Quick settings (T16)

- Resource: `/qt/qml/xofm/modules/settings/qml/QuickSettingsWindow.qml` (root `BaseView`).
- It lists `labels`, `grids` and `columns` through three `Repeater`s whose delegate is `WidgetLoader`. The toggles are
  therefore supplied as widgets by the application, not instantiated by name in QML. A VPN tile needs a new
  widget entry for `grids`, or a patch to `QuickSettingsWindow.qml`.
- Toggle shape (airplane, screen share and orientation lock all follow it): root type `QuickSettingsToggle` (module
  `xofm.libs.settings`, resource `/qt/qml/xofm/libs/settings/qml/QuickSettingsToggle.qml`) with `id: root`,
  `iconSource` (`qrc:/ark/icons/<name>`), `onClicked` and optionally `onPressAndHold`.
- Airplane mode is also shown as a cell in the Settings General page (`secureSettings.airplaneMode`).

## Settings (T17)

- Container: the `FocusScope` that holds `settingsSidebar`, `settingsRepeater` and `payloadLoader`.
- Sidebar entries come from a `SettingsModel` (`model.title`, `model.icon`, `model.page`, `model.visible`) via an
  `ArkControls.SidebarItem` delegate; icons are `qrc:/ark/icons/<model.icon>`.
- The page is picked by a `switch` on `SettingsModel.SettingsPage` (`General`, `Wifi`, `Cloud`, `Security`,
  `Display`, `Accessibility`, `Help`, `Developer`, `Experimental`) into `Component`s (`general`, `wifi`, `cloud`,
  `lockScreen`, `display`, `accessibility`, `help`) loaded by `payloadLoader`.
- The model's definition was not found among the QML files, so it is probably a C++ type. A VPN tab then needs a
  patch that adds a `SidebarItem` next to `settingsRepeater` (or a model row if a hook exists), one more `case` in
  the `switch` and a new `Component` for the page. Verify this on the device first.
- Page resources: `/qml/device/view/settings/{General,Security,Help,Account,Battery,Display,Storage,Cloud,Accessibility}.qml`
  and `SidebarItem.qml`; window: `/qt/qml/xofm/modules/settings/qml/SettingsWindow.qml`.

## Open points for T16 / T17

- Quick settings widgets are registered in C++ (`xofm::gui::WidgetAdder::addWidgetGroup` with
  `QuickSettingsToggle`/`Grid`/`Column`/`Info`; resources `qml/quicksettings/ToggleGrid.qml`, a two-column
  `GridLayout` over `toggles`, and `AirplaneToggle.qml`). In `QuickSettingsWindow.qml` the `grids` Repeater sits in
  `BaseView > Item (contentItem) > Background > ColumnLayout#_layout > ColumnLayout#_toggleGrid`; T16 patches there.
  The `BaseView` has `id: root` and a `windowNavigator` (`open(path[, args])`, `close([path])`).
- API the T16 tile uses, each seen in stock QML: `QuickSettingsToggle` `iconSource`, `selected`, `enabled`,
  `onClicked`, `onPressAndHold` (orientation lock toggle); `ArkControls.Label` `accessibility`, `elide` (Wi-Fi info);
  `ArkControls.Values.spacing.small` (`ToggleGrid.qml`); icon `qrc:/ark/icons/padlock`.
- `SettingsModel` was not found in QML, so T17 adds no model row. It inserts a `SidebarItem` and a page `Loader` into
  `/qml/device/view/settings/Settings.qml` (resource name found next to `General.qml`, `Cloud.qml` and `Security.qml`).
- Neither tile nor tab was tested on the device yet: xovi only starts with the stock UI so far.
