// VpnSettings against test doubles of RmVpn and ark.controls (tests/stubs).
import QtQuick
import QtTest
import "../3.29.1.0"

TestCase {
    id: testCase
    name: "VpnSettings"
    width: 800
    height: 2000
    visible: true
    when: windowShown

    readonly property string key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="
    readonly property string otherKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI="

    Component {
        id: pageComponent
        VpnSettings {
            width: testCase.width
            height: testCase.height
        }
    }

    function makePage(props) {
        const page = createTemporaryObject(pageComponent, testCase);
        verify(page);
        for (const name in props)
            page.vpn[name] = props[name];
        page.vpn.calls = [];
        return page;
    }

    function textOf(page, name) { return findChild(page, name).text; }
    function input(page, name) { return findChild(page, name + "Input"); }
    function errorOf(page, name) { return findChild(page, name + "Error").text; }

    function validForm(page) {
        const values = { rmVpnEndpoint: "vpn.example.com:51820", rmVpnServerKey: key, rmVpnPsk: "",
                         rmVpnAddresses: "10.99.0.2/32", rmVpnDns: "10.99.0.1", rmVpnMtu: "" };
        for (const name in values)
            input(page, name).text = values[name];
    }

    function test_refreshes_and_polls_while_shown() {
        const page = createTemporaryObject(pageComponent, testCase);
        compare(page.vpn.calls, ["refresh", "listHomes"]);
        compare(page.vpn.pollIntervalMs, 5000);
        page.visible = false;
        compare(page.vpn.pollIntervalMs, 0);
        page.visible = true;
        compare(page.vpn.calls, ["refresh", "listHomes", "refresh", "listHomes"]);
        // A hidden window stops the polling although the page itself stays visible.
        testCase.Window.window.visible = false;
        verify(page.visible);
        compare(page.vpn.pollIntervalMs, 0);
        testCase.Window.window.visible = true;
        compare(page.vpn.pollIntervalMs, 5000);
    }

    function test_status() {
        const page = makePage({ state: "on", lastHandshakeSecs: 12, rxBytes: 2048, txBytes: 10, homeNetwork: true,
                                profile: { endpoint: "vpn.example.com:51820" } });
        compare(textOf(page, "rmVpnState"), "On");
        compare(textOf(page, "rmVpnServer"), "Server: vpn.example.com:51820");
        compare(textOf(page, "rmVpnHandshake"), "Last handshake: 12 s ago");
        compare(textOf(page, "rmVpnTraffic"), "Received 2.0 KiB · sent 10 B");
        compare(textOf(page, "rmVpnNetwork"), "Current network: home");
        page.vpn.state = "off";
        verify(!findChild(page, "rmVpnHandshake").visible);
        verify(!findChild(page, "rmVpnTraffic").visible);
    }

    function test_handshake_age_like_the_tile() {
        const page = makePage({ state: "on", lastHandshakeSecs: 7300 });
        compare(textOf(page, "rmVpnHandshake"), "Last handshake: 2 h ago");
    }

    function test_missing_profile_does_not_break_the_server_line() {
        const page = makePage({ hasProfile: true, profile: null });
        compare(textOf(page, "rmVpnServer"), "Server: ");
    }

    function test_error_state_shows_reason() {
        const page = makePage({ state: "error", reason: "no handshake for 400 s", lastHandshakeSecs: -1 });
        compare(textOf(page, "rmVpnState"), "Error: no handshake for 400 s");
        compare(textOf(page, "rmVpnHandshake"), "No handshake yet");
    }

    function test_generate_keys_and_show_public_key() {
        const page = makePage({ publicKey: "" });
        verify(!findChild(page, "rmVpnPublicKey").visible);
        mouseClick(findChild(page, "rmVpnGenerateKeys"));
        compare(page.vpn.calls, ["generateKeys"]);
        page.vpn.publicKey = key;
        verify(findChild(page, "rmVpnPublicKey").visible);
        compare(textOf(page, "rmVpnPublicKey"), key);
    }

    function test_public_key_qr_code() {
        const page = makePage({ publicKey: key, publicKeyQr: [] });
        const qr = findChild(page, "rmVpnPublicKeyQr");
        verify(!qr.visible);
        page.vpn.publicKeyQr = ["101", "010", "111"];
        verify(qr.visible);
        // 3 modules plus a 4-module quiet zone on each side, capped at 360 px.
        compare(qr.module, 32);
        tryCompare(qr, "width", 11 * 32);
        compare(qr.height, qr.width);
        compare(qr.darkRuns(), [[4, 4, 1], [6, 4, 1], [5, 5, 1], [4, 6, 3]]);
        // Pixels are not compared: in qmltestrunner grabImage of this nested item comes out offset by the margin.
        tryVerify(() => qr.available);
        // A status poll with the same rows does not repaint.
        const spy = createTemporaryQmlObject("import QtTest; SignalSpy { signalName: \"matrixChanged\" }", testCase);
        spy.target = qr;
        page.vpn.publicKeyQr = ["101", "010", "111"];
        page.vpn.changed();
        compare(spy.count, 0);
        page.vpn.publicKey = "";
        verify(!qr.visible);
    }

    function test_version_in_advanced() {
        const page = makePage({ version: "" });
        verify(!findChild(page, "rmVpnVersion").visible);
        page.vpn.version = "0.1.0";
        verify(findChild(page, "rmVpnVersion").visible);
        compare(textOf(page, "rmVpnVersion"), "VPN service version: 0.1.0");
    }

    function test_replacing_keys_needs_a_second_tap() {
        const page = makePage({ publicKey: key });
        const button = findChild(page, "rmVpnGenerateKeys");
        mouseClick(button);
        compare(page.vpn.calls, []);
        verify(findChild(page, "rmVpnReplaceWarning").visible);
        mouseClick(button);
        compare(page.vpn.calls, ["generateKeys"]);
        verify(!findChild(page, "rmVpnReplaceWarning").visible);
    }

    function test_replace_confirmation_is_disarmed_data() {
        return [
            { tag: "key changed", disarm: page => { page.vpn.publicKey = testCase.otherKey; } },
            { tag: "page hidden", disarm: page => { page.visible = false; page.visible = true; } },
            { tag: "daemon gone", disarm: page => { page.vpn.state = "unavailable"; page.vpn.state = "off"; } },
            { tag: "timeout", disarm: page => { wait(5500); } },
        ];
    }

    function test_replace_confirmation_is_disarmed(data) {
        const page = makePage({ publicKey: key });
        const button = findChild(page, "rmVpnGenerateKeys");
        mouseClick(button);
        verify(findChild(page, "rmVpnReplaceWarning").visible);
        data.disarm(page);
        verify(!findChild(page, "rmVpnReplaceWarning").visible);
        page.vpn.calls = [];
        mouseClick(button);
        // The tap only arms it again.
        compare(page.vpn.calls, []);
    }

    function test_form_ignores_missing_profile() {
        const page = makePage({ hasProfile: true, profile: null });
        page.vpn.changed();
        compare(input(page, "rmVpnEndpoint").text, "");
        compare(findChild(page, "rmVpnPsk").hint, "");
        verify(findChild(page, "rmVpnSaveHint").visible);
        // Typed text wins over a profile that arrives later.
        input(page, "rmVpnEndpoint").text = "typed.example.com:51820";
        page.vpn.profile = { endpoint: "vpn.example.com:51820" };
        page.vpn.changed();
        compare(input(page, "rmVpnEndpoint").text, "typed.example.com:51820");
    }

    function test_live_validation_while_typing() {
        const page = makePage({ hasProfile: false });
        compare(errorOf(page, "rmVpnEndpoint"), "");
        input(page, "rmVpnEndpoint").text = "vpn.example.com";
        verify(errorOf(page, "rmVpnEndpoint").startsWith("Use host:port"));
        input(page, "rmVpnEndpoint").text = "vpn.example.com:51820";
        compare(errorOf(page, "rmVpnEndpoint"), "");
    }

    function test_save_sends_the_profile() {
        const page = makePage({ hasProfile: false });
        const save = findChild(page, "rmVpnSave");
        verify(!save.enabled);
        validForm(page);
        input(page, "rmVpnPsk").text = key;
        input(page, "rmVpnAddresses").text = "10.99.0.2/32, fd00:99::2/128";
        verify(save.enabled);
        mouseClick(save);
        compare(page.vpn.calls, ["setProfile"]);
        compare(page.vpn.sentProfile.endpoint, "vpn.example.com:51820");
        compare(page.vpn.sentProfile.preshared_key, key);
        compare(page.vpn.sentProfile.addresses, ["10.99.0.2/32", "fd00:99::2/128"]);
        compare(page.vpn.sentProfile.mtu, "");
        verify(input(page, "rmVpnPsk").inputMethodHints & Qt.ImhSensitiveData);
        verify(!findChild(page, "rmVpnSaveHint").visible);
        // A status poll answering first is not the save's outcome.
        page.vpn.changed();
        page.vpn.commandSucceeded("generate_keys");
        verify(!save.enabled);
        page.vpn.commandSucceeded("set_profile");
        compare(findChild(page, "rmVpnFailure").text, "Profile saved");
        // The pre-shared key is not kept in the page once the daemon has it.
        compare(input(page, "rmVpnPsk").text, "");
    }

    function test_save_failure_is_shown() {
        const page = makePage({ hasProfile: false });
        validForm(page);
        input(page, "rmVpnPsk").text = key;
        mouseClick(findChild(page, "rmVpnSave"));
        page.vpn.commandFailed("invalid_profile", "endpoint: port must be 1-65535", "set_profile");
        compare(findChild(page, "rmVpnFailure").text, "endpoint: port must be 1-65535");
        page.vpn.changed();
        compare(findChild(page, "rmVpnFailure").text, "endpoint: port must be 1-65535");
        // Kept for the retry, which ends when the daemon goes away without an answer.
        compare(input(page, "rmVpnPsk").text, key);
        mouseClick(findChild(page, "rmVpnSave"));
        page.vpn.state = "unavailable";
        verify(!page.savePending);
    }

    function test_form_filled_once_from_saved_profile() {
        const page = makePage({ hasProfile: false });
        page.vpn.hasProfile = true;
        page.vpn.profile = { endpoint: "vpn.example.com:51820", server_public_key: key, has_preshared_key: true,
                             addresses: ["10.99.0.2/32"], dns: ["10.99.0.1"], mtu: null };
        page.vpn.changed();
        compare(input(page, "rmVpnAddresses").text, "10.99.0.2/32");
        // No custom MTU leaves the field empty (the daemon's default), not "null".
        compare(input(page, "rmVpnMtu").text, "");
        verify(findChild(page, "rmVpnSave").enabled);
        // The saved key is never sent back, so the page says an empty field keeps it.
        compare(findChild(page, "rmVpnPsk").hint, "A pre-shared key is saved and kept. Type a new one to replace it.");
        input(page, "rmVpnDns").text = "10.99.0.53";
        page.vpn.changed();
        compare(input(page, "rmVpnDns").text, "10.99.0.53");
    }

    function savedPskPage() {
        const page = makePage({ hasProfile: true, profile: { endpoint: "vpn.example.com:51820", server_public_key: key,
                                has_preshared_key: true, addresses: ["10.99.0.2/32"], dns: ["10.99.0.1"], mtu: null } });
        page.vpn.changed();
        return page;
    }

    function test_save_keeps_the_saved_psk() {
        const page = savedPskPage();
        input(page, "rmVpnDns").text = "10.99.0.53";
        mouseClick(findChild(page, "rmVpnSave"));
        compare(page.vpn.sentProfile.dns, ["10.99.0.53"]);
        // Empty: rm-vpn.so leaves it out and the daemon keeps the saved key.
        compare(page.vpn.sentProfile.preshared_key, "");
        compare(page.vpn.sentProfile.remove_preshared_key, false);
    }

    function test_remove_psk_on_save() {
        const page = savedPskPage();
        const remove = findChild(page, "rmVpnRemovePsk");
        verify(remove.visible);
        compare(remove.text, "Remove pre-shared key");
        mouseClick(remove);
        compare(remove.text, "Keep pre-shared key");
        compare(findChild(page, "rmVpnPsk").hint, "The saved pre-shared key is removed when you save.");
        // Nothing is sent before Save, and the choice can be undone.
        compare(page.vpn.calls, []);
        mouseClick(remove);
        verify(!page.removePsk);
        mouseClick(remove);
        mouseClick(findChild(page, "rmVpnSave"));
        compare(page.vpn.sentProfile.remove_preshared_key, true);
        verify(!remove.enabled);
        // A failed save keeps the choice for the retry.
        page.vpn.commandFailed("bad_request", "dns: entry 1: must be a unicast IP address", "set_profile");
        verify(page.removePsk);
        mouseClick(findChild(page, "rmVpnSave"));
        page.vpn.commandSucceeded("set_profile");
        verify(!page.removePsk);
        page.vpn.profile = Object.assign({}, page.vpn.profile, { has_preshared_key: false });
        verify(!remove.visible);
        compare(findChild(page, "rmVpnPsk").hint, "");
    }

    function test_typed_psk_replaces_instead_of_removing() {
        const page = savedPskPage();
        mouseClick(findChild(page, "rmVpnRemovePsk"));
        input(page, "rmVpnPsk").text = otherKey;
        verify(!findChild(page, "rmVpnRemovePsk").visible);
        compare(findChild(page, "rmVpnPsk").hint, "");
        mouseClick(findChild(page, "rmVpnSave"));
        compare(page.vpn.sentProfile.preshared_key, otherKey);
        compare(page.vpn.sentProfile.remove_preshared_key, false);
        // Clearing the field again keeps the saved key rather than bringing the removal back.
        input(page, "rmVpnPsk").text = "";
        compare(findChild(page, "rmVpnPsk").hint, "A pre-shared key is saved and kept. Type a new one to replace it.");
    }

    function test_removal_is_disarmed_when_the_saved_profile_changes_data() {
        return [
            { tag: "key removed elsewhere", change: { has_preshared_key: false } },
            // Another client saved (for example a .conf import): the key may be a new one.
            { tag: "profile replaced", change: { endpoint: "other.example.com:51820" } },
        ];
    }

    function test_removal_is_disarmed_when_the_saved_profile_changes(data) {
        const page = savedPskPage();
        mouseClick(findChild(page, "rmVpnRemovePsk"));
        verify(page.removePsk);
        // A status poll with the same profile keeps the choice.
        page.vpn.profile = Object.assign({}, page.vpn.profile);
        page.vpn.changed();
        verify(page.removePsk);
        page.vpn.profile = Object.assign({}, page.vpn.profile, data.change);
        page.vpn.changed();
        verify(!page.removePsk);
    }

    function test_new_server_key_asks_about_the_saved_psk() {
        const page = savedPskPage();
        input(page, "rmVpnServerKey").text = otherKey;
        verify(findChild(page, "rmVpnPsk").hint.startsWith("The saved pre-shared key belongs to the old server"));
        verify(findChild(page, "rmVpnRemovePsk").visible);
        input(page, "rmVpnServerKey").text = key;
        compare(findChild(page, "rmVpnPsk").hint, "A pre-shared key is saved and kept. Type a new one to replace it.");
    }

    function test_remove_psk_needs_the_daemon() {
        const page = savedPskPage();
        page.vpn.state = "unavailable";
        verify(!findChild(page, "rmVpnRemovePsk").enabled);
    }

    function testPage(props, timeoutMs) {
        const page = makePage(Object.assign({ hasProfile: true, profile: { dns: ["10.99.0.1"] } }, props));
        if (timeoutMs)
            page.testTimeoutMs = timeoutMs;
        mouseClick(findChild(page, "rmVpnTest"));
        return page;
    }

    function test_test_brings_the_tunnel_up_and_down() {
        const page = testPage({ state: "off" });
        compare(page.vpn.calls, ["up"]);
        const button = findChild(page, "rmVpnTest");
        verify(!button.enabled);
        compare(button.text, "Testing…");
        compare(page.vpn.pollIntervalMs, 1000);
        // A poll answering before `up` still shows the old state.
        page.vpn.changed();
        verify(page.testing);
        page.vpn.commandSucceeded("up");
        page.vpn.state = "connecting";
        page.vpn.changed();
        verify(page.testing);
        page.vpn.state = "on";
        page.vpn.lastHandshakeSecs = 3;
        page.vpn.changed();
        compare(textOf(page, "rmVpnTestResult"), "Connected: last handshake 3 s ago. DNS: 10.99.0.1.");
        compare(page.vpn.calls, ["up", "down"]);
        verify(button.enabled);
        compare(page.vpn.pollIntervalMs, 5000);
    }

    function test_test_reports_current_handshake_when_on() {
        const page = testPage({ state: "on", lastHandshakeSecs: 90, profile: {} });
        compare(page.vpn.calls, []);
        verify(!page.testing);
        compare(textOf(page, "rmVpnTestResult"), "Connected: last handshake 1 min ago.");
    }

    function test_test_leaves_a_tunnel_the_user_started_data() {
        return [{ tag: "connecting", state: "connecting" }, { tag: "on without handshake", state: "on" },
                // A stale handshake with the kill switch on: turning it off would drop the leak protection.
                { tag: "error", state: "error" }];
    }

    function test_test_leaves_a_tunnel_the_user_started(data) {
        const page = testPage({ state: data.state });
        page.vpn.state = "error";
        page.vpn.reason = "no handshake for 400 s";
        page.vpn.changed();
        compare(textOf(page, "rmVpnTestResult"), "Failed: no handshake for 400 s");
        compare(page.vpn.calls, []);
    }

    function test_test_failures_data() {
        return [
            { tag: "error", act: page => { page.vpn.commandSucceeded("up"); page.vpn.state = "error";
                                           page.vpn.changed(); },
              result: "Failed", calls: ["up", "down"] },
            { tag: "up rejected", act: page => { page.vpn.commandFailed("no_profile", "no profile saved", "up"); },
              result: "Failed: no profile saved", calls: ["up"] },
            { tag: "turned off elsewhere", act: page => { page.vpn.commandSucceeded("up"); page.vpn.state = "connecting";
                                                          page.vpn.changed(); page.vpn.state = "off";
                                                          page.vpn.changed(); },
              result: "Test stopped: the VPN went off.", calls: ["up", "down"] },
            { tag: "timeout", act: page => { page.vpn.commandSucceeded("up"); page.vpn.state = "on";
                                             wait(1300); },
              result: "Failed: no handshake with the server within 1 s.", calls: ["up", "down"], timeoutMs: 1000 },
        ];
    }

    function test_test_failures(data) {
        const page = testPage({ state: "off" }, data.timeoutMs);
        data.act(page);
        verify(!page.testing);
        compare(textOf(page, "rmVpnTestResult"), data.result);
        compare(page.vpn.calls, data.calls);
    }

    function test_test_ignores_a_stale_off_after_up() {
        const page = testPage({ state: "off" });
        page.vpn.commandSucceeded("up");
        // A `changed` without a new status still shows the state from before `up`.
        page.vpn.changed();
        verify(page.testing);
    }

    function test_up_acknowledged_after_a_failure_is_taken_down() {
        const page = testPage({ state: "off" });
        page.vpn.commandFailed("client:unreachable", "the VPN service did not answer", "status");
        verify(!page.testing);
        compare(page.vpn.calls, ["up"]);
        page.vpn.commandSucceeded("up");
        compare(page.vpn.calls, ["up", "down"]);
        compare(textOf(page, "rmVpnTestResult"), "Failed: the VPN service did not answer");
        page.vpn.commandSucceeded("up");
        compare(page.vpn.calls, ["up", "down"]);
    }

    function test_test_waits_for_a_save() {
        const page = makePage({ hasProfile: false });
        validForm(page);
        mouseClick(findChild(page, "rmVpnSave"));
        page.vpn.hasProfile = true;
        verify(!findChild(page, "rmVpnTest").enabled);
        page.vpn.commandSucceeded("set_profile");
        verify(findChild(page, "rmVpnTest").enabled);
    }

    function test_test_needs_a_saved_profile() {
        const page = makePage({ hasProfile: false });
        verify(!findChild(page, "rmVpnTest").enabled);
    }

    function test_home_networks() {
        const page = makePage({ homes: [] });
        verify(findChild(page, "rmVpnNoHomes").visible);
        mouseClick(findChild(page, "rmVpnMarkHome"));
        compare(page.vpn.calls, ["markHome"]);
        page.vpn.homeNetwork = true;
        verify(!findChild(page, "rmVpnMarkHome").enabled);
        page.vpn.homes = [{ gateway_ipv4: "192.168.1.1", gateway_mac: "02:00:00:00:00:01", ssid: "Home" },
                          { gateway_ipv4: "10.0.0.1", gateway_mac: "02:00:00:00:00:02", ssid: null }];
        verify(!findChild(page, "rmVpnNoHomes").visible);
        compare(textOf(page, "rmVpnHome0"), "Home (gateway 192.168.1.1, 02:00:00:00:00:01)");
        compare(textOf(page, "rmVpnHome1"), "Gateway 10.0.0.1, 02:00:00:00:00:02");
        page.vpn.calls = [];
        mouseClick(findChild(page, "rmVpnRemoveHome1"));
        compare(page.vpn.calls, ["removeHome 10.0.0.1 02:00:00:00:00:02 "]);
        // Information only: neither marking nor removing a home touches the tunnel.
        verify(page.vpn.calls.every(c => c !== "up" && c !== "down"));
    }

    function test_kill_switch() {
        const page = makePage({});
        const button = findChild(page, "rmVpnToggleKillSwitch");
        compare(button.text, "Turn kill switch on");
        mouseClick(button);
        compare(page.vpn.calls, ["setKillSwitch true"]);
        // Shown at once, and off until the status reports it, so a second tap does not resend the same value.
        verify(textOf(page, "rmVpnKillSwitch").startsWith("Kill switch: on."));
        verify(!button.enabled);
        page.vpn.commandSucceeded("set_kill_switch");
        compare(textOf(page, "rmVpnFailure"), "Kill switch turned on");
        page.vpn.changed();
        verify(!button.enabled);
        page.vpn.killSwitch = true;
        page.vpn.changed();
        verify(button.enabled);
        page.vpn.calls = [];
        mouseClick(button);
        compare(page.vpn.calls, ["setKillSwitch false"]);
        // A failed status poll does not end it; a failed set_kill_switch does.
        page.vpn.commandFailed("client:too_long", "", "status");
        verify(!button.enabled);
        page.vpn.commandFailed("store_failed", "cannot write the settings", "set_kill_switch");
        verify(button.enabled);
        compare(button.text, "Turn kill switch off");
        page.vpn.state = "unavailable";
        verify(!button.enabled);
    }

    readonly property var savedProfile: ({ endpoint: "vpn.example.com:51820", server_public_key: key,
                                           has_preshared_key: true, addresses: ["10.99.0.2/32"], dns: ["10.99.0.1"],
                                           mtu: 1420, persistent_keepalive: null })

    function test_keepalive_sends_the_saved_profile_only() {
        const page = makePage({ profile: savedProfile });
        const toggle = findChild(page, "rmVpnToggleKeepalive");
        // Unsaved edits, a typed pre-shared key among them, are neither sent nor cleared by a keepalive change.
        input(page, "rmVpnEndpoint").text = "other.example.com:51820";
        input(page, "rmVpnPsk").text = otherKey;
        compare(toggle.text, "Turn keepalive on (25 s)");
        mouseClick(toggle);
        compare(page.vpn.calls, ["setProfile"]);
        // The same types as Save sends (text).
        compare(page.vpn.sentProfile, { endpoint: "vpn.example.com:51820", server_public_key: key,
                                        addresses: ["10.99.0.2/32"], dns: ["10.99.0.1"], mtu: "1420",
                                        persistent_keepalive: "25" });
        verify(!findChild(page, "rmVpnSave").enabled);
        verify(!findChild(page, "rmVpnRemovePsk").enabled);
        // A failed status poll leaves the keepalive save pending.
        page.vpn.commandFailed("client:unreachable", "the VPN service did not answer", "status");
        verify(!findChild(page, "rmVpnSave").enabled);
        page.vpn.commandSucceeded("set_profile");
        compare(page.notice, "Keepalive saved");
        compare(input(page, "rmVpnPsk").text, otherKey);
        // Until a status shows the new profile, the page shows the value sent and the toggle waits for it.
        compare(textOf(page, "rmVpnKeepalive"),
                "Keepalive: every 25 s. Keeps the tunnel open behind NAT; uses more battery.");
        page.vpn.changed();
        verify(!toggle.enabled);
        page.vpn.profile = Object.assign({}, savedProfile, { persistent_keepalive: 25 });
        page.vpn.changed();
        verify(toggle.enabled);
        compare(toggle.text, "Turn keepalive off");
        mouseClick(toggle);
        compare(page.vpn.sentProfile.persistent_keepalive, "");
        page.vpn.commandFailed("store_failed", "cannot write the profile", "set_profile");
        verify(toggle.enabled);
        compare(toggle.text, "Turn keepalive off");
        compare(textOf(page, "rmVpnFailure"), "cannot write the profile");
    }

    function test_save_right_after_a_keepalive_change_keeps_it() {
        const page = makePage({ profile: savedProfile });
        page.vpn.changed();
        mouseClick(findChild(page, "rmVpnToggleKeepalive"));
        page.vpn.commandSucceeded("set_profile");
        // The status still has the old profile.
        mouseClick(findChild(page, "rmVpnSave"));
        compare(page.vpn.sentProfile.persistent_keepalive, "25");
        compare(page.vpn.sentProfile.mtu, "1420");
    }

    function test_keepalive_keeps_a_pending_psk_removal() {
        const page = makePage({ profile: savedProfile });
        page.vpn.changed();
        mouseClick(findChild(page, "rmVpnRemovePsk"));
        verify(page.removePsk);
        mouseClick(findChild(page, "rmVpnToggleKeepalive"));
        page.vpn.commandSucceeded("set_profile");
        page.vpn.profile = Object.assign({}, savedProfile, { persistent_keepalive: 25 });
        page.vpn.changed();
        verify(page.removePsk);
    }

    function test_keepalive_needs_a_profile() {
        const page = makePage({ hasProfile: false, profile: ({}) });
        verify(!findChild(page, "rmVpnToggleKeepalive").enabled);
        page.setKeepalive(true);
        compare(page.vpn.calls, []);
    }

    function test_save_keeps_the_keepalive() {
        const page = makePage({ profile: Object.assign({}, savedProfile, { persistent_keepalive: 25 }) });
        page.vpn.changed();
        mouseClick(findChild(page, "rmVpnSave"));
        compare(page.vpn.sentProfile.persistent_keepalive, "25");
        page.vpn.profile = savedProfile;
        page.savePending = false;
        mouseClick(findChild(page, "rmVpnSave"));
        compare(page.vpn.sentProfile.persistent_keepalive, "");
    }

    function test_repair_and_uninstall_are_cli_commands() {
        const page = makePage({ state: "unavailable" });
        // Shown also without the daemon: that is when repair is needed.
        compare(textOf(page, "rmVpnCommand0"), "journalctl -u rm-vpnd.service");
        compare(textOf(page, "rmVpnCommand2"), "/home/root/rm-plugins/vpn/bin/rm-vpn repair");
        compare(textOf(page, "rmVpnCommand3"), "/home/root/rm-plugins/vpn/bin/rm-vpn uninstall");
    }

    function test_failure_shown_until_next_action() {
        const page = makePage({ publicKey: "" });
        page.vpn.commandFailed("store_failed", "cannot write the key file", "generate_keys");
        compare(textOf(page, "rmVpnFailure"), "cannot write the key file");
        page.vpn.commandFailed("client:unreachable", "", "status");
        compare(textOf(page, "rmVpnFailure"), "client:unreachable");
        mouseClick(findChild(page, "rmVpnGenerateKeys"));
        compare(textOf(page, "rmVpnFailure"), "");
    }

    function test_commands_disabled_without_daemon() {
        const page = makePage({ state: "unavailable", hasProfile: false });
        validForm(page);
        verify(!findChild(page, "rmVpnSave").enabled);
        compare(textOf(page, "rmVpnState"), "VPN service not running");
        verify(!findChild(page, "rmVpnNetwork").visible);
        mouseClick(findChild(page, "rmVpnGenerateKeys"));
        compare(page.vpn.calls, []);
    }
}
