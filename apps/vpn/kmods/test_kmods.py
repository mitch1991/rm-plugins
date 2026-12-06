"""Unit tests for kmods.py. Run: python3 -m unittest discover -s apps/vpn/kmods"""

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

import kmods

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "firmware.toml")) as _f:
    FIRMWARE = _f.read()

STOCK = """\
CONFIG_LOCALVERSION="-x"
CONFIG_HZ=250
CONFIG_NET=y
# CONFIG_TUN is not set
CONFIG_CRYPTO_LIB_CHACHA=m
"""


class FirmwareEntry(unittest.TestCase):
    def test_reads_repo_entry(self):
        entry = kmods.firmware_entry(FIRMWARE, "3.29.1.0")
        self.assertEqual(entry["device"], "ferrari")
        self.assertEqual(entry["uname_r"], "6.12.49+git-imx8mm-ferrari-geadc2c7b4701")
        with self.assertRaisesRegex(kmods.KmodsError, "no firmware.toml entry"):
            kmods.firmware_entry(FIRMWARE, "3.29.1.0", "other")
        with self.assertRaisesRegex(kmods.KmodsError, "duplicate entries"):
            kmods.firmware_entry(FIRMWARE + FIRMWARE, "3.29.1.0", "ferrari")


class ConfigDiff(unittest.TestCase):
    def diff(self, build, allow=("CONFIG_TUN",)):
        return kmods.config_diff(kmods.parse_config(STOCK), kmods.parse_config(build), set(allow))

    def test_allowlisted_new_module_and_new_option_left_off(self):
        build = STOCK.replace("# CONFIG_TUN is not set", "CONFIG_TUN=m") + "# CONFIG_WIREGUARD_DEBUG is not set\n"
        self.assertEqual(self.diff(build), ["CONFIG_TUN"])

    def test_rejected_changes(self):
        cases = {
            "CONFIG_TUN: stock n -> build m": (STOCK.replace("# CONFIG_TUN is not set", "CONFIG_TUN=m"), ()),
            "CONFIG_TUN: stock n -> build y": (STOCK.replace("# CONFIG_TUN is not set", "CONFIG_TUN=y"), None),
            "CONFIG_CRYPTO_LIB_CHACHA: stock m -> build y": (STOCK.replace("CHACHA=m", "CHACHA=y"), None),
            "CONFIG_HZ: stock 250 -> build 300": (STOCK.replace("HZ=250", "HZ=300"), None),
            "CONFIG_DEFAULT_HOSTNAME": (STOCK + 'CONFIG_DEFAULT_HOSTNAME="x"\n', None),
            "CONFIG_DST_CACHE: stock n -> build y": (STOCK + "CONFIG_DST_CACHE=y\n", None),
        }
        for message, (build, allow) in cases.items():
            with self.subTest(message), self.assertRaisesRegex(kmods.KmodsError, message):
                self.diff(build) if allow is None else self.diff(build, allow)

    def test_localversion_is_the_only_exception(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(self.diff(STOCK.replace('"-x"', '""')), [])
        self.assertIn("ignoring CONFIG_LOCALVERSION", err.getvalue())

    def test_allowlist_syntax(self):
        self.assertEqual(kmods.parse_allowlist("# c\nTUN  # tun\n\nWIREGUARD\n"), {"CONFIG_TUN", "CONFIG_WIREGUARD"})
        with self.assertRaises(kmods.KmodsError):
            kmods.parse_allowlist("CONFIG_TUN=m\n")


class Modules(unittest.TestCase):
    def test_modinfo_and_vermagic(self):
        info = kmods.parse_modinfo(b"name=wireguard\0depends=a,b\0vermagic=v1\0\0\0")
        self.assertEqual(info, {"name": ["wireguard"], "depends": ["a,b"], "vermagic": ["v1"]})
        kmods.check_vermagic({"a.ko": info}, "v1")
        with self.assertRaisesRegex(kmods.KmodsError, "b.ko"):
            kmods.check_vermagic({"a.ko": {"vermagic": ["v1"]}, "b.ko": {"vermagic": ["v2"]}}, "v1")
        with self.assertRaisesRegex(kmods.KmodsError, "<none>"):
            kmods.check_vermagic({"a.ko": {}}, "v1")

    def test_makefile_symbols(self):
        mk = "obj-$(CONFIG_A) += x.o \\\n\ty.o\nobj-$(CONFIG_B) := wireguard.o\nobj-y += z.o\n"
        self.assertEqual(kmods.makefile_symbols(mk, "y.o"), {"CONFIG_A"})
        self.assertEqual(kmods.makefile_symbols(mk, "wireguard.o"), {"CONFIG_B"})
        self.assertEqual(kmods.makefile_symbols(mk, "z.o"), set())

    def test_load_order(self):
        mods = {"wireguard": ["udp_tunnel", "libchacha"], "udp_tunnel": [], "libchacha": [], "tun": []}
        self.assertEqual(kmods.load_order(mods, ["tun", "wireguard"]), ["tun", "udp_tunnel", "libchacha", "wireguard"])
        with self.assertRaisesRegex(kmods.KmodsError, "x .*not built"):
            kmods.load_order({"a": ["x"]}, ["a"])
        with self.assertRaisesRegex(kmods.KmodsError, "cycle"):
            kmods.load_order({"a": ["b"], "b": ["a"]}, ["a"])

    def test_classify(self):
        stock = kmods.parse_config(STOCK)
        symbols = {"libchacha": "CONFIG_CRYPTO_LIB_CHACHA", "tun": "CONFIG_TUN", "x": "CONFIG_NET"}
        self.assertEqual(kmods.classify(["libchacha", "tun"], symbols, stock, {"CONFIG_TUN"}),
                         [("libchacha", "stock"), ("tun", "shipped")])
        with self.assertRaisesRegex(kmods.KmodsError, "neither"):
            kmods.classify(["x"], symbols, stock, {"CONFIG_TUN"})


def symvers(*lines):
    return "".join("\t".join(line) + "\n" for line in lines)


def versions(**crcs):
    return b"".join(kmods.VERSION_ENTRY.pack(crc, name.encode()) for name, crc in crcs.items())


VMLINUX = [("0x00000001", "rtnl_unlock", "vmlinux", "EXPORT_SYMBOL", ""),
           ("0x00000002", "ce_aes_mac_update", "vmlinux", "EXPORT_SYMBOL", "CRYPTO_INTERNAL")]
CURVE = ("0x00000003", "curve25519_generic", "lib/crypto/libcurve25519-generic", "EXPORT_SYMBOL", "")
UDP = ("0x00000004", "udp_sock_create4", "net/ipv4/udp_tunnel", "EXPORT_SYMBOL", "")
# Stands in for objcopy -O binary --only-section=S <ko> <out>: the fake .ko files hold their sections as hex in JSON.
STUB_OBJCOPY = f"""#!{sys.executable}
import json, sys
with open(sys.argv[4]) as f:
    data = json.load(f).get(sys.argv[3].split("=", 1)[1], "")
with open(sys.argv[5], "wb") as f:
    f.write(bytes.fromhex(data))
"""


class Symvers(unittest.TestCase):
    def test_parsers(self):
        self.assertEqual(kmods.parse_versions(versions(rtnl_unlock=0xdeadbeef), "a.ko"), {"rtnl_unlock": 0xdeadbeef})
        with self.assertRaisesRegex(kmods.KmodsError, "a.ko: __versions is 65 bytes"):
            kmods.parse_versions(b"\0" * 65, "a.ko")
        with self.assertRaisesRegex(kmods.KmodsError, "a.ko: .*not ASCII"):
            kmods.parse_versions(kmods.VERSION_ENTRY.pack(1, b"\xff"), "a.ko")
        self.assertEqual(kmods.parse_symvers(symvers(*VMLINUX)), set(VMLINUX))
        with self.assertRaisesRegex(kmods.KmodsError, "line 2"):
            kmods.parse_symvers(symvers(VMLINUX[0]) + "0x1\trtnl_lock\tvmlinux\tEXPORT_SYMBOL\t\n")


class Deps(unittest.TestCase):
    """cmd_deps through main() on a fake kernel tree, with a stub objcopy."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.objcopy = self.write("objcopy", STUB_OBJCOPY)
        os.chmod(self.objcopy, 0o755)
        self.write("src/drivers/net/Makefile", "obj-$(CONFIG_TUN) += tun.o\n")
        self.write("src/drivers/net/wireguard/Makefile", "obj-$(CONFIG_WIREGUARD) := wireguard.o\n")
        self.write("src/net/ipv4/Makefile", "obj-$(CONFIG_NET_UDP_TUNNEL) += \\\n\tudp_tunnel.o\n")
        self.write("src/lib/crypto/Kbuild", "obj-$(CONFIG_CRYPTO_LIB_CURVE25519_GENERIC) += libcurve25519-generic.o\n")
        self.write("stock/.config", STOCK + "CONFIG_CRYPTO_LIB_CURVE25519_GENERIC=m\n")
        self.write("stock/Module.symvers", symvers(*VMLINUX, CURVE))
        self.write("build/Module.symvers", symvers(*VMLINUX, CURVE, UDP))
        self.ko("drivers/net/tun", "", versions(rtnl_unlock=1))
        # depends= may spell a module name with "_" where the file name has "-".
        self.ko("drivers/net/wireguard/wireguard", "libcurve25519_generic,udp_tunnel",
                versions(rtnl_unlock=1, curve25519_generic=3, udp_sock_create4=4))
        self.ko("net/ipv4/udp_tunnel", "", versions(rtnl_unlock=1))
        self.ko("lib/crypto/libcurve25519-generic")

    def write(self, rel, text):
        path = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        return path

    def ko(self, rel, depends="", version_data=b"", vermagic="V"):
        modinfo = f"name={os.path.basename(rel)}\0depends={depends}\0vermagic={vermagic}\0".encode()
        self.write(f"build/{rel}.ko", json.dumps({".modinfo": modinfo.hex(), "__versions": version_data.hex()}))

    def run_deps(self):
        out_list = os.path.join(self.tmp, "deps.txt")
        args = ["deps", *(os.path.join(self.tmp, d) for d in ("build", "src", "stock")),
                "CONFIG_NET_UDP_TUNNEL,CONFIG_TUN,CONFIG_WIREGUARD", self.objcopy, "V", "tun,wireguard", out_list]
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            code = kmods.main(args)
        return code, out.getvalue(), err.getvalue(), out_list

    def test_load_order_and_shipped_list(self):
        code, out, err, out_list = self.run_deps()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, "drivers/net/tun.ko\nnet/ipv4/udp_tunnel.ko\ndrivers/net/wireguard/wireguard.ko\n")
        with open(out_list) as f:
            self.assertEqual(f.read().splitlines()[1:], ["shipped tun", "stock libcurve25519-generic",
                                                         "shipped udp_tunnel", "shipped wireguard"])

    def test_rejected_trees(self):
        changed_vmlinux = ("0x00000009",) + VMLINUX[0][1:]
        cases = {
            "wireguard: rtnl_unlock CRC 0x00000002, stock 0x00000001":
                lambda: self.ko("drivers/net/wireguard/wireguard", "udp_tunnel", versions(rtnl_unlock=2)),
            "wireguard: udp_sock_create4 CRC 0x00000005, build 0x00000004":
                lambda: self.ko("drivers/net/wireguard/wireguard", "udp_tunnel", versions(udp_sock_create4=5)),
            "Module.symvers is not ASCII": lambda: self.write("build/Module.symvers", "\xe9\n"),
            "udp_tunnel: needs rtnl_lock, which the stock kernel does not export":
                lambda: self.ko("net/ipv4/udp_tunnel", "", versions(rtnl_lock=1)),
            "vmlinux: only build: 0x00000009 rtnl_unlock":
                lambda: self.write("build/Module.symvers", symvers(changed_vmlinux, VMLINUX[1], CURVE, UDP)),
            "libcurve25519-generic: only stock: 0x00000003":
                lambda: self.write("build/Module.symvers", symvers(*VMLINUX, UDP)),
            "udp_tunnel: no __versions section": lambda: self.ko("net/ipv4/udp_tunnel"),
            "two built modules share a name": lambda: self.ko("lib/crypto/udp-tunnel"),
            "vermagic differs": lambda: self.ko("drivers/net/tun", vermagic="W"),
        }
        for message, change in cases.items():
            with self.subTest(message):
                self.setUp()
                change()
                code, out, err, out_list = self.run_deps()
                self.assertEqual((code, out), (1, ""))
                self.assertIn(message, err)
                self.assertFalse(os.path.exists(out_list))

    def test_shipped_export_takes_precedence(self):
        # A stock module (not loaded) exporting the same name with another CRC must not be what wireguard is
        # checked against: on the device the symbol comes from the shipped udp_tunnel.
        other = ("0x00000007", "udp_sock_create4", "drivers/x", "EXPORT_SYMBOL", "")
        self.write("stock/Module.symvers", symvers(*VMLINUX, CURVE, other))
        code, _, err, _ = self.run_deps()
        self.assertEqual((code, err), (0, ""))

    def test_unrelated_module_may_differ(self):
        other = ("0x00000005", "x", "drivers/x", "EXPORT_SYMBOL", "")
        self.write("build/Module.symvers", symvers(*VMLINUX, CURVE, UDP, other))
        self.assertEqual(self.run_deps()[0], 0)

    def test_usage(self):
        for argv in ([], ["nope"], ["deps", "a"], ["fw", "a", "b", "c", "d"]):
            with self.subTest(argv), contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(kmods.main(argv), 2)
                self.assertIn("Subcommands", err.getvalue())


if __name__ == "__main__":
    unittest.main()
