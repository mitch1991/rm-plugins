"""Unit tests for kmods.py. Run: python3 -m unittest discover -s apps/vpn/kmods"""

import contextlib
import io
import os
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


if __name__ == "__main__":
    unittest.main()
