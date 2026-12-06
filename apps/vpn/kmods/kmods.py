#!/usr/bin/env python3
"""Checks used by build.sh. Standard library only, so it runs in the build image without extra packages.

Subcommands:
  fw <firmware.toml> <version> [device]   print the entry as shell assignments (for eval)
  config-diff <stock> <build> <allowlist>  print the symbols that became =m, fail on any other difference
  deps <build> <src> <stock> <new-symbols> <objcopy> <vermagic> <roots> <out-list>
                                           check vermagic of every .ko and the symbol CRCs against the stock
                                           build, write the load order, print shipped .ko (<build> and <stock>
                                           are kernel build directories after make modules)
"""

import os
import re
import shlex
import struct
import subprocess
import sys
import tempfile
import tomllib

# Keys build.sh needs. crates/rm-common (firmware.rs) validates the repository file in CI: https URLs,
# lowercase digests, plain file names and a vermagic that belongs to kernel_release.
FW_KEYS = ("version", "device", "arch", "vermagic", "kernel_tarball", "kernel_tarball_url",
           "kernel_tarball_sha256", "sdk_installer", "sdk_url", "sdk_sha256")
CONFIG_SET = re.compile(r"(CONFIG_\w+)=(.*)")
CONFIG_UNSET = re.compile(r"# (CONFIG_\w+) is not set")
OBJ_ASSIGN = re.compile(r"obj-\$\((CONFIG_\w+)\)\s*[+:]?=(.*)")
# The published ferrari_defconfig sets CONFIG_LOCALVERSION="+git+eadc2c7b4701", but the device kernel reports
# 6.12.49+git-imx8mm-ferrari-geadc2c7b4701, so reMarkable's build overrides it. build.sh empties it and passes
# the suffix as LOCALVERSION. It only feeds the release string (UTS_RELEASE, vermagic), which is checked exactly.
RELEASE_ONLY = {"CONFIG_LOCALVERSION"}
# struct modversion_info on arm64: unsigned long crc, then the NUL-padded name (MODULE_NAME_LEN = 64 - 8).
VERSION_ENTRY = struct.Struct("<Q56s")


class KmodsError(Exception):
    pass


def firmware_entry(text, version, device=None):
    entries = [e for e in tomllib.loads(text).get("firmware", []) if e.get("version") == version]
    if device is not None:
        entries = [e for e in entries if e.get("device") == device]
    if not entries:
        raise KmodsError(f"no firmware.toml entry for version {version!r} device {device!r}")
    if len(entries) > 1:
        raise KmodsError(f"duplicate entries for {version!r} {device!r}" if device else
                         f"several entries for version {version!r}, pass the device as well")
    entry = entries[0]
    missing = [k for k in FW_KEYS if not isinstance(entry.get(k), str)]
    if missing:
        raise KmodsError(f"firmware.toml: missing {missing}")
    return {**{k: entry[k] for k in FW_KEYS}, "uname_r": entry["vermagic"].split(" ", 1)[0]}


def parse_config(text):
    """Map CONFIG_ symbol -> value. "is not set" and absent both mean n."""
    values = {}
    for line in text.splitlines():
        if m := CONFIG_SET.fullmatch(line):
            values[m[1]] = m[2]
        elif m := CONFIG_UNSET.fullmatch(line):
            values[m[1]] = "n"
    return values


def parse_allowlist(text):
    symbols = {line.split("#", 1)[0].strip() for line in text.splitlines()} - {""}
    bad = sorted(s for s in symbols if not re.fullmatch(r"[A-Z0-9_]+", s))
    if bad:
        raise KmodsError(f"allowlist: bad symbols {bad}")
    return {"CONFIG_" + s for s in symbols}


def config_diff(stock, build, allowlist):
    """Return the symbols that went n -> m. Raise on every other difference: a bool/int/string change or y<->m
    can change the kernel image, struct layouts or symbol CRCs, so modules would not match the device even with
    the right vermagic. Absent and "is not set" are both n: a newly visible option that stays off changes nothing.
    """
    new_modules, problems = [], []
    for sym in sorted(stock.keys() | build.keys()):
        before, after = stock.get(sym, "n"), build.get(sym, "n")
        if before == after:
            continue
        if sym in RELEASE_ONLY:
            print(f"kmods: ignoring {sym}: {before} -> {after} (release string, checked via vermagic)",
                  file=sys.stderr)
        elif before == "n" and after == "m" and sym in allowlist:
            new_modules.append(sym)
        else:
            problems.append(f"{sym}: stock {before} -> build {after}")
    if problems:
        raise KmodsError("config differs from stock ferrari_defconfig:\n  " + "\n  ".join(problems))
    return new_modules


def parse_modinfo(data):
    """Parse a .modinfo section (NUL-separated key=value) into key -> list of values."""
    info = {}
    for item in data.split(b"\0"):
        if b"=" in item:
            key, value = item.decode().split("=", 1)
            info.setdefault(key, []).append(value)
    return info


def read_section(objcopy, ko, section):
    with tempfile.TemporaryDirectory() as tmp:
        dump = os.path.join(tmp, "section")
        subprocess.run([objcopy, "-O", "binary", f"--only-section={section}", ko, dump], check=True)
        with open(dump, "rb") as f:
            return f.read()


def parse_versions(data, ko):
    """Parse the __versions section of ko into symbol -> CRC (the CRCs the module was linked against)."""
    if len(data) % VERSION_ENTRY.size:
        raise KmodsError(f"{ko}: __versions is {len(data)} bytes, not a multiple of {VERSION_ENTRY.size}")
    try:
        return {name.split(b"\0", 1)[0].decode("ascii"): crc for crc, name in VERSION_ENTRY.iter_unpack(data)}
    except UnicodeDecodeError as e:
        raise KmodsError(f"{ko}: __versions has a symbol name that is not ASCII: {e}") from e


def parse_symvers(text):
    """Parse Module.symvers into a set of (crc, symbol, module, export type, namespace) lines."""
    lines = set()
    for number, line in enumerate(text.splitlines(), 1):
        fields = line.split("\t")
        if len(fields) != 5 or not re.fullmatch(r"0x[0-9a-f]{8}", fields[0]):
            raise KmodsError(f"Module.symvers line {number}: unexpected format {line!r}")
        lines.add(tuple(fields))
    return lines


def check_symvers(stock, build, versions, shipped, stock_modules):
    """Compare the stock and build kernels through their exported symbols.

    An allowlisted n -> m symbol can still change built-in code or stock modules through IS_ENABLED() or
    IS_REACHABLE(): exports appear or vanish, or a CRC moves. Only exports and their type signatures are compared,
    not generated code (a branch inside a function body changes no export). stock and build are parse_symvers() sets;
    versions maps each shipped module path (relative, no .ko, as in Module.symvers) to its parse_versions().
    1. Every symbol a shipped module links against is exported by another shipped module, or by the stock
       build (vmlinux or a stock module) with the same CRC, so it resolves on the device.
    2. vmlinux and every module in stock_modules export exactly the same lines in both builds.
    """
    problems = []
    stock_crc = {line[1]: int(line[0], 16) for line in stock}
    own_crc = {line[1]: int(line[0], 16) for line in build if line[2] in shipped}
    for module, symbols in sorted(versions.items()):
        if not symbols:
            problems.append(f"{module}: no __versions section, so its CRCs cannot be checked (CONFIG_MODVERSIONS?)")
        for sym, crc in sorted(symbols.items()):
            source, expected = ("build", own_crc[sym]) if sym in own_crc else ("stock", stock_crc.get(sym))
            if expected is None:
                problems.append(f"{module}: needs {sym}, which the stock kernel does not export")
            elif crc != expected:
                problems.append(f"{module}: {sym} CRC {crc:#010x}, {source} {expected:#010x}")
    changed = stock ^ build
    for module in ["vmlinux", *sorted(stock_modules)]:
        for line in sorted(line for line in changed if line[2] == module):
            problems.append(f"{module}: {'only stock' if line in stock else 'only build'}: {' '.join(line)}")
    if problems:
        raise KmodsError("exported symbols differ from the stock build:\n  " + "\n  ".join(problems))


def check_vermagic(infos, expected):
    bad = [f"{path}: {info.get('vermagic', ['<none>'])[0]!r}"
           for path, info in sorted(infos.items()) if info.get("vermagic") != [expected]]
    if bad:
        raise KmodsError(f"vermagic differs from {expected!r}:\n  " + "\n  ".join(bad))


def makefile_symbols(makefile_text, object_name):
    """CONFIG_ symbols whose obj-$(CONFIG_X) line in a kbuild Makefile lists object_name."""
    joined = makefile_text.replace("\\\n", " ")
    return {m[1] for line in joined.splitlines()
            if (m := OBJ_ASSIGN.match(line.strip())) and object_name in m[2].split()}


def load_order(modules, roots):
    """Dependencies first. modules: name -> list of dependency names."""
    order = []

    def visit(name, chain):
        if name not in modules:
            raise KmodsError(f"module {name} (needed by {' -> '.join(chain)}) was not built")
        if name in chain:
            raise KmodsError(f"dependency cycle: {' -> '.join(chain + [name])}")
        if name not in order:
            for dep in modules[name]:
                visit(dep, chain + [name])
            order.append(name)

    for root in roots:
        visit(root, [])
    return order


def classify(order, symbol_of, stock, new_symbols):
    """Split modules into shipped (enabled by us) and stock (=m in the stock config, so on the device)."""
    result = []
    for name in order:
        sym = symbol_of[name]
        if sym not in new_symbols and stock.get(sym) != "m":
            raise KmodsError(f"module {name} ({sym}) is neither newly enabled nor =m in the stock config")
        result.append((name, "shipped" if sym in new_symbols else "stock"))
    return result


def cmd_deps(build_dir, src_dir, stock_dir, new_symbols, objcopy, vermagic, roots, out_list):
    with open(os.path.join(stock_dir, ".config")) as f:
        stock = parse_config(f.read())
    new_symbols = set(filter(None, new_symbols.split(",")))
    kos = [os.path.join(d, n) for d, _, files in os.walk(build_dir) for n in files if n.endswith(".ko")]
    if not kos:
        raise KmodsError(f"no .ko files under {build_dir}")
    infos = {ko: parse_modinfo(read_section(objcopy, ko, ".modinfo")) for ko in kos}
    check_vermagic(infos, vermagic)

    # Modules are keyed by file name (libcurve25519-generic), as on the device. Kernel module names treat
    # "-" and "_" as equal, and depends= may use either.
    path_of, deps = {os.path.basename(ko)[:-3]: ko for ko in infos}, {}
    by_norm = {name.replace("-", "_"): name for name in path_of}
    if not len(infos) == len(path_of) == len(by_norm):
        raise KmodsError("two built modules share a name (the kernel treats - and _ as equal)")
    for name, ko in path_of.items():
        listed = [d for d in ",".join(infos[ko].get("depends", [])).split(",") if d]
        deps[name] = [by_norm.get(d.replace("-", "_"), d) for d in listed]
    order = load_order(deps, roots.split(","))

    symbol_of = {}
    for name in order:
        rel = os.path.relpath(path_of[name], build_dir)
        directory, obj = os.path.dirname(rel), os.path.basename(rel)[:-3] + ".o"
        syms = set()
        for mk in ("Makefile", "Kbuild"):
            mk_path = os.path.join(src_dir, directory, mk)
            if os.path.isfile(mk_path):
                with open(mk_path) as f:
                    syms |= makefile_symbols(f.read(), obj)
        if len(syms) != 1:
            raise KmodsError(f"cannot tell which CONFIG symbol builds {rel}: {sorted(syms)}")
        symbol_of[name] = syms.pop()

    classified = classify(order, symbol_of, stock, new_symbols)
    module_path = {name: os.path.relpath(path_of[name], build_dir)[:-3] for name in order}
    versions = {module_path[name]: parse_versions(read_section(objcopy, path_of[name], "__versions"), path_of[name])
                for name, where in classified if where == "shipped"}
    symvers = []
    for d in (stock_dir, build_dir):
        path = os.path.join(d, "Module.symvers")
        try:
            with open(path, encoding="ascii") as f:
                symvers.append(parse_symvers(f.read()))
        except UnicodeDecodeError as e:
            raise KmodsError(f"{path} is not ASCII: {e}") from e
    check_symvers(*symvers, versions, set(versions),
                  {module_path[name] for name, where in classified if where == "stock"})

    with open(out_list, "w") as f:
        f.write("# Load order, dependencies first. shipped = in this directory, stock = on the device.\n")
        for name, where in classified:
            f.write(f"{where} {name}\n")
            if where == "shipped":
                print(os.path.relpath(path_of[name], build_dir))


USAGE = {"fw": (2, 3), "config-diff": (3, 3), "deps": (8, 8)}


def main(argv):
    cmd, args = (argv[0], argv[1:]) if argv else (None, [])
    if cmd not in USAGE or not USAGE[cmd][0] <= len(args) <= USAGE[cmd][1]:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        if cmd == "fw":
            with open(args[0], "rb") as f:
                entry = firmware_entry(f.read().decode(), *args[1:])
            for key, value in entry.items():
                print(f"fw_{key}={shlex.quote(value)}")
        elif cmd == "config-diff":
            with open(args[0]) as s, open(args[1]) as b, open(args[2]) as a:
                new = config_diff(parse_config(s.read()), parse_config(b.read()), parse_allowlist(a.read()))
            print(",".join(new))
        else:
            cmd_deps(*args)
    except (KmodsError, OSError, subprocess.CalledProcessError, tomllib.TOMLDecodeError) as e:
        print(f"kmods: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
