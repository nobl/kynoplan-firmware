#!/usr/bin/env python3
# trunk-ignore-all(ruff/F821)
# trunk-ignore-all(flake8/F821): For SConstruct imports
#
# KynoPlan (seeed_mesh_tracker_X1): Bluefruit's bond_save_cccd() writes a CCCD blob of a new length one byte too far,
# so the bond's CCCDs never load again. KynoPlanGatt.cpp defines the corrected save as its -Wl,--wrap replacement.
# Whole-image LTO would inline the library function into BLEConnection::saveCccd() before the linker can redirect
# the call, so bonding.cpp is compiled without LTO. The build fails if bonding.cpp is not the reviewed source, or
# after the link if the library's save is still in the ELF or the replacement is not.
import glob
import hashlib
import os
import subprocess
import sys

Import("env")

SYM = "_Z14bond_save_cccdhtPK14ble_gap_addr_t"
LIBRARY_SAVE = "_ZL18bond_save_cccd_dfrhtPK14ble_gap_addr_t"  # static, only bond_save_cccd() schedules it
# The library source the replacement was written against (bond file layout, save and load), LF line endings.
BONDING_SHA256 = "3ae72b37557e194195e5787000a26109083f1e6cceb92c25ff8e9874f8c6324a"

env.Append(LINKFLAGS=["-Wl,--wrap=" + SYM])

_fw = env.PioPlatform().get_package_dir("framework-arduinoadafruitnrf52") or ""


def _require_reviewed_bonding_source():
    path = os.path.join(_fw, "libraries", "Bluefruit52Lib", "src", "utility", "bonding.cpp")
    try:
        with open(path, "rb") as f:
            found = hashlib.sha256(f.read().replace(b"\r\n", b"\n")).hexdigest()
    except OSError as exc:
        found = "unreadable: %s" % exc
    if found != BONDING_SHA256:
        sys.stderr.write(
            "\n*** kynoplan_bond_cccd: Bluefruit's bonding.cpp changed (sha256 %s, expected %s).\n"
            "*** Check BondCccdFile.h and kpSaveCccdDfr() against the new source, then update BONDING_SHA256. ***\n"
            % (found, BONDING_SHA256)
        )
        env.Exit(1)


_require_reviewed_bonding_source()
env.Append(CPPDEFINES=["KYNOPLAN_BOND_CCCD_WRAP"])  # KynoPlanGatt.cpp does not compile without it

_inc = []
for _d in sorted(glob.glob(os.path.join(_fw, "libraries", "*"))):
    if os.path.isdir(_d):
        _inc.append(_d)
        if os.path.isdir(os.path.join(_d, "src")):
            _inc.append(os.path.join(_d, "src"))


def _bonding_without_lto(node):
    if not hasattr(node, "get_abspath"):
        return node  # already an object another middleware built (nrf52_lto.py's -fno-lto files)
    path = node.get_abspath().replace("\\", "/")
    if path.endswith("/Bluefruit52Lib/src/utility/bonding.cpp") or path.endswith("/Bluefruit52Lib/utility/bonding.cpp"):
        return env.Object(node, CCFLAGS=env["CCFLAGS"] + ["-fno-lto"], CPPPATH=env["CPPPATH"] + _inc)
    return node


env.AddBuildMiddleware(_bonding_without_lto)

_tc = env.PioPlatform().get_package_dir("toolchain-gccarmnoneeabi") or ""
_NM = os.path.join(_tc, "bin", "arm-none-eabi-nm")
if not os.path.isfile(_NM):
    _NM = "arm-none-eabi-nm"


def _assert_corrected_cccd_save(source, target, env):
    from SCons.Script import Exit

    try:
        out = subprocess.check_output([_NM, env.subst("$BUILD_DIR/${PROGNAME}.elf")], universal_newlines=True)
    except Exception as exc:  # fail closed: the bond store is at stake
        sys.stderr.write("\n*** kynoplan_bond_cccd: nm failed (%s) ***\n" % exc)
        Exit(1)
    syms = set(line.split()[-1].split(".")[0] for line in out.split("\n") if len(line.split()) >= 3)
    if LIBRARY_SAVE in syms or ("__wrap_" + SYM) not in syms:
        sys.stderr.write(
            "\n*** kynoplan_bond_cccd: Bluefruit's bond_save_cccd() is still linked (library save %s, wrapper %s) ***\n"
            % ("present" if LIBRARY_SAVE in syms else "absent", "present" if ("__wrap_" + SYM) in syms else "absent")
        )
        Exit(1)
    print("kynoplan_bond_cccd: corrected CCCD save linked, the library's save is gone")


env.Append(NRF52_POSTLINK_GUARDS=[_assert_corrected_cccd_save])
