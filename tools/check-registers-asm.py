#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
# Copyright (C) 2026 Corey Pennycuff
"""What each compiler made of the register clear, for every target that has one.

tests/unit/test_registers.cpp reads the registers, on the machine it runs on.
This reads the assembly the compiler writes for the others, which needs no
machine, and asks two things of it: that registers_clear_then reaches
registers_clear, and that the registers documentation/design.md names are
written. A target where nothing is cleared fails it, and so does one whose call
to the clear the compiler dropped. It is shown each target built with
GSEC_NO_REGISTER_CLEAR, and has to fail that.

Clang is asked for every target, with no C library of theirs installed. GCC is
asked for the host, and for each target whose <triple>-gcc is installed.

Usage: check-registers-asm.py HOSTCC GEN_DIR [CFLAGS...]
"""

import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SYMBOL = r"\w*registers_clear"


def each(pattern, names):
    return {n: pattern % n for n in names}


def x86(wide):
    general = ["eax", "ecx", "edx"]
    if wide:
        general += ["esi", "edi", "r8d", "r9d", "r10d", "r11d"]
    need = each(r"xorl\s+%%%s,", general)
    need.update(each(r"pxor\s+%%xmm%d,", range(16 if wide else 8)))
    need.update(each(r"kxorw\s+%%k%d,", range(8)))
    need["upper"] = r"vzeroupper"
    if wide:
        need.update(each(r"vpxord\s+%%xmm%d,", range(16, 32)))
    return need


def a64():
    need = each(r"mov\s+x%d,\s*xzr", range(19))
    need.update(each(r"movi\s+v%d\.2d", list(range(8)) + list(range(16, 32))))
    need.update(each(r"mov\s+v%d\.d\[1\],\s*xzr", range(8, 16)))
    return need


def arm():
    # r0 carries the result.
    need = each(r"movs\s+r%d,", range(1, 4))
    need["ip"] = r"mov\s+ip,"
    need.update(each(r"vmov\s+d%d,", list(range(8)) + list(range(16, 32))))
    return need


def riscv():
    names = ["t%d" % i for i in range(7)] + ["a%d" % i for i in range(8)]
    need = each(r"li\s+%s,\s*0", names)
    need.update(each(r"fmv\.d\.x\s+%s,",
        ["ft%d" % i for i in range(12)] + ["fa%d" % i for i in range(8)]))
    need.update(each(r"vmv\.v\.i\s+v%d,\s*0", (0, 8, 16, 24)))
    return need


def s390x():
    need = each(r"lghi\s+%%r%d,\s*0", range(6))
    need.update(each(r"lzdr\s+%%f%d\b", range(8)))
    need.update(each(r"vzero\s+%%v%d\b", list(range(8)) + list(range(16, 32))))
    need.update(each(r"vleig\s+%%v%d,\s*0,\s*1", range(8, 16)))
    return need


def sparc():
    need = each(r"clr\s+%%g%d\b", range(1, 6))
    need.update(each(r"clr\s+%%o%d\b", range(1, 6)))
    need.update(each(r"fmovd\s+%%f0,\s*%%f%d\b", range(2, 64, 2)))
    need["f0"] = r"ldd\s+\[%sp\s*\+\s*2175\],\s*%f0"
    return need


def powerpc():
    need = each(r"li\s+%d,\s*0", [0] + list(range(3, 13)))
    need["ctr"] = r"mtctr\s+0"
    need.update(each(r"fmr\s+%d,\s*0", range(1, 14)))
    need["f0"] = r"lfd\s+0,"
    need.update(each(r"vxor\s+%d,", range(20)))
    need.update(each(r"xxlxor\s+%d,", range(14)))
    need.update(each(r"xxpermdi\s+%d,", range(14, 32)))
    return need


# name, Clang's arguments, GCC and its arguments, what has to be written.
TARGETS = [
    ("x86-64", ["--target=x86_64-linux-gnu"], ("x86_64-linux-gnu-gcc", []),
        x86(True)),
    ("i386", ["--target=i386-linux-gnu", "-msse2"],
        ("i686-linux-gnu-gcc", ["-msse2"]), x86(False)),
    ("aarch64", ["--target=aarch64-linux-gnu"], ("aarch64-linux-gnu-gcc", []),
        a64()),
    ("arm hard float", ["--target=arm-linux-gnueabihf", "-march=armv7-a"],
        ("arm-linux-gnueabihf-gcc", []), arm()),
    ("arm soft float", ["--target=arm-linux-gnueabi", "-march=armv7-a",
        "-marm"], ("arm-linux-gnueabi-gcc", []), arm()),
    ("riscv64", ["--target=riscv64-linux-gnu", "-march=rv64gc",
        "-mabi=lp64d"], ("riscv64-linux-gnu-gcc", []), riscv()),
    ("s390x", ["--target=s390x-linux-gnu"], ("s390x-linux-gnu-gcc", []),
        s390x()),
    ("sparc64", ["--target=sparc64-linux-gnu"], ("sparc64-linux-gnu-gcc", []),
        sparc()),
    ("ppc64", ["--target=powerpc64-linux-gnu"],
        ("powerpc64-linux-gnu-gcc", []), powerpc()),
    ("ppc32", ["--target=powerpc-linux-gnu"], ("powerpc-linux-gnu-gcc", []),
        powerpc()),
]

SOURCES = ["registers.c", "registers_x86.c", "registers_a64.c"]
LEVELS = ["-O0", "-O2", "-Os"]


def assembly(command, flags):
    text = ""
    for source in SOURCES:
        run = subprocess.run(command + flags + ["-S", "-o", "-",
            str(ROOT / "src/core" / source)], capture_output=True, text=True)
        if run.returncode != 0:
            raise RuntimeError(run.stderr.strip()[:600])
        text += run.stdout
    return text


def body(text, name):
    """The assembly of the function whose symbol ends in name."""
    found = re.search(r"^(%s%s):.*?^\s*\.size\s+\1\b" %
        (r"[\w.]*", re.escape(name)), text, flags=re.M | re.S)
    return found.group(0) if found else None


def missing(text, need):
    """What is wrong with one target's clear, or nothing."""
    then = body(text, "registers_clear_then")
    if then is None:
        return ["no registers_clear_then"]
    clear = body(text, "registers_clear")
    if clear is None:
        # SPARC: registers_clear_then is the whole clear.
        clear = ""
    elif not re.search(r"^\s*(call|calll|callq|jmp|jmpl|b|bl|blr|tail|jg|j|brasl|bras)"
            r"\s+[^\n]*%s(?!_then)\b" % SYMBOL, then, flags=re.M):
        return ["registers_clear_then does not reach registers_clear"]
    # What registers_clear_then zeroes itself counts too.
    return [name for name, pattern in need.items()
        if not re.search(pattern, then + clear)]


def main():
    host, generated, cflags = sys.argv[1], sys.argv[2], sys.argv[3:]
    common = ["-std=c17", "-DGSEC_BUILD", "-I", str(ROOT / "include"),
        "-I", generated] + cflags
    machine = subprocess.run([host, "-dumpmachine"], capture_output=True,
        text=True, check=True).stdout.split("-")[0]
    compilers = []
    for name, clang_args, (gcc, gcc_args), need in TARGETS:
        if shutil.which("clang"):
            compilers.append(("clang " + name, ["clang", "-nostdlibinc",
                "-fno-integrated-as", "-isystem",
                str(ROOT / "tools/asm-stubs")] + clang_args, need))
        if shutil.which(gcc):
            compilers.append(("gcc " + name, [gcc] + gcc_args, need))
        elif gcc.startswith(machine + "-"):
            compilers.append(("gcc " + name, [host] + gcc_args, need))
    problems = []
    clang_asked = sum(1 for n, _, _ in compilers if n.startswith("clang "))
    if clang_asked != len(TARGETS):
        problems.append("clang is not installed: no target was asked")
    for name, command, need in compilers:
        try:
            for level in LEVELS:
                wrong = missing(assembly(command, common + [level]), need)
                if wrong:
                    problems.append("%s at %s: %s" % (name, level,
                        ", ".join(wrong[:12])))
                    break
            control = missing(assembly(command,
                common + ["-O2", "-DGSEC_NO_REGISTER_CLEAR"]), need)
            if not control:
                problems.append("%s: passes with the clear left out" % name)
        except RuntimeError as error:
            problems.append("%s: does not compile: %s" % (name, error))
    for problem in problems:
        print("check-registers-asm: " + problem, file=sys.stderr)
    if not problems:
        print("check-registers-asm: the clear is in what was compiled by %s"
            % ", ".join(n for n, _, _ in compilers))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
