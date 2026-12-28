#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
# Copyright (C) 2026 Corey Pennycuff
"""What each compiler made of the register clear, for every target that has one.

tests/unit/test_registers.cpp reads the registers, on the machine it runs on.
This reads the assembly the compiler writes for the others, which needs no
machine, and asks two things of it: that registers_clear_then reaches
registers_clear, and that the registers documentation/design.md names are
written by the clear's own instructions: inline assembly, or the whole of a
registers_clear_then that is written outside any C function. What the compiler
happens to write on its own does not count. It compiles with the library's
warning flags, -Werror among them. Each is also
assembled, which refuses an instruction that the processor or the instruction
set does not have. A target where nothing is cleared fails it, and so does one whose call
to the clear the compiler dropped. It is shown each target built with
GSEC_NO_REGISTER_CLEAR, and has to fail that.

Clang is asked for every target, with no C library of theirs installed. GCC is
asked for the host, and for each target whose <triple>-gcc is installed.

Usage: check-registers-asm.py HOSTCC GEN_DIR CFLAGS...
"""

import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SYMBOL = r"\w*registers_clear"


def each(pattern, names):
    """One requirement for each name, called by the instruction it asks for,
    so that no two of them can share a name and one take the other's place."""
    return {re.sub(r"\\[sb][+*]?|\\", " ", pattern % n).strip(): pattern % n
        for n in names}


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


def riscv_embedded():
    return each(r"li\s+%s,\s*0",
        ["t%d" % i for i in range(3)] + ["a%d" % i for i in range(6)])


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


# The targets whose registers_clear_then is assembly outside any C function.
WHOLE = ("arm", "sparc")


def clang_arm(triple, *flags):
    return ["--target=" + triple] + list(flags)


# name, Clang's arguments, GCC and its arguments (or None), what has to be
# written.
TARGETS = [
    ("x86-64", ["--target=x86_64-linux-gnu"], ("x86_64-linux-gnu-gcc", []),
        x86(True)),
    ("i386", ["--target=i386-linux-gnu", "-msse2"],
        ("i686-linux-gnu-gcc", ["-msse2"]), x86(False)),
    ("aarch64", ["--target=aarch64-linux-gnu"], ("aarch64-linux-gnu-gcc", []),
        a64()),
    ("arm hard float, Arm state",
        clang_arm("arm-linux-gnueabihf", "-march=armv7-a", "-marm"),
        ("arm-linux-gnueabihf-gcc", ["-marm"]), arm()),
    ("arm hard float, Thumb-2",
        clang_arm("arm-linux-gnueabihf", "-march=armv7-a", "-mthumb"),
        ("arm-linux-gnueabihf-gcc", ["-mthumb"]), arm()),
    ("arm soft float, Arm state",
        clang_arm("arm-linux-gnueabi", "-march=armv5te", "-marm"),
        ("arm-linux-gnueabi-gcc", ["-march=armv5te", "-marm"]), arm()),
    ("arm soft float, armv5te Thumb-1",
        clang_arm("arm-linux-gnueabi", "-march=armv5te", "-mthumb"),
        ("arm-linux-gnueabi-gcc", ["-march=armv5te", "-mthumb"]), arm()),
    ("arm soft float, armv6 Thumb-1",
        clang_arm("arm-linux-gnueabi", "-march=armv6", "-mthumb"),
        ("arm-linux-gnueabi-gcc", ["-march=armv6", "-mthumb"]), arm()),
    ("riscv64", ["--target=riscv64-linux-gnu", "-march=rv64gc",
        "-mabi=lp64d"], ("riscv64-linux-gnu-gcc", []), riscv()),
    ("riscv32 embedded", ["--target=riscv32-linux-gnu", "-march=rv32e",
        "-mabi=ilp32e"], None, riscv_embedded()),
    ("s390x", ["--target=s390x-linux-gnu"], ("s390x-linux-gnu-gcc", []),
        s390x()),
    ("sparc64", ["--target=sparc64-linux-gnu"], ("sparc64-linux-gnu-gcc", []),
        sparc()),
    ("ppc64", ["--target=powerpc64-linux-gnu"],
        ("powerpc64-linux-gnu-gcc", []), powerpc()),
    ("ppc64le", ["--target=powerpc64le-linux-gnu"],
        ("powerpc64le-linux-gnu-gcc", []), powerpc()),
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


def assemble(command, flags):
    for source in SOURCES:
        run = subprocess.run(command + flags + ["-c", "-o", "/dev/null",
            str(ROOT / "src/core" / source)], capture_output=True, text=True)
        if run.returncode != 0:
            raise RuntimeError(run.stderr.strip()[:600])


def body(text, name):
    """The assembly of the function whose symbol ends in name."""
    found = re.search(r"^(%s%s):.*?^\s*\.size\s+\1\b" %
        (r"[\w.]*", re.escape(name)), text, flags=re.M | re.S)
    return found.group(0) if found else None


# What a compiler puts around inline assembly: GCC a line number and "0 """,
# Clang APP and NO_APP, each behind the target's comment character.
COMMENT = r"^[ \t]*(?:#|//|@|!)[ \t]*"
INLINE = [
    COMMENT + r"APP\b[^\n]*\n(.*?)" + COMMENT + r"NO_APP\b",
    COMMENT + r'\d+[ \t]+"[^"\n]*"[ \t]+1[ \t]*\n(.*?)' + COMMENT +
        r'0[ \t]+""[ \t]+2',
]


def inline(text):
    """The inline assembly in a function: what was written, not compiled."""
    return "\n".join(found.group(1) for pattern in INLINE
        for found in re.finditer(pattern, text, flags=re.M | re.S))


def missing(text, need, whole):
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
    written = inline(clear) + "\n" + (then if whole else inline(then))
    return [name for name, pattern in need.items()
        if not re.search(pattern, written)]


def unnamed(command, flags):
    """The x registers that the AArch64 clear's statement writes, and those it
    writes without naming them. Clang's intermediate form holds the statement's
    text beside its list of what it destroys, which assembly does not."""
    run = subprocess.run(command + flags + ["-S", "-emit-llvm", "-o", "-",
        str(ROOT / "src/core/registers_a64.c")], capture_output=True,
        text=True)
    if run.returncode != 0:
        raise RuntimeError(run.stderr.strip()[:600])
    written, left = set(), set()
    for text, listed in re.findall(
            r'asm sideeffect "([^"]*)", "([^"]*)"', run.stdout):
        here = set(re.findall(r"mov (x\d+), xzr", text))
        written |= here
        left |= here - set(re.findall(r"~\{(x\d+)\}", listed))
    return written, left


def main():
    host, generated, cflags = sys.argv[1], sys.argv[2], sys.argv[3:]
    common = ["-DGSEC_BUILD", "-I", str(ROOT / "include"), "-I",
        generated] + cflags
    machine = subprocess.run([host, "-dumpmachine"], capture_output=True,
        text=True, check=True).stdout.split("-")[0]
    compilers = []
    for name, clang_args, gcc_and_args, need in TARGETS:
        whole = name.startswith(WHOLE)
        if shutil.which("clang"):
            compilers.append(("clang " + name, ["clang", "-nostdlibinc",
                "-fno-integrated-as", "-isystem",
                str(ROOT / "tools/asm-stubs")] + clang_args, need, whole))
        if gcc_and_args is None:
            continue
        gcc, gcc_args = gcc_and_args
        if shutil.which(gcc):
            compilers.append(("gcc " + name, [gcc] + gcc_args, need, whole))
        elif gcc.startswith(machine + "-"):
            compilers.append(("gcc " + name, [host] + gcc_args, need, whole))
    problems = []
    clang_asked = sum(1 for n, *_ in compilers if n.startswith("clang "))
    if clang_asked != len(TARGETS):
        problems.append("clang is not installed: no target was asked")
    for name, command, need, whole in compilers:
        try:
            assemble([a for a in command if a != "-fno-integrated-as"],
                common + ["-O2"])
            for level in LEVELS:
                wrong = missing(assembly(command, common + [level]), need,
                    whole)
                if wrong:
                    problems.append("%s at %s: %s" % (name, level,
                        ", ".join(wrong[:12])))
                    break
            control = missing(assembly(command,
                common + ["-O2", "-DGSEC_NO_REGISTER_CLEAR"]), need, whole)
            if not control:
                problems.append("%s: passes with the clear left out" % name)
        except RuntimeError as error:
            problems.append("%s: does not compile: %s" % (name, error))
    for name, command, _, _ in compilers:
        if name != "clang aarch64":
            continue
        for more, expected in (([], True), (["-DGSEC_KEEP_X18"], False)):
            try:
                written, left = unnamed(
                    [a for a in command if a != "-fno-integrated-as"],
                    common + more + ["-O2"])
            except RuntimeError as error:
                problems.append("%s: does not compile: %s" % (name, error))
                continue
            if "x0" not in written or ("x18" in written) != expected:
                problems.append("%s%s: the statement read does not write what "
                    "was expected, so its list was not checked"
                    % (name, " ".join([""] + more)))
            elif left:
                problems.append("%s: writes %s without naming it among what "
                    "the statement destroys" % (name, ", ".join(sorted(left))))
    for problem in problems:
        print("check-registers-asm: " + problem, file=sys.stderr)
    if not problems:
        print("check-registers-asm: the clear is in what was compiled by %s"
            % ", ".join(n for n, *_ in compilers))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
