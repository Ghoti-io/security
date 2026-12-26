#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
# Copyright (C) 2026 Corey Pennycuff
"""tests/registers_probe.c, built for each target whose cross compiler and
qemu are installed, with GCC and with Clang, and run.

It reads the registers the clear promises, on the targets the register test
does not run on. Each build is made a second time with
GSEC_NO_REGISTER_CLEAR, which the probe has to fail. A target that is not
here is named in the output; finding none at all is a failure, so that a run
of this gate always means something was run.

Usage: check-registers-cross.py BUILD_DIR GEN_DIR [CFLAGS...]
"""

import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# triple, qemu, the processors to run it on, extra flags.
TARGETS = [
    ("i686-linux-gnu", "qemu-i386", ["max"], []),
    ("arm-linux-gnueabihf", "qemu-arm", ["max"], []),
    ("arm-linux-gnueabi", "qemu-arm", ["max"], ["-march=armv7-a"]),
    ("riscv64-linux-gnu", "qemu-riscv64", ["rv64,v=false", "rv64,v=true"], []),
    ("s390x-linux-gnu", "qemu-s390x", ["max"], []),
    ("sparc64-linux-gnu", "qemu-sparc64", [None], []),
    ("powerpc64-linux-gnu", "qemu-ppc64", ["power9"], []),
    ("powerpc-linux-gnu", "qemu-ppc", ["7400", "750"], []),
]

SOURCES = ["tests/registers_probe.c", "src/core/registers.c",
    "src/core/registers_x86.c", "src/core/registers_a64.c"]
LEVELS = ["-O0", "-O1", "-O2", "-O3", "-Og", "-Os"]


def run(build, name, command, qemu, cpus, flags):
    out = build / name
    built = subprocess.run(command + flags + ["-static", "-o", str(out)] +
        [str(ROOT / s) for s in SOURCES], capture_output=True, text=True)
    if built.returncode != 0:
        return ["does not build: " + built.stderr.strip()[:600]]
    results = []
    for cpu in cpus:
        ran = subprocess.run([qemu] + (["-cpu", cpu] if cpu else []) +
            [str(out)], capture_output=True, text=True, timeout=120)
        results.append((cpu, ran.returncode, ran.stdout.strip()))
    return results


def main():
    build = pathlib.Path(sys.argv[1])
    build.mkdir(parents=True, exist_ok=True)
    common = ["-std=gnu17", "-DGSEC_BUILD", "-I", str(ROOT / "include"),
        "-I", sys.argv[2]] + sys.argv[3:]
    problems = []
    passed = []
    absent = []
    for triple, qemu, cpus, extra in TARGETS:
        compilers = []
        if shutil.which(triple + "-gcc") and shutil.which(qemu):
            compilers.append(("gcc", [triple + "-gcc"]))
            if shutil.which("clang"):
                compilers.append(("clang", ["clang", "--target=" + triple]))
        if not compilers:
            absent.append(triple)
            continue
        for cc, command in compilers:
            name = "%s %s" % (triple, cc)
            for level in LEVELS:
                got = run(build, "%s-%s%s" % (triple, cc, level), command,
                    qemu, cpus, common + extra + [level])
                wrong = [g for g in got
                    if isinstance(g, str) or g[1] != 0]
                if wrong:
                    problems.append("%s at %s: %s" % (name, level, wrong[0]))
                    break
            control = run(build, "%s-%s-unclear" % (triple, cc), command, qemu,
                cpus, common + extra + ["-O2", "-DGSEC_NO_REGISTER_CLEAR"])
            if any(isinstance(g, str) or g[1] != 1 for g in control):
                problems.append("%s: with the clear left out the probe did not "
                    "fail: %s" % (name, control))
            passed.append(name)
    for triple in absent:
        print("check-registers-cross: SKIPPED %s: no %s-gcc and qemu here" %
            (triple, triple))
    for problem in problems:
        print("check-registers-cross: " + problem, file=sys.stderr)
    if not passed:
        print("check-registers-cross: no cross target was run", file=sys.stderr)
        return 1
    if not problems:
        print("check-registers-cross: the registers read zero: " +
            ", ".join(passed))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
