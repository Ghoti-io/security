#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
# Copyright (C) 2026 Corey Pennycuff
"""tests/registers_probe.c with the register clear, built for each target whose
cross compiler and qemu are installed, with GCC and with Clang, and run.

It reads the registers the clear promises, and the ones it must leave alone, on
the targets the register test does not run on. The clear is compiled with the
library's warning flags, -Werror among them, at each level and under each kind
of instrumentation. Under instrumentation a clear written in C leaves the
instrumentation's own counters in scratch registers, which are no secret, so
only the preserved registers and the result are asked of it; one written in
assembly (32-bit Arm, SPARC V9) has to read zero there too. Each target is also
built with GSEC_NO_REGISTER_CLEAR, which the probe has to fail. A target that
is not here is named in the output; finding none at all is a failure, so that a
run of this gate always means something was run.

Usage: check-registers-cross.py BUILD_DIR GEN_DIR CFLAGS...
"""

import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

ARMV7 = ["-march=armv7-a"]
ARMV7HF = ["-march=armv7-a+fp"]
# The probe fills the NEON registers from Arm state, whatever the library is
# built for.
ARM_PROBE = ARMV7 + ["-mfpu=neon", "-marm"]
# triple, qemu, the processors to run it on, the library's extra flags.
TARGETS = [
    ("i686-linux-gnu", "qemu-i386", ["max"], []),
    ("arm-linux-gnueabihf", "qemu-arm", ["max"], ARMV7HF + ["-marm"]),
    ("arm-linux-gnueabihf", "qemu-arm", ["max"], ARMV7HF + ["-mthumb"]),
    ("arm-linux-gnueabi", "qemu-arm", ["max"], ARMV7 + ["-marm"]),
    ("arm-linux-gnueabi", "qemu-arm", ["max"], ARMV7 + ["-mthumb"]),
    ("arm-linux-gnueabi", "qemu-arm", ["max"], ["-march=armv5te", "-marm"]),
    ("arm-linux-gnueabi", "qemu-arm", ["max"], ["-march=armv5te", "-mthumb"]),
    ("arm-linux-gnueabi", "qemu-arm", ["max"], ["-march=armv6", "-mthumb"]),
    ("riscv64-linux-gnu", "qemu-riscv64", ["rv64,v=false", "rv64,v=true"], []),
    ("s390x-linux-gnu", "qemu-s390x", ["max"], []),
    ("sparc64-linux-gnu", "qemu-sparc64", [None], []),
    ("powerpc64-linux-gnu", "qemu-ppc64", ["power9"], []),
    ("powerpc64le-linux-gnu", "qemu-ppc64le", ["power9"], []),
    ("powerpc-linux-gnu", "qemu-ppc", ["7400", "750"], []),
]

SOURCES = ["src/core/registers.c", "src/core/registers_x86.c",
    "src/core/registers_a64.c"]
LEVELS = ["-O0", "-O1", "-O2", "-O3", "-Og", "-Os"]
INSTRUMENTED = [
    ["-O0", "--coverage"], ["-O2", "--coverage"],
    ["-O0", "-finstrument-functions"], ["-O2", "-finstrument-functions"],
    ["-O0", "-fsanitize-coverage=trace-pc"],
    ["-O2", "-fsanitize-coverage=trace-pc"],
]
# The probe's and the hooks' own flags: theirs, not the library's.
PROBE_CFLAGS = ["-std=gnu17", "-Wall", "-Wextra", "-Werror", "-O2",
    "-fomit-frame-pointer", "-fno-pie"]


def compile_one(command, source, out, flags):
    built = subprocess.run(command + flags + ["-c", str(ROOT / source), "-o",
        str(out)], capture_output=True, text=True)
    if built.returncode != 0:
        raise RuntimeError("does not build: " + built.stderr.strip()[:600])
    return str(out)


def run(build, name, command, qemu, cpus, includes, library, extra, arguments):
    """One build of the clear with the probe, run on each processor."""
    out = build / name
    probe = extra
    if any(f.startswith("-march=arm") for f in extra):
        hard = any("eabihf" in c for c in command)
        probe = ARM_PROBE + ([] if hard else ["-mfloat-abi=softfp"])
    link = ["--coverage"] if "--coverage" in library else []
    try:
        objects = [compile_one(command, source, "%s.%d.o" % (out, i),
            includes + extra + library) for i, source in enumerate(SOURCES)]
        for i, source in enumerate(["tests/registers_probe.c",
                "tests/registers_hooks.c"]):
            objects.append(compile_one(command, source, "%s.p%d.o" % (out, i),
                includes + probe + PROBE_CFLAGS))
    except RuntimeError as error:
        return [str(error)]
    linked = subprocess.run(command + probe + link + ["-static", "-o",
        str(out)] + objects, capture_output=True, text=True)
    if linked.returncode != 0:
        return ["does not link: " + linked.stderr.strip()[:600]]
    results = []
    for cpu in cpus:
        ran = subprocess.run([qemu] + (["-cpu", cpu] if cpu else []) +
            [str(out)] + arguments, capture_output=True, text=True,
            timeout=120)
        results.append((cpu, ran.returncode, ran.stdout.strip()))
    return results


def main():
    build = pathlib.Path(sys.argv[1])
    build.mkdir(parents=True, exist_ok=True)
    includes = ["-DGSEC_BUILD", "-I", str(ROOT / "include"), "-I",
        sys.argv[2]]
    flags = [f for f in sys.argv[3:] if not f.startswith("-I")]
    includes += [f for f in sys.argv[3:] if f.startswith("-I")]
    problems = []
    passed = []
    absent = []
    for number, (triple, qemu, cpus, extra) in enumerate(TARGETS):
        compilers = []
        if shutil.which(triple + "-gcc") and shutil.which(qemu):
            compilers.append(("gcc", [triple + "-gcc"]))
            if shutil.which("clang"):
                compilers.append(("clang", ["clang", "--target=" + triple]))
        if not compilers:
            if triple not in absent:
                absent.append(triple)
            continue
        whole = triple.startswith(("arm", "sparc"))
        for cc, command in compilers:
            name = " ".join([triple, cc] + extra)
            variants = [([level], []) for level in LEVELS]
            for instrumented in INSTRUMENTED:
                # Clang's coverage runtime is not installed for a cross target.
                if cc == "clang" and "--coverage" in instrumented:
                    continue
                variants.append((instrumented,
                    [] if whole else ["kept-only"]))
            for n, (variant, arguments) in enumerate(variants):
                got = run(build, "%d-%s-%d" % (number, cc, n), command, qemu,
                    cpus, includes, flags + variant, extra, arguments)
                wrong = [g for g in got if isinstance(g, str) or g[1] != 0]
                if wrong:
                    problems.append("%s with %s: %s" % (name,
                        " ".join(variant), wrong[0]))
            control = run(build, "%d-%s-unclear" % (number, cc), command,
                qemu, cpus, includes,
                flags + ["-O2", "-DGSEC_NO_REGISTER_CLEAR"], extra, [])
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
        print("check-registers-cross: the registers read as promised: " +
            ", ".join(passed))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
