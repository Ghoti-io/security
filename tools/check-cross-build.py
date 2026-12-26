#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
# Copyright (C) 2026 Corey Pennycuff
"""The whole library, built by the Makefile for every target it claims.

A file that compiles on the host says nothing about the arm of it that another
target compiles. So each target gets every object and the static archive, built
by `make` with that compiler, which therefore gets the library's warning flags,
-Werror among them, and whichever hardening flags it accepts. That is done as
released, at each other optimization level, and under each kind of
instrumentation. The archive of an ELF target is then linked whole into a
shared object, which may not have text relocations or leave one of the
library's own symbols undefined; cutil's and the C library's are left open,
since neither is built for the target.

A compiler that is asked for and not installed fails the gate. Run with no
arguments from `make check-cross-build`, which passes them.

Usage: check-cross-build.py BUILD_DIR STATIC_NAME HOSTCC TARGETS COMPILERS
       JOBS [MAKE-VARIABLE=VALUE...]
"""

import concurrent.futures
import os
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Every symbol of the library is renamed to start with this and then the
# version, which is left off so that a new version is still matched.
NAMESPACE = "ghotiio_security_"
# What an undefined symbol of the library's own starts with. The last three are
# names that missed the renaming, as one written in an asm statement can.
OWN = (NAMESPACE, "gsec_", "registers_", "stack_clear_")

# name, GNU triple (None: the host), flags, UNAME_S for a Windows build.
TARGETS = [
    ("x86-64", None, [], None),
    ("i686", "i686-linux-gnu", [], None),
    ("i686-sse2", "i686-linux-gnu", ["-msse2"], None),
    ("aarch64", "aarch64-linux-gnu", [], None),
    ("armhf-arm", "arm-linux-gnueabihf", ["-march=armv7-a+fp", "-marm"], None),
    ("armhf-thumb2", "arm-linux-gnueabihf", ["-march=armv7-a+fp", "-mthumb"],
        None),
    ("armel-v5te-arm", "arm-linux-gnueabi", ["-march=armv5te", "-marm"], None),
    ("armel-v5te-thumb", "arm-linux-gnueabi", ["-march=armv5te", "-mthumb"],
        None),
    ("armel-v6-arm", "arm-linux-gnueabi", ["-march=armv6", "-marm"], None),
    ("armel-v6-thumb", "arm-linux-gnueabi", ["-march=armv6", "-mthumb"], None),
    ("armel-v7-arm", "arm-linux-gnueabi", ["-march=armv7-a", "-marm"], None),
    ("armel-v7-thumb", "arm-linux-gnueabi", ["-march=armv7-a", "-mthumb"],
        None),
    ("riscv64", "riscv64-linux-gnu", [], None),
    ("s390x", "s390x-linux-gnu", [], None),
    ("sparc64", "sparc64-linux-gnu", [], None),
    ("ppc64", "powerpc64-linux-gnu", [], None),
    ("ppc64le", "powerpc64le-linux-gnu", [], None),
    ("ppc32", "powerpc-linux-gnu", [], None),
    ("mingw64", "x86_64-w64-mingw32", [], "MINGW64_NT-10.0"),
    ("mingw32", "i686-w64-mingw32", [], "MINGW32_NT-10.0"),
]

# name, EXTRA_CFLAGS. The first is the library as released.
VARIANTS = [
    ("release", ""),
    ("O0", "-O0"), ("O1", "-O1"), ("O3", "-O3"), ("Og", "-Og"), ("Os", "-Os"),
    ("coverage", "--coverage -O0"),
    ("coverage-O2", "--coverage"),
    ("instrument-O0", "-O0 -finstrument-functions"),
    ("instrument-O2", "-finstrument-functions"),
    ("trace-pc-O0", "-O0 -fsanitize-coverage=trace-pc"),
    ("trace-pc-O2", "-fsanitize-coverage=trace-pc"),
]


def tail(run):
    """The compiler's diagnostics, without the command lines around them."""
    lines = [line for line in (run.stdout + run.stderr).splitlines()
        if " -std=c17 " not in line]
    errors = [line for line in lines
        if re.search(r"error|Error|warning|sorry|undefined", line)]
    return "\n    ".join((errors or lines)[:6])[:900]


def build(job):
    where, static, host, make_variables, compiler, target, variant = job
    name, triple, flags, uname = target
    label = "%s %s %s" % (name, compiler, variant[0])
    if triple is None:
        cc = host if compiler == "gcc" else "clang"
        ar, nm = "ar", "nm"
    else:
        cc = (triple + "-gcc" if compiler == "gcc"
            else "clang --target=" + triple)
        ar, nm = triple + "-ar", triple + "-nm"
    cc = " ".join([cc] + flags)
    directory = where / ("%s-%s-%s" % (name, compiler, variant[0]))
    archive = directory / "apps" / static
    command = ["make", "--no-print-directory", "-j2",
        "BUILD_DIR=%s" % directory, "CC=%s" % cc, "AR=%s" % ar, "TEST_GATES=",
        "EXTRA_CFLAGS=%s" % variant[1], str(archive)] + make_variables
    if uname:
        command.append("UNAME_S=" + uname)
    environment = {k: v for k, v in os.environ.items()
        if k not in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL")}
    made = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
        env=environment)
    if made.returncode != 0:
        return label, "does not build:\n    " + tail(made)
    if uname:
        return label, None
    shared = directory / "linked.so"
    linked = subprocess.run(cc.split() + ["-shared", "-o", str(shared),
        "-Wl,-z,text", "-Wl,--whole-archive", str(archive),
        "-Wl,--no-whole-archive"], capture_output=True, text=True)
    if linked.returncode != 0:
        return label, "does not link:\n    " + tail(linked)
    symbols = subprocess.run([nm, str(shared)], capture_output=True,
        text=True)
    if symbols.returncode != 0:
        return label, "%s cannot read the linked library" % nm
    rows = [line.split() for line in symbols.stdout.splitlines()]
    # A defined symbol has an address before its type; an undefined one does
    # not.
    if not any(len(row) == 3 and row[2].startswith(NAMESPACE) for row in rows):
        return label, ("defines nothing named %s*, so its own undefined "
            "symbols cannot be told apart" % NAMESPACE)
    own = [row[1] for row in rows
        if len(row) == 2 and row[1].startswith(OWN)]
    if own:
        return label, "leaves its own symbols undefined: " + " ".join(own[:6])
    return label, None


def main():
    where = pathlib.Path(sys.argv[1]).resolve()
    static, host = sys.argv[2], sys.argv[3]
    wanted, compilers = sys.argv[4].split(), sys.argv[5].split()
    jobs, make_variables = int(sys.argv[6]), sys.argv[7:]
    targets = [t for t in TARGETS if wanted == ["all"] or t[0] in wanted]
    unknown = set(wanted) - {t[0] for t in TARGETS} - {"all"}
    if unknown or not targets or not compilers:
        print("check-cross-build: nothing to build, or no target of the name %s"
            % " ".join(sorted(unknown)), file=sys.stderr)
        return 1
    problems, work = [], []
    for target in targets:
        for compiler in compilers:
            triple = target[1]
            program = ("clang" if compiler == "clang"
                else host.split()[0] if triple is None else triple + "-gcc")
            needed = [program] + ([triple + "-ar"] if triple else [])
            absent = [p for p in needed if not shutil.which(p)]
            if absent:
                problems.append("%s %s: no %s here" % (target[0], compiler,
                    " or ".join(absent)))
                continue
            work += [(where, static, host, make_variables, compiler, target,
                variant) for variant in VARIANTS]
    shutil.rmtree(where, ignore_errors=True)
    with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        results = list(pool.map(build, work))
    problems += ["%s: %s" % (label, wrong) for label, wrong in results if wrong]
    for problem in problems:
        print("check-cross-build: " + problem, file=sys.stderr)
    built = sum(1 for _, wrong in results if not wrong)
    print("check-cross-build: %d of %d builds of the whole library are clean, "
        "%d targets" % (built, len(results), len(targets)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
