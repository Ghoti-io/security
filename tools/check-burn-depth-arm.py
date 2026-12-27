#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
# Copyright (C) 2026 Corey Pennycuff
"""The stack depth and residue gates on 32-bit Arm.

A clear is deep enough for the frames of the code that was measured, and 32-bit
Arm frames are not those of the hosts `make test` runs on. So for each 32-bit
Arm target check-cross-build.py builds, with each compiler at each level, this
builds the depth test (tests/unit/test_burn_depth.cpp, with GSEC_BURN_PROBE)
and each of the stack residue scans and runs them, under qemu or natively. Then it shows the depth test failing with the clear of the
buffering updates cut to 64 bytes.

Each target needs a GCC C and C++ cross compiler, Clang if it is asked, and
cutil and gtest built for that ABI behind pkg-config: ARM_PKG_CONFIG_HF and
ARM_PKG_CONFIG_EL name the directories of their .pc files, hard and soft float.
ARM_LIBRARY_PATH_HF and _EL name where the shared libraries are. ARM_RUNNER is
what runs a program, "{triple}" replaced by the target's; it is
"qemu-arm -L /usr/{triple}" and is set empty where the programs run by
themselves. Anything missing fails the gate.

Usage: check-burn-depth-arm.py BUILD_DIR TARGETS COMPILERS LEVELS JOBS FILTER
       SCANS
"""

import concurrent.futures
import importlib.util
import os
import pathlib
import re
import shlex
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

spec = importlib.util.spec_from_file_location(
    "cross", ROOT / "tools/check-cross-build.py")
cross = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cross)

ARM = [t for t in cross.TARGETS if t[0].startswith(("armhf", "armel"))]

# The clear cut to this in the control, which has to fail.
SHALLOW = "-DGSEC_BUFFERED_CLEAR_BYTES=64u"


def build_and_run(where, target, compiler, level, jobs, wanted, scans=(),
        extra=""):
    """None, or why this configuration does not pass."""
    name, triple, flags, _ = target
    abi = "HF" if triple.endswith("hf") else "EL"
    directory = where / ("%s-%s-%s%s" % (name, compiler, level,
        "-shallow" if extra else ""))
    if compiler == "gcc":
        cc, cxx = triple + "-gcc", triple + "-g++"
    else:
        cc = "clang --target=" + triple
        cxx = "clang++ --target=" + triple
    cc = " ".join([cc] + flags)
    cxx = " ".join([cxx] + flags)
    environment = {k: v for k, v in os.environ.items()
        if k not in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL", "PKG_CONFIG_PATH")}
    pkgconfig = os.environ.get("ARM_PKG_CONFIG_" + abi)
    if not pkgconfig:
        return "ARM_PKG_CONFIG_%s is not set" % abi
    environment["PKG_CONFIG_LIBDIR"] = pkgconfig
    environment["LD_LIBRARY_PATH"] = os.environ.get(
        "ARM_LIBRARY_PATH_" + abi, "")
    runner = shlex.split(os.environ.get(
        "ARM_RUNNER", "qemu-arm -L /usr/{triple}").replace("{triple}", triple))

    found = {}
    programs = [("testBurn_depth", "probe", "-DGSEC_BURN_PROBE " + extra)]
    programs += [(scan, "scan", "") for scan in scans]
    for program, kind, defines in programs:
        tree = directory / kind
        binary = tree / "apps" / program
        made = subprocess.run(["make", "--no-print-directory", "-j%d" % jobs,
            "BUILD_DIR=%s" % tree, "CC=%s" % cc, "CXX=%s" % cxx,
            "AR=%s-ar" % triple, "TEST_GATES=",
            "EXTRA_CFLAGS=-%s -g0 %s" % (level, defines), str(binary)],
            cwd=ROOT, capture_output=True, text=True, env=environment)
        if made.returncode != 0:
            return "%s does not build:\n    %s" % (program, cross.tail(made))
        command = runner + [str(binary)]
        if kind == "probe":
            command.append("--gtest_filter=" + wanted)
            environment["GSEC_BURN_DEPTH"] = "1"
        else:
            command.append("--gtest_filter=*LeftOnTheStack*")
        ran = subprocess.run(command, cwd=ROOT, capture_output=True,
            text=True, env=environment, errors="replace")
        environment.pop("GSEC_BURN_DEPTH", None)
        tree.mkdir(parents=True, exist_ok=True)
        (tree / (program + ".log")).write_text(ran.stdout + ran.stderr)
        out = ran.stdout
        complaints = [line for line in out.splitlines()
            if line.startswith("left ") or "Which is:" in line
            or "the call used" in line
            or "clear" in line and "Failure" not in line
            and not line.startswith("depth ")]
        if (ran.returncode != 0 or "SKIPPED" in out
                or not re.search(r"\[  PASSED  \] [1-9]", out)):
            return "%s fails (status %d, %s):\n    %s" % (program,
                ran.returncode, tree / (program + ".log"),
                "\n    ".join(complaints[:8]))
        if kind == "probe":
            found["calls"] = len(re.findall(r"^depth ", out, re.M))
            # The least the clear of any call reached past what it used.
            found["spare"] = min(int(c) - int(u) for u, c in re.findall(
                r"^depth .* used +(\d+) cleared +(\d+)$", out, re.M))
    return found


def main():
    where = pathlib.Path(sys.argv[1]).resolve()
    asked = sys.argv[2].split()
    compilers = sys.argv[3].split()
    levels = sys.argv[4].split()
    jobs = max(1, int(sys.argv[5]))
    wanted = sys.argv[6]
    scans = sys.argv[7].split()
    targets = ARM if asked == ["all"] else [t for t in ARM if t[0] in asked]
    unknown = [] if asked == ["all"] else sorted(set(asked)
        - {t[0] for t in ARM})
    if unknown or not targets or not compilers or not levels or not scans:
        print("check-burn-depth-arm: nothing to check, or unknown targets %s"
            % " ".join(unknown), file=sys.stderr)
        return 1

    failed = 0
    with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        futures = {pool.submit(build_and_run, where, t, c, l, 2, wanted, scans):
            "%s %s -%s" % (t[0], c, l)
            for t in targets for c in compilers for l in levels}
        for future in concurrent.futures.as_completed(futures):
            label, result = futures[future], future.result()
            if isinstance(result, str):
                failed += 1
                print("check-burn-depth-arm: %s: %s" % (label, result))
            else:
                print("check-burn-depth-arm: %s: %d calls within their clears,"
                    " the closest with %d bytes to spare; nothing left"
                    % (label, result["calls"], result["spare"]))
            sys.stdout.flush()
    print("check-burn-depth-arm: %d of %d configurations pass"
        % (len(futures) - failed, len(futures)))

    # The gate has to be able to fail.
    for compiler in compilers:
        result = build_and_run(where, targets[0], compiler, "O2", jobs,
            "BurnDepth.Symmetric", extra=SHALLOW)
        if not (isinstance(result, str) and "the call used" in result):
            failed += 1
            print("check-burn-depth-arm: with the buffering updates' clear cut"
                " to 64 bytes, %s %s did not fail for it: %s"
                % (targets[0][0], compiler, result))
        else:
            print("check-burn-depth-arm: with the buffering updates' clear cut"
                " to 64 bytes, %s %s fails" % (targets[0][0], compiler))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
