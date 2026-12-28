#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
# Copyright (C) 2026 Corey Pennycuff
"""The stack depth and residue gates on every target the library claims.

A clear is deep enough for the frames of the code that was measured, and those
differ from target to target by more than a factor of two. So for each target
check-cross-build.py builds, with each compiler at each level, this builds the
depth test (tests/unit/test_burn_depth.cpp, with GSEC_BURN_PROBE) and each of
the stack residue scans, and runs them natively, under qemu or under wine.
Then, on each target and with each compiler, it shows both kinds of check
failing: the depth test with the curves' clears and the buffering updates'
cut to 64 bytes, and the elliptic-curve scan with the curves' cut to 64 bytes.

Each foreign target needs a GCC C and C++ cross compiler, Clang if it is asked,
a runner, and cutil and gtest built for its ABI behind pkg-config. The host's
own target needs only what `make test` does. The environment says where the
rest is, with "{triple}" standing for the target's GNU triple in each:

  BURN_PKG_CONFIG    directories of the .pc files, separated by colons
  BURN_LIBRARY_PATH  where the shared libraries are, separated by colons
  BURN_RUNNER        what runs a program. By default qemu for a Linux target,
                     with /usr/{triple} as its root, and wine for a Windows
                     one; set it empty where the programs run by themselves
  BURN_RUN_TIMEOUT   seconds one build or one program may take (14400)

Anything missing fails the gate, and so does a run that reaches its time.
make itself has to find a cutil before it runs anything, so PKG_CONFIG_PATH
must name one: any of the targets' will do.

Usage: check-burn-depth-cross.py BUILD_DIR TARGETS COMPILERS LEVELS JOBS
       FILTER SCANS [MAKE-VARIABLE=VALUE...]

FILTER is the depth test's, "*" for all of it. SCANS names the scan programs;
"none" builds and runs only the depth test, which is not the gate.
"""

import concurrent.futures
import importlib.util
import os
import pathlib
import re
import shlex
import shutil
import signal
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

spec = importlib.util.spec_from_file_location(
    "cross", ROOT / "tools/check-cross-build.py")
cross = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cross)

# A level by name, where it is more than the optimization option.
LEVEL_FLAGS = {
    "O3-unroll": "-O3 -funroll-loops",
    "O0-protector": "-O0 -fstack-protector-all",
    "O2-protector": "-O2 -fstack-protector-all",
}

# The tests in test_burn_depth.cpp. Fewer passing under "*" is a failure.
DEPTH_TESTS = 8

# What the controls plant: the clears cut to 64 bytes.
SHALLOW = "-DGSEC_CURVE_CLEAR_BYTES=64u -DGSEC_BUFFERED_CLEAR_BYTES=64u"
SHALLOW_SCAN = "testEc_stack"

QEMU = {"i686": "i386", "arm": "arm", "aarch64": "aarch64",
    "riscv64": "riscv64", "s390x": "s390x", "sparc64": "sparc64",
    "powerpc64": "ppc64", "powerpc64le": "ppc64le", "powerpc": "ppc",
    "x86_64": "x86_64"}

LIMIT = int(os.environ.get("BURN_RUN_TIMEOUT", "14400"))


def limited(command, environment):
    """subprocess.run, but the whole process group dies at the time limit."""
    process = subprocess.Popen(command, cwd=ROOT, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        errors="replace", env=environment, start_new_session=True)
    try:
        out, err = process.communicate(timeout=LIMIT)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        out, err = process.communicate()
        err += "\nkilled: did not finish within %d seconds\n" % LIMIT
    return subprocess.CompletedProcess(command, process.returncode, out, err)


def diagnostics(run):
    """What the compiler or linker said, without the command lines."""
    lines = [line for line in (run.stdout + run.stderr).splitlines()
        if " -std=c" not in line]
    errors = [line for line in lines
        if re.search(r"error|Error|undefined|No rule|\*\*\*", line)]
    return "\n    ".join((errors or lines)[:8])[:900]


class Toolchain:
    """How one target is built and run with one compiler."""

    def __init__(self, target, compiler, host, make_variables):
        self.name, self.triple, flags, self.uname = target
        if self.triple is None:
            cc = host if compiler == "gcc" else "clang"
            cxx = "g++" if compiler == "gcc" else "clang++"
            ar = "ar"
        elif compiler == "gcc":
            cc, cxx = self.triple + "-gcc", self.triple + "-g++"
            ar = self.triple + "-ar"
        else:
            cc = "clang --target=" + self.triple
            cxx = "clang++ --target=" + self.triple
            ar = self.triple + "-ar"
        self.cc = " ".join([cc] + flags)
        self.cxx = " ".join([cxx] + flags)
        self.ar = ar
        self.suffix = ".exe" if self.uname else ""
        self.make_variables = make_variables
        if self.uname:
            self.make_variables = make_variables + ["UNAME_S=" + self.uname]

    def environment(self):
        """The environment for a build and a run, and the runner; or the
        reason there is none."""
        environment = {k: v for k, v in os.environ.items()
            if k not in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL")}
        if self.triple is None:
            return environment, []
        for name in ("BURN_PKG_CONFIG", "BURN_LIBRARY_PATH"):
            if name not in os.environ:
                return "%s is not set" % name
        where = lambda name: os.environ[name].replace("{triple}", self.triple)
        environment.pop("PKG_CONFIG_PATH", None)
        environment["PKG_CONFIG_LIBDIR"] = where("BURN_PKG_CONFIG")
        libraries = where("BURN_LIBRARY_PATH")
        if self.uname:
            # The compiler's own DLLs are wherever it keeps them.
            found = subprocess.run([self.triple + "-g++",
                "-print-file-name=libstdc++-6.dll"], capture_output=True,
                text=True).stdout.strip()
            paths = [p for p in libraries.split(":") if p]
            paths.append(os.path.dirname(found))
            environment["WINEPATH"] = ";".join("Z:" + p for p in paths)
            environment.setdefault("WINEDEBUG", "-all")
            environment.pop("LD_LIBRARY_PATH", None)
            default = "wine"
        else:
            environment["LD_LIBRARY_PATH"] = libraries
            default = "qemu-%s -L /usr/{triple}" % QEMU[
                self.triple.split("-")[0]]
        runner = os.environ.get("BURN_RUNNER", default)
        return environment, shlex.split(runner.replace("{triple}", self.triple))

    def compiler_for_tests(self, environment):
        """The C++ compiler, told where this target's gtest is: the makefile
        asks pkg-config for that only when it links."""
        if self.triple is None:
            return self.cxx
        found = subprocess.run(["pkg-config", "--cflags-only-I", "gtest"],
            capture_output=True, text=True, env=environment)
        return " ".join([self.cxx] + found.stdout.split())


def build_and_run(where, toolchain, label, level, wanted, scans, extra="",
        depth=True):
    """(found, failures). `found` is what the depth test measured."""
    directory = where / label
    made_environment = toolchain.environment()
    if isinstance(made_environment, str):
        return {}, [made_environment]
    environment, runner = made_environment
    flags = LEVEL_FLAGS.get(level, "-" + level) + " -g0 " + extra
    found, failures = {}, []

    kinds = []
    if depth:
        kinds.append(("probe", ["testBurn_depth"], "-DGSEC_BURN_PROBE"))
    if scans:
        kinds.append(("scan", scans, ""))
    for kind, programs, defines in kinds:
        tree = directory / kind
        tree.mkdir(parents=True, exist_ok=True)
        binaries = [tree / "apps" / (p + toolchain.suffix) for p in programs]
        made = limited(["make", "--no-print-directory", "-j2",
            "BUILD_DIR=%s" % tree, "CC=%s" % toolchain.cc,
            "CXX=%s" % toolchain.compiler_for_tests(environment), "AR=%s" % toolchain.ar, "TEST_GATES=",
            "EXTRA_CFLAGS=%s %s" % (flags, defines)]
            + (["TEST_AFTER="] if toolchain.uname and kind == "probe" else [])
            # Not every test source is free of warnings when built for
            # Windows, or against a gtest whose headers are not the system's,
            # and what this measures is the stack. The library's own objects
            # keep -Werror.
            + ["EXTRA_CXXFLAGS=-Wno-error"]
            + toolchain.make_variables + [str(b) for b in binaries],
            environment)
        if made.returncode != 0:
            (tree / "build.log").write_text(made.stdout + made.stderr)
            failures.append("%s does not build:\n    %s"
                % (kind, diagnostics(made)))
            continue
        for program, binary in zip(programs, binaries):
            command = runner + [str(binary)]
            run_environment = dict(environment)
            expected = None
            if kind == "probe":
                command.append("--gtest_filter=" + wanted)
                run_environment["GSEC_BURN_DEPTH"] = "1"
                if wanted == "*":
                    expected = DEPTH_TESTS
            elif program != "testStack_scan":
                command.append("--gtest_filter=*LeftOnTheStack*")
                expected = 1
            ran = limited(command, run_environment)
            out = ran.stdout.replace("\r", "")
            log = tree / (program + ".log")
            log.write_text(out + ran.stderr)
            if kind == "probe":
                measured = [(int(u), int(c)) for u, c in re.findall(
                    r"^depth .* used +(\d+) cleared +(\d+)$", out, re.M)]
                if measured:
                    found["calls"] = len(measured)
                    # The least a clear reached past what its call used.
                    found["spare"] = min(c - u for u, c in measured)
            passed = re.search(r"\[  PASSED  \] (\d+) test", out)
            if (ran.returncode == 0 and passed and int(passed.group(1)) > 0
                    and (expected is None or int(passed.group(1)) == expected)
                    and "SKIPPED" not in out):
                continue
            complaints = [line for line in (out + ran.stderr).splitlines()
                if line.startswith(("left ", "killed: "))
                or "Which is:" in line or "the call used" in line
                or "SKIPPED" in line or "secret left" in line]
            failures.append("%s fails (status %d, %s):\n    %s" % (program,
                ran.returncode, log, "\n    ".join(complaints[:8])))
        if not failures:
            shutil.rmtree(tree / "objects", ignore_errors=True)
            shutil.rmtree(tree / "apps", ignore_errors=True)
    return found, failures


def control(where, toolchain, label, scans):
    """Why the planted shallow clears were not caught, or nothing."""
    wrong = []
    _, failures = build_and_run(where, toolchain, label + "-shallow", "O2",
        "BurnDepth.Curves:BurnDepth.Symmetric", [], extra=SHALLOW)
    if not any("the call used" in f for f in failures):
        wrong.append("the depth test did not fail for the depth: %s"
            % (failures or "it passed"))
    if scans:
        _, failures = build_and_run(where, toolchain, label + "-shallow-scan",
            "O0", "*", [SHALLOW_SCAN], extra=SHALLOW, depth=False)
        if not any("left " in f or "secret left" in f for f in failures):
            wrong.append("%s did not find a secret: %s"
                % (SHALLOW_SCAN, failures or "it passed"))
    return wrong


def main():
    where = pathlib.Path(sys.argv[1]).resolve()
    host, asked = sys.argv[2], sys.argv[3].split()
    compilers = sys.argv[4].split()
    levels = sys.argv[5].split()
    jobs = max(1, int(sys.argv[6]))
    wanted = sys.argv[7]
    scans = [] if sys.argv[8] == "none" else sys.argv[8].split()
    make_variables = sys.argv[9:]
    targets = [t for t in cross.TARGETS if asked == ["all"] or t[0] in asked]
    unknown = sorted(set(asked) - {t[0] for t in cross.TARGETS} - {"all"})
    if unknown or not targets or not compilers or not levels:
        print("check-burn-depth-cross: nothing to check, or unknown targets %s"
            % " ".join(unknown), file=sys.stderr)
        return 1

    toolchains = {(t[0], c): Toolchain(t, c, host, make_variables)
        for t in targets for c in compilers}
    if any(t.uname for t in toolchains.values()) and shutil.which("wineboot"):
        # Once, before programs run beside one another and each tries to.
        limited(["wineboot", "--init"], dict(os.environ, WINEDEBUG="-all"))

    failed = 0
    with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        futures = {}
        for (name, compiler), toolchain in toolchains.items():
            for level in levels:
                label = "%s-%s-%s" % (name, compiler, level)
                futures[pool.submit(build_and_run, where, toolchain, label,
                    level, wanted, scans)] = "%s %s -%s" % (name, compiler,
                    level)
            label = "%s-%s" % (name, compiler)
            futures[pool.submit(control, where, toolchain, label, scans)] = (
                "%s %s control" % (name, compiler))
        for future in concurrent.futures.as_completed(futures):
            label, result = futures[future], future.result()
            if label.endswith("control"):
                failures, found = result, {}
                good = "planted shallow clears are found"
            else:
                found, failures = result
                good = "%s calls within their clears, the closest with %s " \
                    "bytes to spare%s" % (found.get("calls"),
                    found.get("spare"), "; nothing left" if scans else "")
            if failures:
                failed += 1
                for failure in failures:
                    print("check-burn-depth-cross: %s: %s" % (label, failure))
                if found:
                    print("check-burn-depth-cross: %s: closest spare %d"
                        % (label, found["spare"]))
            else:
                print("check-burn-depth-cross: %s: %s" % (label, good))
            sys.stdout.flush()
    print("check-burn-depth-cross: %d of %d configurations and controls pass%s"
        % (len(futures) - failed, len(futures),
        "" if scans else " (no residue scan was run: this is not the gate)"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
