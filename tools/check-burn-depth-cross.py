#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
# Copyright (C) 2026 Corey Pennycuff
"""The stack depth and residue gates on every target the library claims.

A clear is deep enough for the frames of the code that was measured, and those
differ from target to target by more than a factor of two. So for each target
check-cross-build.py builds, with each compiler at each level, this builds the
depth test (tests/unit/test_burn_depth.cpp, with GSEC_BURN_PROBE) and each of
the stack residue scans, and runs them natively, under qemu or under wine.
Then, on each target and with each compiler, it shows the checks failing: for
each family of clear, one build with that family's clear alone cut to 64 bytes,
in which the depth test of that family has to fail on its own calls, and the
elliptic-curve and SLH-DSA stack tests with their clears cut the same way. The
clear of a buffering update is a family only on 32-bit Arm, where alone it is
used.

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
       FILTER SCANS ALL-SCANS [MAKE-VARIABLE=VALUE...]

FILTER is the depth test's, "*" for all of it. SCANS names the scan programs;
"none" builds and runs only the depth test. A run with fewer targets,
compilers, levels, tests or scans than the whole gate says that it is partial
and what it left out.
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

# The whole gate, against which a run says what it left out.
ALL_COMPILERS = ["gcc", "clang"]
ALL_LEVELS = ["O0", "O1", "O2", "O3", "Og", "Os", "O3-unroll", "O0-protector",
    "O2-protector"]

# The controls: each family of clear, its number in src/core/burn_probe.h, the
# depth tests that hold it, and the calls that each have to fail for the depth
# when that family's clear alone is cut.
FAMILIES = [
    ("hash", 1, "Symmetric", [r"(sha|md5)"]),
    ("mac", 2, "Symmetric", [r"(hmac|hkdf|pbkdf2)"]),
    ("aes", 3, "Symmetric", [r"aes"]),
    ("chacha", 4, "Symmetric", [r"chacha20"]),
    ("cipher", 5, "Symmetric", [r"(des|rc2|rc4)"]),
    ("kdf", 6, "Symmetric", [r"argon2", r"scrypt"]),
    ("bcrypt", 7, "Symmetric", [r"bcrypt"]),
    ("buffered", 8, "Symmetric", [r"(sha|md5)[^:]* update",
        r"hmac update"]),
    ("rsa-encrypt", 9, "Symmetric", [r"rsa"]),
    ("curves", 10, "Curves", [r"p256", r"p384", r"p521"]),
    ("curve25519", 11, "X25519:BurnDepth.Ed25519", [r"x25519", r"ed25519"]),
    ("rsa", 12, "Rsa", [r"(balanced-2048|p-shorter)", r"rsa keygen"]),
    ("mlkem", 13, "Mlkem", [r"mlkem"]),
    ("mldsa", 14, "Mldsa", [r"mldsa"]),
    ("slhdsa", 15, "Slhdsa", [r"slhdsa"]),
]
# The stack tests seen to fail too: program, the family cut, and what a failure
# for it prints.
SCAN_CONTROLS = [
    ("testEc_stack", 10, r"left |secret left"),
    ("testSlhdsa", 15, r"ASecretCallClearsTheStackBelowIt"),
]

# What a scan program runs: its residue tests, and SLH-DSA's test that a call
# zeroes the stack below it, with the number of tests expected.
SCAN_FILTER = {"testSlhdsa":
    ("*LeftOnTheStack*:*ClearsTheStackBelowIt", 2)}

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
        depth=True, options=()):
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
                only, expected = SCAN_FILTER.get(program,
                    ("*LeftOnTheStack*", 1))
                command.append("--gtest_filter=" + only)
            command += options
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
            count = int(passed.group(1)) if passed else None
            if count == 0:
                complaints.append("no test was run")
            elif expected is not None and count not in (None, expected):
                complaints.append("%d tests passed where %d are expected"
                    % (count, expected))
            failures.append("%s fails (status %d, %s):\n    %s" % (program,
                ran.returncode, log, "\n    ".join(complaints[:8])))
        if not failures:
            shutil.rmtree(tree / "objects", ignore_errors=True)
            shutil.rmtree(tree / "apps", ignore_errors=True)
    return found, failures


def plant(number):
    return "-DGSEC_PLANT_SHALLOW=%d" % number


def control_depth(where, toolchain, label, family):
    """Why one family's clear, planted shallow, was not caught, or nothing."""
    name, number, tests, calls = family
    directory = where / ("%s-shallow-%s" % (label, name))
    # SLH-DSA's test signs with every set; the first failure is enough.
    options = ["--gtest_break_on_failure"] if name == "slhdsa" else []
    shutil.rmtree(directory, ignore_errors=True)
    _, failures = build_and_run(where, toolchain, directory.name, "O2",
        "BurnDepth." + tests, [], extra=plant(number), options=options)
    log = directory / "probe" / "testBurn_depth.log"
    out = log.read_text(errors="replace") if log.exists() else ""
    missed = [c for c in calls
        if not re.search(r"^%s[^\n]*: the call used" % c, out, re.M)]
    if missed:
        return ["the depth test did not fail for the depth of %s: %s"
            % (" or ".join(missed), failures or "it passed")]
    shutil.rmtree(directory, ignore_errors=True)
    return []


def control_scan(where, toolchain, label, program, number, expected):
    """Why a stack test did not fail for a clear planted shallow, or nothing."""
    directory = where / ("%s-shallow-%s" % (label, program))
    shutil.rmtree(directory, ignore_errors=True)
    _, failures = build_and_run(where, toolchain, directory.name, "O0", "*",
        [program], extra=plant(number), depth=False)
    log = directory / "scan" / (program + ".log")
    out = log.read_text(errors="replace") if log.exists() else ""
    if not failures or not re.search(r"FAILED.*(%s)|^(%s)" % (expected,
            expected), out, re.M):
        return ["%s did not fail for it: %s"
            % (program, failures or "it passed")]
    shutil.rmtree(directory, ignore_errors=True)
    return []


def left_out(asked, compilers, levels, wanted, scans, every_scan):
    """What a run that is not the whole gate did not do."""
    missing = []
    every_target = [t[0] for t in cross.TARGETS]
    for what, got, every in (
            ("targets", every_target if asked == ["all"] else asked,
                every_target),
            ("compilers", compilers, ALL_COMPILERS),
            ("levels", levels, ALL_LEVELS),
            ("stack tests", scans, every_scan)):
        absent = [e for e in every if e not in got]
        if absent:
            missing.append("%s %s" % (what, " ".join(absent)))
    if wanted != "*":
        missing.append("depth tests outside %r" % wanted)
    return missing


def main():
    where = pathlib.Path(sys.argv[1]).resolve()
    host, asked = sys.argv[2], sys.argv[3].split()
    compilers = sys.argv[4].split()
    levels = sys.argv[5].split()
    jobs = max(1, int(sys.argv[6]))
    wanted = sys.argv[7]
    scans = [] if sys.argv[8] == "none" else sys.argv[8].split()
    every_scan = sys.argv[9].split()
    make_variables = sys.argv[10:]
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
            arm = (toolchain.triple or "").split("-")[0].startswith("arm")
            for family in FAMILIES:
                if family[0] == "buffered" and not arm:
                    continue
                futures[pool.submit(control_depth, where, toolchain, label,
                    family)] = "%s %s %s control" % (name, compiler,
                    family[0])
            for program, number, expected in SCAN_CONTROLS:
                if program in scans:
                    futures[pool.submit(control_scan, where, toolchain,
                        label, program, number, expected)] = (
                        "%s %s %s control" % (name, compiler, program))
        for future in concurrent.futures.as_completed(futures):
            label, result = futures[future], future.result()
            if label.endswith("control"):
                failures, found = result, {}
                good = "the planted shallow clear is found"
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
    passed = len(futures) - failed
    missing = left_out(asked, compilers, levels, wanted, scans, every_scan)
    if missing:
        print("check-burn-depth-cross: PARTIAL RUN, NOT THE GATE: %d of %d "
            "of what was run passed. Not run: %s." % (passed, len(futures),
            "; ".join(missing)))
    else:
        print("check-burn-depth-cross: %d of %d configurations and controls "
            "pass" % (passed, len(futures)))
    return 1 if failed or not futures else 0


if __name__ == "__main__":
    sys.exit(main())
