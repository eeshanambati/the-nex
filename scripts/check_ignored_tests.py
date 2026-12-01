#!/usr/bin/env python3
"""sprint F3: CI runs every test. Lists every Rust test marked #[ignore] and fails on any that CI
does not know about.

`cargo test --workspace` skips tests marked #[ignore], silently. This check makes each skip a
decision: every ignored test must be listed below with what runs it in CI, or exactly why CI
cannot and what covers it instead (also in docs/features/F3.md). A new ignored test, or a listed
one that was renamed or removed, fails CI with a message saying what to do.

    python scripts/check_ignored_tests.py              # check the repository (CI runs this)
    python scripts/check_ignored_tests.py --self-test

Reads files only; changes nothing.
"""

import argparse
import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# (file, test name) -> what runs it in CI, or why CI does not and what covers it instead.
KNOWN = {
    ("crates/the-nex-core/src/process_guard.rs", "napper"):
        "Not a test: a helper that other process_guard tests start on purpose (--ignored --exact) "
        "as a harmless child program. It runs inside those tests on every CI run.",
    ("crates/the-nex-core/src/process_guard.rs", "no_running_program_loses_its_protection"):
        "macOS only. CI runs it on macOS in the report-only step 'Ignored tests CI can run'; "
        "it depends on what the runner happens to be running, so it does not fail the build.",
    ("crates/the-nex-core/src/process_guard.rs", "time_one_look_at_every_process"):
        "A timing measurement, run by hand: shared CI runners give noisy times. Correctness of "
        "the same code is covered by the process_guard unit tests.",
    ("crates/the-nex-core/tests/edr_suite.rs", "bench_ai_hot_path"):
        "A release-build timing harness, run by hand. The AI hot path's correctness is covered "
        "by the edr_suite and bin_ai tests on every CI run.",
    ("crates/the-nex-core/tests/edr_suite.rs", "bench_known_bad"):
        "A release-build timing harness that needs a 1,000,000-entry list built first (minutes). "
        "The list's correctness is covered by the known_bad unit tests on every CI run.",
    ("crates/the-nex-core/tests/edr_suite.rs", "score_feature_rows"):
        "Run in CI on Windows and macOS by 'python scripts/ember_eval.py check' (the step "
        "'Binary AI on the EMBER2024 sample').",
}

ATTR = re.compile(r"#\[\s*(ignore\b|cfg_attr\s*\(.*\bignore\b)")
FN = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)")
LOOKAHEAD = 20


def ignored_in(text):
    """Names of the functions marked #[ignore] (or cfg_attr(..., ignore)) in one Rust source."""
    lines = text.splitlines()
    found = []
    for i, line in enumerate(lines):
        code = line.split("//", 1)[0]
        if not ATTR.search(code):
            continue
        name = None
        rest = code[ATTR.search(code).end():]
        match = FN.search(rest)
        if match:
            name = match.group(1)
        for later in lines[i + 1:i + 1 + LOOKAHEAD]:
            if name:
                break
            match = FN.search(later.split("//", 1)[0])
            if match:
                name = match.group(1)
        found.append(name or f"<no function after line {i + 1}>")
    return found


def scan(sources):
    """sources: iterable of (relative path, text). Returns (unknown, stale, seen)."""
    seen = set()
    for rel, text in sources:
        for name in ignored_in(text):
            seen.add((rel, name))
    unknown = sorted(seen - set(KNOWN))
    stale = sorted(set(KNOWN) - seen)
    return unknown, stale, seen


def repo_sources(root):
    for base in ("crates",):
        for folder, dirs, files in os.walk(os.path.join(root, base)):
            dirs[:] = [d for d in dirs if d not in ("target", ".git", "node_modules")]
            for name in files:
                if name.endswith(".rs"):
                    path = os.path.join(folder, name)
                    rel = os.path.relpath(path, root).replace(os.sep, "/")
                    with open(path, encoding="utf-8", errors="replace") as handle:
                        yield rel, handle.read()


def report(unknown, stale, seen, out=sys.stdout):
    for rel, name in sorted(seen):
        if (rel, name) in KNOWN:
            print(f"ignored, known: {rel}: {name}", file=out)
    for rel, name in unknown:
        print(f"::error file={rel}::{name} is marked #[ignore], so cargo test skips it, and CI does not know "
              f"why. Run it in CI, or list it with the reason in scripts/check_ignored_tests.py and "
              f"docs/features/F3.md.", file=out)
    for rel, name in stale:
        print(f"::error file={rel}::{name} is listed in scripts/check_ignored_tests.py but is no longer an "
              f"ignored test there. Remove it from the list (and docs/features/F3.md).", file=out)
    return 1 if unknown or stale else 0


def self_test():
    rel = "crates/the-nex-core/tests/edr_suite.rs"
    # Clean: the listed tests, in the shapes the code uses.
    clean = "\n".join([
        "#[test]", "#[ignore]", "fn bench_ai_hot_path() {}",
        "#[test]", "#[ignore]", "fn bench_known_bad() {}",
        "/// doc", "#[test]", "#[ignore]", "fn score_feature_rows() {",
        "}",
    ])
    assert ignored_in(clean) == ["bench_ai_hot_path", "bench_known_bad", "score_feature_rows"], ignored_in(clean)
    assert ignored_in('    #[ignore = "timing, by hand"]\n    fn time_it() {}') == ["time_it"]
    assert ignored_in("#[test] #[ignore] fn one_line() {}") == ["one_line"]
    # Bad: a new ignored test nobody listed is reported, also behind cfg_attr.
    bad = "#[test]\n#[ignore]\nfn sneaky_new_test() {}\n#[cfg_attr(windows, ignore)]\n#[test]\nfn only_skipped_on_windows() {}\n"
    unknown, _, _ = scan([(rel, clean), ("crates/x/src/lib.rs", bad)])
    assert unknown == [("crates/x/src/lib.rs", "only_skipped_on_windows"), ("crates/x/src/lib.rs", "sneaky_new_test")], unknown
    # Comments and plain text are not attributes; #[test] alone is not ignored.
    assert ignored_in("// #[ignore]\nfn commented_out() {}\n#[test]\nfn normal() {}\n") == []
    # Malformed: an attribute with no function after it is still reported, never dropped.
    assert ignored_in("#[ignore]") == ["<no function after line 1>"]
    assert ignored_in("") == [] and ignored_in("\x00\xff garbage #[") == []
    # Stale: a listed test that disappeared is reported.
    _, stale, _ = scan([(rel, "#[test]\n#[ignore]\nfn bench_ai_hot_path() {}\n")])
    assert (rel, "bench_known_bad") in stale and (rel, "score_feature_rows") in stale, stale
    # Weakening attempt: renaming an unknown test to a listed name in another file does not pass.
    unknown, _, _ = scan([("crates/x/src/lib.rs", "#[test]\n#[ignore]\nfn score_feature_rows() {}\n")])
    assert unknown == [("crates/x/src/lib.rs", "score_feature_rows")], unknown
    # Huge input: 200,000 lines scan quickly.
    start = time.monotonic()
    big = "\n".join(["#[test]", "fn t() { let x = 1; }"] * 100_000)
    assert ignored_in(big) == []
    assert time.monotonic() - start < 10, "scan is too slow"
    # The output names what to do.
    class Sink:
        def __init__(self):
            self.text = ""

        def write(self, s):
            self.text += s

    sink = Sink()
    assert report([("crates/x/src/lib.rs", "sneaky_new_test")], [], set(), out=sink) == 1
    assert "check_ignored_tests.py" in sink.text and "docs/features/F3.md" in sink.text
    assert report([], [], set(), out=Sink()) == 0
    print("check_ignored_tests: self-test passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--self-test", action="store_true", help="test this checker on built-in examples")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    unknown, stale, seen = scan(repo_sources(ROOT))
    code = report(unknown, stale, seen)
    print(f"{len(seen)} ignored test(s); {len(unknown)} unknown, {len(stale)} listed but gone")
    return code


if __name__ == "__main__":
    sys.exit(main())
