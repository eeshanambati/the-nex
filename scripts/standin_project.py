#!/usr/bin/env python3
"""A harmless stand-in for a developer's Python desktop assistant (JARVIS-style), for tests.

It imitates what such a project looks like on disk and does at run time, without anything real:

    python scripts/standin_project.py create <empty folder>     lay out the project
    python scripts/standin_project.py workload <project folder> do what the assistant does, from
        a copy of this script inside the project (so its programs start from the project):
        - write many small note files quickly (its memory)
        - start PowerShell and cmd with hidden windows, a policy bypass and long command lines
          that only print text; one runs a script from the project with a web address as its
          text, the way a spoken answer would (the command guard ends that one unless the
          project is a trusted work folder)
        - start a browser-automation-style child (a Python process with Playwright-like
          arguments that exits at once; no browser is started)
        - add and remove a startup entry in a startup folder INSIDE the project (never the
          system's Run keys or Startup folder)
    python scripts/standin_project.py --self-test

Nothing here downloads, decodes anything real or runs anything but the text it prints. It refuses
folders outside the system temporary folder, the repository's target/ folder and the live
checks' sandbox, and folders it did not make, so it cannot touch real work.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

MARKER = ".thenex-standin"
ROOT = Path(__file__).resolve().parent.parent
NOTES = 300
LONG_TEXT = "jarvis-standin " * 120  # about 1,800 characters: a long command line
# What a spoken answer that names a web page looks like on a command line. Only printed.
SAYS_URL = "Opening https://example.com/docs for you"


def allowed_parents():
    return [Path(tempfile.gettempdir()).resolve(), (ROOT / "target").resolve(),
            (ROOT / "thenex_live_sandbox").resolve()]


def check_place(folder: Path, must_exist: bool) -> Path:
    """The folder resolved, or SystemExit: only under the allowed parents, and only one we made."""
    real = folder.resolve()
    if not any(real != parent and parent in real.parents for parent in allowed_parents()):
        raise SystemExit(f"refusing {real}: only folders under the temp folder, target/ or the live sandbox are used")
    if must_exist:
        if not (real / MARKER).is_file():
            raise SystemExit(f"refusing {real}: not a stand-in project made by this script")
    elif real.exists() and any(real.iterdir()):
        raise SystemExit(f"refusing {real}: the folder is not empty")
    return real


def create(folder: Path) -> Path:
    project = check_place(folder, must_exist=False)
    (project / "jarvis_standin" / "skills").mkdir(parents=True, exist_ok=True)
    (project / MARKER).write_text("made by scripts/standin_project.py\n", encoding="utf-8")
    (project / "pyproject.toml").write_text(
        '[project]\nname = "jarvis-standin"\nversion = "0.1.0"\nrequires-python = ">=3.11"\n'
        'dependencies = ["PySide6", "playwright"]\n\n[project.scripts]\n'
        'jarvis-standin = "jarvis_standin.main:main"\n',
        encoding="utf-8",
    )
    (project / "requirements.txt").write_text("PySide6\nplaywright\n", encoding="utf-8")
    (project / "jarvis_standin" / "__init__.py").write_text("", encoding="utf-8")
    (project / "jarvis_standin" / "main.py").write_text(
        '"""Stand-in entry point: the imports a PySide6 assistant has. Never run by the tests."""\n'
        "from PySide6.QtWidgets import QApplication  # noqa: F401\n\n\n"
        "def main():\n    print('jarvis stand-in')\n",
        encoding="utf-8",
    )
    (project / "jarvis_standin" / "skills" / "automation.ps1").write_text(
        "Write-Output 'stand-in automation step'\n", encoding="utf-8"
    )
    (project / "jarvis_standin" / "skills" / "decode.sh").write_text(
        "echo aGk= | base64 -D\nsleep 3\n", encoding="utf-8"
    )
    (project / "jarvis_standin" / "skills" / "say.ps1").write_text(
        "param([string]$Text)\nWrite-Output $Text\nStart-Sleep -Seconds 3\n", encoding="utf-8"
    )
    (project / "memory").mkdir(exist_ok=True)
    (project / "startup").mkdir(exist_ok=True)
    return project


def write_notes(project: Path, count: int = NOTES) -> int:
    memory = project / "memory"
    for n in range(count):
        (memory / f"note-{n:04}.md").write_text(f"# note {n}\nremembered at {time.time()}\n", encoding="utf-8")
    return count


def commands(project: Path):
    """The child processes of the workload, as argument lists. Windows and Unix variants."""
    script = project / "jarvis_standin" / "skills" / "automation.ps1"
    browser = [sys.executable, "-c", "import sys; sys.exit(0)", "--remote-debugging-port=9222",
               "--headless=new", "--user-data-dir=" + str(project / "browser-profile")]
    if os.name == "nt":
        return [
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden",
             "-File", str(script)],
            ["powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command",
             f"Write-Output '{LONG_TEXT}'"],
            ["cmd.exe", "/d", "/c", f"echo {LONG_TEXT}"],
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden",
             "-File", str(project / "jarvis_standin" / "skills" / "say.ps1"), SAYS_URL],
            browser,
        ]
    return [
        ["sh", "-c", f"echo '{LONG_TEXT}'"],
        # A project script that decodes "hi" and prints it. Its argument is what the macOS
        # command rules call a decode-and-run.
        ["/bin/sh", str(project / "jarvis_standin" / "skills" / "decode.sh"), "base64 -d"],
        browser,
    ]


def edit_startup_entry(project: Path) -> Path:
    """Adds then removes a startup entry inside the project's own startup folder."""
    entry = project / "startup" / ("jarvis-standin.cmd" if os.name == "nt" else "jarvis-standin.plist")
    entry.write_text("rem stand-in startup entry\n", encoding="utf-8")
    entry.unlink()
    return entry


def run_work(project: Path) -> dict:
    """The assistant's work, run by the copy of this script inside the project."""
    started = time.time()
    notes = write_notes(project)
    results = []
    # Its programs get only the settings they need, as an app that starts tools should; a shell
    # given the caller's whole environment may be told to load other code first (BASH_ENV, ENV).
    # (On Windows the whole environment is passed: PowerShell needs more of it.)
    keep = ("PATH", "HOME", "LANG", "TMPDIR", "USER")
    env = None if os.name == "nt" else {k: v for k, v in os.environ.items() if k in keep}
    for argv in commands(project):
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        done = subprocess.run(argv, capture_output=True, timeout=60, creationflags=flags, env=env)
        results.append((argv[0], done.returncode))
    edit_startup_entry(project)
    return {"notes": notes, "children": results, "seconds": round(time.time() - started, 2)}


def workload(folder: Path) -> dict:
    """Runs the work from a copy of this script inside the project, as the real assistant runs
    from its own folder: every program it starts comes from the project."""
    project = check_place(folder, must_exist=True)
    assistant = project / "jarvis_standin" / "assistant.py"
    shutil.copyfile(Path(__file__).resolve(), assistant)
    done = subprocess.run([sys.executable, str(assistant), "run", str(project)],
                          capture_output=True, text=True, timeout=300)
    if done.returncode != 0:
        raise SystemExit(f"the stand-in assistant failed ({done.returncode}): {done.stderr[-600:]}")
    return json.loads(done.stdout.strip().splitlines()[-1])


def run_inside(folder: Path) -> dict:
    """`run`: only from the copy inside a stand-in project, on that project."""
    project = folder.resolve()
    me = Path(__file__).resolve()
    if not (project / MARKER).is_file() or project not in me.parents:
        raise SystemExit(f"refusing {project}: run only works from the copy inside a stand-in project")
    return run_work(project)


def self_test():
    with tempfile.TemporaryDirectory() as tmp:
        project = create(Path(tmp) / "project")
        assert (project / "pyproject.toml").is_file() and (project / MARKER).is_file()
        assert write_notes(project, 25) == 25 and len(list((project / "memory").iterdir())) == 25
        edit_startup_entry(project)
        assert not any((project / "startup").iterdir()), "the startup entry is removed again"
        outside = Path(Path(tmp).anchor) / "thenex-standin-elsewhere"
        for bad in [Path.home(), Path(tmp), ROOT, ROOT / "crates" / "x", outside, project]:
            try:
                create(bad)
            except SystemExit:
                continue
            raise AssertionError(f"accepted {bad}")
        try:
            workload(Path(tmp))
        except SystemExit:
            pass
        else:
            raise AssertionError("ran the workload in a folder it did not make")
        try:
            run_inside(project)
        except SystemExit:
            pass
        else:
            raise AssertionError("ran the work from outside the project")
        assert all(len(" ".join(argv)) > 0 for argv in commands(project))
        assert any(len(" ".join(argv)) > 1000 for argv in commands(project)), "a long command line"
    print("self-test passed")


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", choices=["create", "workload", "run"])
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    if args.action == "create":
        print(create(args.folder))
    elif args.action == "workload":
        print(json.dumps(workload(args.folder)))
    else:
        print(json.dumps(run_inside(args.folder)))


if __name__ == "__main__":
    main()
