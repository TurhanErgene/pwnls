#!/usr/bin/env python3
"""pwnls: `ls -la` with icons, a tree view, and a warning for risky files.

It flags:
  - secrets: .env files, private keys and API keys (by file name or by content)
  - secrets that git would commit, or that git already has
  - world-writable files and SUID/SGID binaries (Linux/macOS)

Usage:
  pwnls [path] [-t] [-L DEPTH] [-a]   list a folder, or check one file
  pwnls --history [path]              find secrets in old commits, even deleted ones
  pwnls --install-hook [path]         block commits that contain a secret

Secret values are never printed, only their type and line number.
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import re
import shlex
import stat
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

__version__ = "0.2.0"

# ── icons ────────────────────────────────────────────────────────────────────

ICON_DIR = "📁"
ICON_FILE = "📄"
ICON_EXEC = "⚡"
ICON_LINK = "🔗"
ICONS_BY_NAME = {
    ".git": "🌿", ".gitignore": "🌿", ".gitattributes": "🌿",
    "dockerfile": "🐳", "docker-compose.yml": "🐳", "compose.yaml": "🐳",
    "makefile": "🛠️", "license": "⚖️", "readme.md": "📘",
    "package.json": "📦", "package-lock.json": "🔒", "yarn.lock": "🔒", "cargo.lock": "🔒", "poetry.lock": "🔒",
    "node_modules": "🗃️",
}
ICONS_BY_EXT = {
    ".py": "🐍", ".js": "🟨", ".mjs": "🟨", ".ts": "🔷", ".tsx": "🔷", ".jsx": "🟨",
    ".rs": "🦀", ".go": "🐹", ".rb": "💎", ".java": "☕", ".c": "🇨", ".h": "🇨", ".cpp": "➕",
    ".sh": "🐚", ".bash": "🐚", ".zsh": "🐚", ".ps1": "🐚",
    ".md": "📝", ".txt": "📄", ".pdf": "📕",
    ".json": "⚙️", ".yml": "⚙️", ".yaml": "⚙️", ".toml": "⚙️", ".ini": "⚙️", ".conf": "⚙️", ".cfg": "⚙️",
    ".html": "🌐", ".css": "🎨", ".svg": "🎨",
    ".png": "🖼️", ".jpg": "🖼️", ".jpeg": "🖼️", ".gif": "🖼️", ".webp": "🖼️",
    ".mp4": "🎬", ".mov": "🎬", ".mp3": "🎵", ".wav": "🎵",
    ".zip": "📦", ".tar": "📦", ".gz": "📦", ".7z": "📦", ".deb": "📦", ".rpm": "📦",
    ".db": "🗄️", ".sqlite": "🗄️", ".sql": "🗄️", ".log": "📜",
    ".pem": "🔑", ".key": "🔑", ".crt": "📜", ".p12": "🔑", ".pfx": "🔑", ".kdbx": "🔑",
}

# ── what counts as a secret ──────────────────────────────────────────────────

SECRET_NAMES = [
    ".env", ".env.*", "*.env",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    "*.pem", "*.key", "*.p12", "*.pfx", "*.kdbx",
    "credentials", "credentials.json", "*credentials*.json", "service-account*.json",
    ".npmrc", ".pypirc", ".pgpass", ".netrc", ".git-credentials", ".htpasswd",
    "secrets.json", "secrets.y*ml", "secrets.toml", "secrets.ini", "secrets.txt", "*.secret", "*.secrets",
]
# example files are meant to be committed
NOT_SECRET = [".env.example", ".env.sample", ".env.template", "*.example", "*.sample", "*.pub"]
# Formats with a fixed shape, so ordinary code does not set them off.
KEY_PATTERNS = [
    ("AWS access key", r"\b(?:AKIA|ASIA)[A-Z2-7]{16}\b"),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}|\bgithub_pat_[A-Za-z0-9_]{60,}"),
    ("GitLab token", r"\bglpat-[A-Za-z0-9_-]{20,}"),
    ("Stripe live key", r"\b[sr]k_live_[A-Za-z0-9]{20,}"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{20,}"),
    ("Google API key", r"\bAIza[A-Za-z0-9_-]{35}"),
    ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{40,}"),
    ("OpenAI API key", r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("PyPI token", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}"),
    ("SendGrid key", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"),
    ("Hugging Face token", r"\bhf_[A-Za-z0-9]{34}\b"),
]
KEY_RE = re.compile("|".join(f"(?P<k{i}>{p})" for i, (_, p) in enumerate(KEY_PATTERNS)))
# The header on a line of its own, or inside a string with the key data right behind it (JSON, code).
PRIVATE_KEY_RE = re.compile(
    r"^[ \t]*-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[ \t]*\r?$"
    r"|-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?:\\r)?\\n[A-Za-z0-9+/=]{30,}", re.M)
ALLOW = "pwnls:allow"  # put this in a comment on a line to accept the key on it
MAX_SCAN = 1024 * 1024  # files bigger than this are not read
SKIP_DIRS = (".git", "node_modules")


@dataclass
class Entry:
    path: Path
    st: os.stat_result
    is_dir: bool
    is_link: bool
    flags: list[str] = field(default_factory=list)  # "secret", "exposed", "committed", "world", "suid"
    why: str = ""  # what kind of secret
    line: int = 0  # line of an API key found inside the file
    in_code: bool = False  # an API key inside a normal file (the file itself should stay in git)


@dataclass
class Scan:
    """Everything seen in one run, plus what was NOT checked, so the summary can be honest."""
    found: list[Entry] = field(default_factory=list)
    unopened: int = 0
    skipped: set[str] = field(default_factory=set)
    too_big: int = 0


# ── finding secrets ──────────────────────────────────────────────────────────

def secret_by_name(name: str) -> bool:
    name = name.lower()
    return not is_example(name) and any(fnmatch.fnmatchcase(name, p) for p in SECRET_NAMES)


def is_example(name: str) -> bool:
    return any(fnmatch.fnmatchcase(name.lower(), p) for p in NOT_SECRET)


def secret_in(data: bytes) -> tuple[str, int] | None:
    """(kind, line number) of the first key inside the bytes of a file, or None."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16", "replace")  # what PowerShell's > writes
    elif b"\0" in data[:8192]:
        return None  # binary
    else:
        text = data.decode("utf-8", "replace")
    hits = [(m.start(), "private key") for m in PRIVATE_KEY_RE.finditer(text)]
    for m in KEY_RE.finditer(text):
        value = m.group()
        if "EXAMPLE" in value.upper() or len(set(value[8:])) < 6:
            continue  # documentation samples and xxxxxxxx placeholders
        hits.append((m.start(), KEY_PATTERNS[int(m.lastgroup[1:])][0]))
    for pos, kind in sorted(hits):
        end = text.find("\n", pos)
        if ALLOW not in text[text.rfind("\n", 0, pos) + 1:end if end >= 0 else len(text)]:
            return kind, text.count("\n", 0, pos) + 1
    return None


def public_cert(name: str, data: bytes) -> bool:
    """A .pem file can also hold only certificates, and those are public."""
    return name.lower().endswith(".pem") and b"-----BEGIN CERTIFICATE-----" in data and b"PRIVATE KEY-----" not in data


def classify(name: str, data: bytes) -> tuple[str, int, bool] | None:
    """(kind, line, in_code) when a file with this name and content is a secret."""
    if secret_by_name(name) and not public_cert(name, data):
        return "secret file", 0, False
    if is_example(name):
        return None
    hit = secret_in(data)
    if not hit:
        return None
    kind, line = hit
    return (kind, 0, False) if kind == "private key" and line == 1 else (kind, line, True)


def find_secret(path: Path, scan: Scan | None = None) -> tuple[str, int, bool] | None:
    if secret_by_name(path.name) and not path.name.lower().endswith(".pem"):
        return "secret file", 0, False  # no need to open it
    if is_example(path.name):
        return None
    try:
        st = path.stat()
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > MAX_SCAN:
            if secret_by_name(path.name):
                return "secret file", 0, False
            if scan:
                scan.too_big += 1
            return None
        return classify(path.name, path.read_bytes())
    except OSError:
        return ("secret file", 0, False) if secret_by_name(path.name) else None


def is_secret(path: Path, is_dir: bool) -> bool:
    return not is_dir and find_secret(path) is not None


# ── git ──────────────────────────────────────────────────────────────────────

class GitError(Exception):
    pass


# fsmonitor off: a downloaded repo must not be able to start programs through its config
GIT = ["git", "-c", "core.fsmonitor=false", "-c", "core.quotePath=false"]


def git(cwd: Path, *args: str, stdin: bytes | None = None, ok: tuple[int, ...] = (0,)) -> bytes:
    try:
        res = subprocess.run([*GIT, *args], cwd=cwd, input=stdin, capture_output=True, stdin=None if stdin is not None else subprocess.DEVNULL)
    except OSError as err:
        raise GitError("git is not installed") from err
    if res.returncode not in ok:
        raise GitError(res.stderr.decode("utf-8", "replace").strip() or f"git {args[0]} failed")
    return res.stdout


def names_z(out: bytes) -> list[str]:
    return [os.fsdecode(n) for n in out.split(b"\0") if n]


def repo_root(path: Path) -> Path:
    cwd = path if path.is_dir() else path.parent
    return Path(os.fsdecode(git(cwd, "rev-parse", "--show-toplevel")).rstrip("\r\n"))


def git_state(paths: list[Path]) -> dict[str, str]:
    """For files of one folder: name → "committed" (git has it), "exposed" (git would add it) or "ignored".
    Empty when the folder is not in a git repo."""
    cwd = paths[0].parent
    names = [p.name for p in paths]
    try:
        if git(cwd, "rev-parse", "--is-inside-work-tree").strip() != b"true":
            return {}
        known = set(names_z(git(cwd, "--literal-pathspecs", "ls-files", "-z", "--", *names)))
        ignored = set(names_z(git(cwd, "check-ignore", "-z", "--stdin", stdin=b"\0".join(os.fsencode(n) for n in names) + b"\0", ok=(0, 1))))
    except GitError:
        return {}
    return {n: "committed" if n in known else "ignored" if n in ignored else "exposed" for n in names}


def check(entries: list[Entry], scan: Scan | None = None) -> None:
    """Fill in each entry's risk flags."""
    secrets = []
    for e in entries:
        hit = None if e.is_dir else find_secret(e.path, scan)
        if hit:
            e.why, e.line, e.in_code = hit
            e.flags.append("secret")
            secrets.append(e)
    by_dir: dict[Path, list[Entry]] = {}
    for e in secrets:
        by_dir.setdefault(e.path.parent, []).append(e)
    for group in by_dir.values():
        state = git_state([e.path for e in group])
        for e in group:
            if state.get(e.path.name) in ("committed", "exposed"):
                e.flags.append(state[e.path.name])
    if os.name != "nt":  # permission bits mean nothing on Windows
        for e in entries:
            mode = e.st.st_mode
            if e.is_link:
                continue
            if mode & stat.S_IWOTH and not (e.is_dir and mode & stat.S_ISVTX):
                e.flags.append("world")
            if not e.is_dir and mode & (stat.S_ISUID | stat.S_ISGID):
                e.flags.append("suid")


# ── old commits and staged files ─────────────────────────────────────────────

class Blobs:
    """Reads file versions out of git, one after the other, through a single git process."""

    def __init__(self, root: Path):
        self.p = subprocess.Popen([*GIT, "cat-file", "--batch"], cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def read(self, sha: str) -> bytes:
        self.p.stdin.write(sha.encode() + b"\n")
        self.p.stdin.flush()
        head = self.p.stdout.readline().split()
        if len(head) != 3:
            raise GitError(f"cannot read object {sha[:10]}")
        data = self.p.stdout.read(int(head[2]))
        self.p.stdout.read(1)
        return data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.p.stdin.close()
        self.p.stdout.close()
        self.p.wait()


def file_versions(root: Path, *which: str) -> tuple[dict[str, str], int]:
    """{blob id: path} of every file version reachable from `which`, and how many were too big to read."""
    paths = {}
    for line in git(root, "rev-list", "--objects", *which).splitlines():
        sha, _, path = line.partition(b" ")
        if path:
            paths[sha.decode()] = os.fsdecode(path)
    info = git(root, "cat-file", "--batch-check", stdin="".join(s + "\n" for s in paths).encode())
    out, big = {}, 0
    for line in info.decode().splitlines():
        sha, kind, size = (line.split() + ["", "0"])[:3]
        if kind != "blob" or size == "0":
            continue
        if int(size) > MAX_SCAN and not secret_by_name(paths[sha].rsplit("/", 1)[-1]):
            big += 1
        else:
            out[sha] = paths[sha]
    return out, big


def history(path: Path, s: "Style") -> int:
    """Look for secrets in every version of every file that git still has."""
    root = repo_root(path)
    if not git(root, "rev-list", "--all", "--max-count=1").strip():
        print("no commits yet")
        return 0
    now = {line.split()[2].decode() for line in git(root, "ls-tree", "-r", "HEAD").splitlines()} if git(root, "rev-parse", "-q", "--verify", "HEAD", ok=(0, 1)).strip() else set()
    commits = int(git(root, "rev-list", "--all", "--count"))
    live, big = file_versions(root, "--all")
    try:
        lost, big2 = file_versions(root, "--reflog", "--not", "--all")
    except GitError:
        lost, big2 = {}, 0  # no reflog
    print(s("2", f"checked {len(live) + len(lost)} file versions in {commits} commit{'s' * (commits != 1)}"))
    if big + big2:
        print(s("1;33", f"{big + big2} over 1 MB not read"))
    if git(root, "rev-parse", "--is-shallow-repository").strip() == b"true":
        print(s("1;33", "this is a shallow clone, so older commits are missing (git fetch --unshallow gets them)"))
    print()

    hits = []
    with Blobs(root) as blobs:
        for group in (live, lost):
            for sha, p in group.items():
                hit = classify(p.rsplit("/", 1)[-1], blobs.read(sha))
                if hit:
                    hits.append((p, sha, hit, group is lost))
    if not hits:
        print(s("1;32", "✓ no secrets found in the git history"))
        return 0
    for p, sha, (kind, line, _), is_lost in sorted(hits):
        log = git(root, "log", "--reflog" if is_lost else "--all", "-m", f"--find-object={sha}", "--date=short", "--format=%h %ad").decode().split("\n")
        added = [x for x in log if x][-1:] or ["unknown commit"]
        if is_lost:
            where = s("1;33", "removed commit, still in this computer's git")
        elif sha in now:
            where = s("1;31", "still in the latest commit")
        else:
            where = s("1;33", "deleted or changed, but git still has it")
        print(f"🔑 {s('1;31', safe(p))}  {kind}{f', line {line}' if line else ''}")
        print(f"   {s('2', 'added in ' + added[0])}  {where}")
    files = len({h[0] for h in hits})
    print()
    print(s("1;31", f"⚠ {len(hits)} secret{'s' * (len(hits) != 1)} in the git history, in {files} file{'s' * (files != 1)}"))
    print("\nWhat to do:")
    print("  1. Revoke these keys where you made them. If you ever pushed, assume someone has them.")
    print("  2. Only then clean the history, for example with git filter-repo.")
    return 1


def staged(path: Path, s: "Style") -> int:
    """Check exactly what the next commit would contain (used by the pre-commit hook)."""
    root = repo_root(path)
    parts = git(root, "diff", "--cached", "--raw", "-z", "--no-abbrev", "--no-renames", "--diff-filter=ACMT").split(b"\0")
    hits, big = [], 0
    with Blobs(root) as blobs:
        for meta, name in zip(parts[::2], parts[1::2]):
            _, mode, _, sha, _ = meta.decode().split()
            if not mode.startswith("100"):
                continue  # links and submodules
            p = os.fsdecode(name)
            data = blobs.read(sha)
            if len(data) > MAX_SCAN:
                big += 1
                data = b""
            hit = classify(p.rsplit("/", 1)[-1], data)
            if hit:
                hits.append((p, hit))
    if big:
        print(s("1;33", f"pwnls: {big} staged file{'s' * (big != 1)} over 1 MB not read"), file=sys.stderr)
    if not hits:
        return 0
    print(s("1;31", f"⛔ pwnls stopped this commit: {len(hits)} secret{'s' * (len(hits) != 1)} in it"))
    for p, (kind, line, in_code) in hits:
        print(f"   🔑 {s('1;31', safe(p))}  {kind}{f', line {line}' if line else ''}")
    print("\nWhat to do:")
    if any(h[2] for _, h in hits):
        print("  Move the key out of the code (a .env file that git ignores), then git add the file again.")
    if any(not h[2] for _, h in hits):
        p = next(p for p, h in hits if not h[2])
        print(f"  Take the file out of the commit:  git rm --cached -- {shlex.quote(safe(p))}\n  and add it to .gitignore.")
    print(f"  False alarm? Put {ALLOW} in a comment on that line, or commit with --no-verify.")
    return 1


HOOK_MARK = "# added by pwnls --install-hook"


def install_hook(path: Path, s: "Style") -> int:
    root = repo_root(path)
    hook = root / os.fsdecode(git(root, "rev-parse", "--git-path", "hooks/pre-commit")).rstrip("\r\n")
    py, me = (shlex.quote(Path(p).resolve().as_posix()) for p in (sys.executable, __file__))
    text = f"""#!/bin/sh
{HOOK_MARK}
if [ -x {py} ] && [ -f {me} ]; then exec {py} {me} --staged; fi
if command -v pwnls >/dev/null 2>&1; then exec pwnls --staged; fi
echo "pwnls is gone, so this commit was not checked. Reinstall it, or delete .git/hooks/pre-commit" >&2
exit 1
"""
    if hook.exists() and HOOK_MARK not in hook.read_text(encoding="utf-8", errors="replace"):
        print(f"pwnls: {hook} already exists, so I left it alone. Add this line to it:\n\n  {py} {me} --staged || exit 1", file=sys.stderr)
        return 2
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_bytes(text.encode("utf-8"))
    hook.chmod(0o755)
    print(s("1;32", "✓ hook installed") + f"  {hook}")
    print("  Every commit in this repo is now checked for secrets first.")
    return 0


# ── output ───────────────────────────────────────────────────────────────────

def safe(text: str) -> str:
    """File names can hold control characters that would mess with the terminal."""
    return "".join(c if c.isprintable() else "�" for c in text)


class Style:
    def __init__(self, color: bool):
        self.on = color

    def __call__(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.on else text


def icon_for(e: Entry) -> str:
    name = e.path.name.lower()
    if "secret" in e.flags:
        return "🔑" if not name.startswith(".env") else "🤫"
    if e.is_link:
        return ICON_LINK
    if name in ICONS_BY_NAME:
        return ICONS_BY_NAME[name]
    if e.is_dir:
        return ICON_DIR
    if name.startswith(".env"):
        return "⚙️"
    icon = ICONS_BY_EXT.get(e.path.suffix.lower())
    if icon:
        return icon
    if e.st.st_mode & stat.S_IXUSR and os.name != "nt":
        return ICON_EXEC
    return ICON_FILE


def human(n: int) -> str:
    for unit in ("B", "K", "M", "G"):
        if n < 1024 or unit == "G":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return str(n)


def when(t: float) -> str:
    six_months = 182 * 24 * 3600
    fmt = "%b %d %H:%M" if abs(time.time() - t) < six_months else "%b %d  %Y"
    return time.strftime(fmt, time.localtime(t))


def tags(e: Entry, s: Style) -> str:
    out = []
    if "secret" in e.flags:
        what = "" if e.why == "secret file" else f": {e.why}" + (f" on line {e.line}" if e.line else "")
        out.append(s("1;31", "SECRET" + what))
    if "committed" in e.flags:
        out.append(s("1;33", "already in git!"))
    if "exposed" in e.flags:
        out.append(s("1;33", "git would commit it!" if e.in_code else "not in .gitignore!"))
    if "world" in e.flags:
        out.append(s("1;35", "world-writable"))
    if "suid" in e.flags:
        out.append(s("1;35", "SUID"))
    return ("  ← " + ", ".join(out)) if out else ""


def name_of(e: Entry, s: Style, icons: bool) -> str:
    label = safe(e.path.name) + ("/" if e.is_dir else "")
    if e.flags:
        label = s("1;31" if "secret" in e.flags else "1;35", label)
    elif e.is_dir:
        label = s("1;34", label)
    elif e.is_link:
        label = s("36", label)
    if e.is_link:
        try:
            label += s("2", " → " + safe(os.readlink(e.path)))
        except OSError:
            pass
    return (icon_for(e) + " " + label) if icons else label


def make_entry(p: Path) -> Entry | None:
    try:
        st = p.lstat()
    except OSError:
        return None
    is_link = stat.S_ISLNK(st.st_mode)
    return Entry(p, st, is_dir=p.is_dir() and not is_link, is_link=is_link)


def list_dir(path: Path, show_all: bool, scan: Scan) -> list[Entry]:
    try:
        names = os.listdir(path)
    except OSError as err:
        print(f"pwnls: {safe(str(path))}: {err.strerror}", file=sys.stderr)
        scan.unopened += 1
        return []
    entries = [e for e in (make_entry(path / n) for n in names) if e]
    entries.sort(key=lambda e: (not e.path.is_dir(), e.path.name.lower()))
    check(entries, scan)
    out = []
    for e in entries:
        # hidden files stay hidden, unless they are a secret you should know about
        if show_all or not e.path.name.startswith(".") or "secret" in e.flags:
            out.append(e)
        elif e.is_dir and e.path.name not in SKIP_DIRS:
            scan.unopened += 1
    scan.found.extend(out)
    return out


def print_long(entries: list[Entry], s: Style, icons: bool) -> None:
    w = max((len(human(e.st.st_size)) for e in entries), default=1)
    for e in entries:
        perms = stat.filemode(e.st.st_mode)
        line = f"{s('2', perms)}  {human(e.st.st_size).rjust(w)}  {s('2', when(e.st.st_mtime))}  {name_of(e, s, icons)}{tags(e, s)}"
        print(line)


def walk_tree(path: Path, depth: int, show_all: bool, prefix: str, s: Style, icons: bool, scan: Scan) -> None:
    entries = list_dir(path, show_all, scan)
    for i, e in enumerate(entries):
        last = i == len(entries) - 1
        print(prefix + s("2", "└── " if last else "├── ") + name_of(e, s, icons) + tags(e, s))
        if not e.is_dir:
            continue
        if e.path.name in SKIP_DIRS:
            if e.path.name != ".git":
                scan.skipped.add(e.path.name)
        elif depth > 1:
            walk_tree(e.path, depth - 1, show_all, prefix + ("    " if last else s("2", "│   ")), s, icons, scan)
        else:
            scan.unopened += 1


def summary(scan: Scan, s: Style, tree: bool) -> str:
    found = scan.found
    risky = [e for e in found if e.flags]
    count = {f: sum(f in e.flags for e in found) for f in ("secret", "committed", "exposed", "world", "suid")}
    parts = []
    if count["secret"]:
        parts.append(f"{count['secret']} secret{'s' * (count['secret'] != 1)}")
    if count["committed"]:
        parts.append(f"{count['committed']} already in git")
    if count["exposed"]:
        parts.append(f"{count['exposed']} not protected from git")
    if count["world"]:
        parts.append(f"{count['world']} world-writable")
    if count["suid"]:
        parts.append(f"{count['suid']} SUID/SGID")
    missed = []
    if scan.unopened:
        hint = "try -a and a higher -L" if tree else "try -t"
        missed.append(f"{scan.unopened} folder{'s' * (scan.unopened != 1)} not opened ({hint})")
    if scan.skipped:
        missed.append(", ".join(sorted(scan.skipped)) + " skipped")
    if scan.too_big:
        missed.append(f"{scan.too_big} file{'s' * (scan.too_big != 1)} over 1 MB not read")
    if risky:
        out = s("1;31", f"⚠ {len(risky)} risky file{'s' * (len(risky) != 1)}: " + ", ".join(parts))
    else:
        out = s("1;32", "✓ nothing risky in what I checked" if missed else "✓ nothing risky here")
    return out + (s("1;33", "\n  not checked: " + ", ".join(missed)) if missed else "")


def advice(found: list[Entry]) -> str:
    """The next step for each secret that git has or would commit."""
    out = []
    for e in found:
        p = shlex.quote(safe(os.path.relpath(e.path).replace(os.sep, "/")) if same_drive(e.path) else safe(str(e.path)))
        if "committed" in e.flags and e.in_code:
            out.append(f"{p}: revoke the key, then move the new one into a .env file that git ignores")
        elif "committed" in e.flags:
            out.append(f"{p}: revoke what is in it, add it to .gitignore, then run: git rm --cached -- {p}")
        elif "exposed" in e.flags and e.in_code:
            out.append(f"{p}: move the key into a .env file that git ignores")
        elif "exposed" in e.flags:
            out.append(f"{p}: add it to .gitignore")
    if not out:
        return ""
    more = [f"... and {len(out) - 5} more"] if len(out) > 5 else []
    if any("committed" in e.flags for e in found):
        more.append("Old commits keep a copy. See them with: pwnls --history")
    return "\nWhat to do:\n" + "\n".join("  " + x for x in out[:5] + more)


def same_drive(p: Path) -> bool:
    return os.path.splitdrive(os.path.abspath(p))[0].lower() == os.path.splitdrive(os.getcwd())[0].lower()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pwnls", description="ls -la with icons, a tree view, and a warning for risky files.")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("-t", "--tree", action="store_true", help="show a tree instead of a list")
    ap.add_argument("-L", "--level", type=int, default=3, help="tree depth (default 3)")
    ap.add_argument("-a", "--all", action="store_true", help="show hidden files too (secrets always show)")
    ap.add_argument("--history", action="store_true", help="find secrets in old commits, even deleted ones")
    ap.add_argument("--install-hook", action="store_true", help="block commits that contain a secret")
    ap.add_argument("--staged", action="store_true", help="check only what the next commit contains (the hook uses this)")
    ap.add_argument("--no-icons", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--version", action="version", version=f"pwnls {__version__}")
    args = ap.parse_args(argv)

    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")  # emoji on Windows consoles
    color = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    if color and os.name == "nt":
        os.system("")  # turns on ANSI colours in the Windows console
    s = Style(color)
    root = Path(args.path)
    if not root.exists():
        print(f"pwnls: {args.path}: no such file or directory", file=sys.stderr)
        return 2

    for wanted, run in ((args.history, history), (args.install_hook, install_hook), (args.staged, staged)):
        if wanted:
            try:
                return run(root, s)
            except GitError as err:
                print(f"pwnls: {err}", file=sys.stderr)
                return 2

    scan, icons = Scan(), not args.no_icons
    if args.tree and root.is_dir():
        print(s("1;34", ("📁 " if icons else "") + safe(str(root))))
        walk_tree(root, args.level, args.all, "", s, icons, scan)
    elif root.is_dir():
        entries = list_dir(root, args.all, scan)
        scan.unopened += sum(e.is_dir and e.path.name not in SKIP_DIRS for e in entries)
        print_long(entries, s, icons)
    else:
        scan.found = [e for e in [make_entry(root)] if e]
        check(scan.found, scan)
        print_long(scan.found, s, icons)
    print()
    print(summary(scan, s, args.tree))
    tips = advice(scan.found)
    if tips:
        print(tips)
    return 1 if any("committed" in e.flags or "exposed" in e.flags for e in scan.found) else 0


if __name__ == "__main__":
    sys.exit(main())
