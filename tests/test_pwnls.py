from __future__ import annotations

import contextlib
import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import pwnls  # noqa: E402


def run(*args) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        code = pwnls.main(["--no-color", *args])
    return code, buf.getvalue()


def fake(prefix: str, n: int, chars: str = "Ab3dEf7hIj2kLm5nPq4r") -> str:
    """A made-up key, put together here so that no key-shaped text sits in the repo."""
    return prefix + (chars * 9)[:n]


AWS = fake("AK" + "IA", 16, "Q3RT5VWX2ZAB7CDE")
GITHUB = fake("gh" + "p_", 36)
STRIPE = fake("sk_" + "live_", 24)
BEGIN = "-----BEGIN OPENSSH PRIVATE" + " KEY-----"
needs_git = unittest.skipUnless(shutil.which("git"), "needs git")


class PwnlsTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def touch(self, name, text="x"):
        p = self.dir / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p

    def test_secrets_by_name(self):
        for n in [".env", ".env.local", "id_rsa", "server.pem", "credentials.json", ".npmrc", "secrets.yaml"]:
            self.assertTrue(pwnls.is_secret(self.touch(n), False), n)
        for n in [".env.example", "id_rsa.pub", "main.py", "README.md", "Secrets.tsx", "secrets.py"]:
            self.assertFalse(pwnls.is_secret(self.touch(n), False), n)

    def test_private_key_with_innocent_name(self):
        p = self.touch("backup.txt", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n")
        self.assertTrue(pwnls.is_secret(p, False))

    def test_list_shows_icons_tags_and_summary(self):
        self.touch("main.py")
        self.touch(".env", "TOKEN=1")
        code, out = run(str(self.dir))
        self.assertIn("🐍 main.py", out)
        self.assertIn(".env", out)  # hidden, but secrets always show
        self.assertIn("SECRET", out)
        self.assertIn("1 risky file", out)
        self.assertEqual(code, 0)  # not in a git repo, so nothing gets committed

    def test_clean_folder(self):
        self.touch("notes.md")
        _, out = run(str(self.dir))
        self.assertIn("nothing risky", out)

    def test_tree(self):
        self.touch("src/app.ts")
        self.touch("src/keys/deploy.key")
        _, out = run("-t", str(self.dir))
        self.assertIn("├── ", out.replace("└── ", "├── "))
        self.assertIn("🔷 app.ts", out)
        self.assertIn("deploy.key", out)
        self.assertIn("SECRET", out)

    @unittest.skipUnless(shutil.which("git"), "needs git")
    def test_secret_not_gitignored_fails(self):
        subprocess.run(["git", "init", "-q"], cwd=self.dir, check=True)
        self.touch(".env", "TOKEN=1")
        code, out = run(str(self.dir))
        self.assertIn("not in .gitignore", out)
        self.assertIn("What to do", out)
        self.assertEqual(code, 1)
        self.touch(".gitignore", ".env\n")
        code, out = run(str(self.dir))
        self.assertNotIn("not in .gitignore", out)
        self.assertEqual(code, 0)

    @unittest.skipIf(os.name == "nt", "permission bits are Unix only")
    def test_world_writable_and_suid(self):
        p = self.touch("open.sh")
        os.chmod(p, 0o777)
        q = self.touch("tool")
        os.chmod(q, 0o4755)
        _, out = run(str(self.dir))
        self.assertIn("world-writable", out)
        self.assertIn("SUID", out)

    # ── 0.2: keys inside files ──

    def test_api_keys_in_code(self):
        for kind, key in [("AWS access key", AWS), ("GitHub token", GITHUB), ("Stripe live key", STRIPE)]:
            self.assertEqual(pwnls.secret_in(f"# hi\nkey = '{key}'\n".encode()), (kind, 2))

    def test_code_that_is_not_a_key(self):
        for text in ["AK" + "IAIOSFODNN7EXAMPLE", "gh" + "p_" + "x" * 36, "sk_" + "test_" + "Ab3dEf7hIj2kLm5nPq4rAb3d",
                     "if b'PRIVATE KEY-----' in head: pass", f"grep '{BEGIN}' file", f"k = '{AWS}'  # pwnls:allow"]:
            self.assertIsNone(pwnls.secret_in(text.encode()), text)

    def test_allow_covers_only_its_own_line(self):
        self.assertEqual(pwnls.secret_in(f"{AWS} pwnls:allow\n{GITHUB}\n".encode()), ("GitHub token", 2))

    def test_private_key_inside_json_and_utf16(self):
        self.assertIsNotNone(pwnls.secret_in(('{"k": "' + BEGIN + "\\n" + "Ab3d" * 12 + '"}').encode()))
        self.assertEqual(pwnls.secret_in(f"a\n{AWS}\n".encode("utf-16")), ("AWS access key", 2))

    def test_key_is_never_printed(self):
        self.touch("config.py", f"KEY = '{AWS}'")
        _, out = run(str(self.dir))
        self.assertIn("AWS access key on line 1", out)
        self.assertNotIn(AWS[4:], out)

    def test_public_certificate(self):
        cert = "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n"
        self.assertFalse(pwnls.is_secret(self.touch("roots.pem", cert), False))
        self.assertTrue(pwnls.is_secret(self.touch("both.pem", cert + BEGIN + "\nabc\n"), False))

    def test_single_file(self):
        p = self.touch("backup.txt", BEGIN + "\nabc\n")
        _, out = run(str(p))
        self.assertIn("SECRET: private key", out)
        self.assertNotIn("nothing risky", out)

    def test_says_what_it_did_not_check(self):
        self.touch("a/b/c/d/key.txt", BEGIN + "\nabc\n")
        self.assertIn("1 folder not opened", run("-t", str(self.dir))[1])
        self.assertIn("1 folder not opened", run(str(self.dir))[1])
        self.assertIn("SECRET", run("-t", "-L", "9", str(self.dir))[1])
        self.touch(".aws/credentials")
        self.assertIn("1 folder not opened", run("-t", "-L", "9", str(self.dir))[1])
        self.touch("big.log", "x" * (pwnls.MAX_SCAN + 1))
        self.assertIn("1 file over 1 MB not read", run(str(self.dir))[1])

    def test_control_characters_in_names(self):
        self.assertNotIn("\033", pwnls.safe("a\033[2Jb"))

    # ── 0.2: git ──

    def git(self, *args, ok=True):
        res = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *args], cwd=self.dir, capture_output=True, text=True, encoding="utf-8")
        if ok:
            self.assertEqual(res.returncode, 0, res.stderr)
        return res

    def commit(self, msg="x"):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", msg)

    @needs_git
    def test_already_committed(self):
        self.git("init", "-q")
        self.touch(".env", "TOKEN=1")
        self.commit()
        self.touch(".gitignore", ".env\n")  # too late: git already has it
        code, out = run(str(self.dir))
        self.assertIn("already in git", out)
        self.assertEqual(code, 1)

    @needs_git
    def test_odd_names_in_git(self):
        self.git("init", "-q")
        self.touch("[a] ü.key")
        self.touch(".gitignore", "*.key\n")
        self.assertEqual(run(str(self.dir))[0], 0)

    @needs_git
    def test_history_finds_deleted_secrets(self):
        self.git("init", "-q")
        self.touch("readme.md")
        self.commit()
        self.assertEqual(run("--history", str(self.dir))[0], 0)
        self.touch("src/config.py", f"KEY = '{AWS}'")
        self.touch(".env", "TOKEN=1")
        self.commit()
        (self.dir / "src/config.py").unlink()
        (self.dir / ".env").unlink()
        self.commit()
        self.assertIn("nothing risky", run("-t", str(self.dir))[1])
        code, out = run("--history", str(self.dir))
        self.assertEqual(code, 1)
        self.assertIn("src/config.py  AWS access key, line 1", out)
        self.assertIn(".env", out)
        self.assertIn("git still has it", out)
        self.assertNotIn(AWS[4:], out)

    @needs_git
    def test_history_finds_commits_thrown_away(self):
        self.git("init", "-q")
        self.touch("readme.md")
        self.commit()
        self.touch("oops.txt", AWS)
        self.commit()
        self.git("reset", "-q", "--hard", "HEAD~1")
        code, out = run("--history", str(self.dir))
        self.assertEqual(code, 1)
        self.assertIn("removed commit", out)

    @needs_git
    def test_history_outside_a_repo_and_empty(self):
        self.assertEqual(run("--history", str(self.dir))[0], 2)
        self.git("init", "-q")
        self.assertEqual(run("--history", str(self.dir)), (0, "no commits yet\n"))

    @needs_git
    def test_hook_checks_what_is_staged(self):
        self.git("init", "-q")
        self.assertEqual(run("--install-hook", str(self.dir))[0], 0)
        self.assertEqual(run("--install-hook", str(self.dir))[0], 0)  # twice is fine
        self.touch("app.py", f"KEY = '{AWS}'")
        self.git("add", "app.py")
        self.touch("app.py", "clean now, but the key is still staged")
        res = self.git("commit", "-m", "x", ok=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("pwnls stopped this commit", res.stdout + res.stderr)
        self.touch("unrelated.pem")  # a secret that is NOT part of the commit must not block it
        self.git("add", "app.py")
        self.git("commit", "-q", "-m", "x")

    @needs_git
    def test_hook_keeps_an_existing_hook(self):
        self.git("init", "-q")
        p = self.touch(".git/hooks/pre-commit", "#!/bin/sh\necho mine\n")
        code, out = run("--install-hook", str(self.dir))
        self.assertEqual(code, 2)
        self.assertIn("--staged || exit 1", out)
        self.assertIn("echo mine", p.read_text())


if __name__ == "__main__":
    unittest.main()
