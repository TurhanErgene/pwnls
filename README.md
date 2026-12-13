# pwnls

`ls -la` with icons, a tree view, and a warning when a folder holds something risky.
It also finds the keys you deleted but git still has.

![pwnls finding a renamed private key, an API key in code, and a deleted .env in the git history](demo.gif)

That `backup.txt` is a private SSH key with a harmless name. `pwnls` looks inside files, so a renamed
key still gets caught. It never prints the secret itself, only its type and line number.

## What it flags

| Flag | What it means |
|---|---|
| **SECRET** | `.env` files, SSH and TLS private keys, `credentials.json`, `.npmrc`, `.pgpass`, `.netrc` and similar |
| **SECRET: Stripe live key on line 2** | an API key inside a normal file: AWS, GitHub, GitLab, Stripe, Slack, Google, Anthropic, OpenAI, npm, PyPI, SendGrid, Hugging Face |
| **not in .gitignore!** / **git would commit it!** | the next `git add .` would pick it up |
| **already in git!** | it is committed or staged, so adding it to `.gitignore` no longer helps |
| **world-writable** | anyone on the machine can change it (Linux/macOS) |
| **SUID** | runs with its owner's rights, a classic privilege-escalation spot (Linux/macOS) |

Example files like `.env.example` and public keys (`*.pub`) are not flagged.
Hidden files stay hidden without `-a`, except secrets: those always show.
When it did not look everywhere, it says what it skipped.

## Install

One file, no dependencies, Python 3.8+.

```bash
curl -fsSL https://raw.githubusercontent.com/TurhanErgene/pwnls/main/pwnls.py -o ~/.local/bin/pwnls && chmod +x ~/.local/bin/pwnls
```

Or with pipx:

```bash
pipx install git+https://github.com/TurhanErgene/pwnls
```

On Windows, `pipx` works too, or run `python pwnls.py`.

## Use

```bash
pwnls                 # long list, like ls -la
pwnls -t              # tree (3 levels deep)
pwnls -t -L 9 -a      # deeper tree, with hidden folders
pwnls backup.txt      # check one file
pwnls --history       # secrets in old commits, even deleted ones
pwnls --install-hook  # block commits that contain a secret
pwnls --no-icons      # plain names, for fonts without emoji
```

Make it your `ls`:

```bash
alias ls='pwnls'
alias lt='pwnls -t'
```

## You deleted the key. Git didn't.

Deleting a file only removes it from the newest commit. `pwnls --history` reads every file version
your local git still has, including commits you threw away with `git reset`. If it finds a key you
ever pushed, **revoke the key first**. Cleaning the history comes second.

## Block secrets before they leave

```bash
pwnls --install-hook
```

From then on, git checks exactly what is staged before each commit in that repo. False alarm?
Put `pwnls:allow` in a comment on that line.

In CI, `pwnls -t -L 20 -a` exits with code **1** when it finds a secret that git has or would commit.

## What it does not do

`pwnls` knows common key formats. It does not guess at random-looking passwords, does not read files
over 1 MB, and does not test whether a key works. For deep scanning of a whole company, use
[Gitleaks](https://github.com/gitleaks/gitleaks) or [TruffleHog](https://github.com/trufflesecurity/trufflehog).

## Tests

```bash
python -m unittest -v tests/test_pwnls.py
```

## License

MIT
