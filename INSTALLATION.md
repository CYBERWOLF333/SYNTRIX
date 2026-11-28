# Installation

## Linux prerequisites

- **Ubuntu and Debian-based Linux:** install the C compiler, linker and build
  tools with `sudo apt update` and `sudo apt install build-essential`.
- **WSL 2 with Ubuntu:** run the Ubuntu steps and all Cargo commands from the
  Ubuntu shell, preferably in the Linux home filesystem. Scans use the WSL
  network view; `audit localhost` reads the Linux environment, not Windows.
- **Other supported Linux environments:** install the equivalent C toolchain
  and development headers through your distribution. SYNTRIX uses Linux
  interfaces such as `/proc` for some checks. Native Windows is not covered
  by these instructions.

Install a current stable Rust toolchain with Cargo (see [rustup](https://rustup.rs/)).
The project uses Rust edition 2024; use a toolchain recent enough for the
locked dependencies. The C toolchain builds `ring` and bundled SQLite.

## Build from source

Use a trusted checkout and compare `git rev-parse HEAD` with the expected
revision. Verify any published release signature or checksum before building.
From the repository root, run:

```sh
cargo build --release --locked
./target/release/syntrix --help
```

`--locked` keeps Cargo from updating `Cargo.lock`; it does not verify the
checkout or prevent downloads of uncached dependencies. Use the binary by its
absolute path or put a copy in a user-owned directory on your `PATH`.

## Install script

`install.sh` builds with `--release --locked` and installs the binary for the
current user (it refuses to run as root):

```sh
./install.sh                  # installs to ~/.local/bin/syntrix
./install.sh --prefix ~/opt   # installs to ~/opt/bin/syntrix
./install.sh --no-build       # installs an existing target/release/syntrix
```

## PATH setup

If the script reports that `~/.local/bin` is not on `PATH`, add it:

```sh
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.profile
. ~/.profile
```

Use `~/.bashrc` or `~/.zshrc` if your shell does not read `~/.profile`.

## Verify

```sh
syntrix version      # or: syntrix --version
syntrix --help       # all commands; syntrix <command> --help for details
```

## Uninstall

```sh
./install.sh --uninstall           # or: rm ~/.local/bin/syntrix
rm -rf ~/.local/share/syntrix      # optional: deletes the audit log
```

Remove the `PATH` line from your shell profile if you added one.

## Running

Build and run SYNTRIX as a normal user. ICMP discovery depends on kernel
permissions for unprivileged ping sockets; check the report for skipped
methods rather than elevating the process. Public advisory reads do not
require credentials. See [Usage](USAGE.md) for scope and cache setup.

Run `cargo test --locked` from the checkout to run the test suite. See
[Contributing](CONTRIBUTING.md) for other checks and the loopback benchmark.
With Python 3, run `python3 lab/release_smoke.py` for a controlled release
binary smoke test.
