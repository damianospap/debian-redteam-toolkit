# redteam-toolkit

Builds a small red-team workstation on Debian 13, first of all in a Qubes OS 4.3 template,
and proves the result. It installs a reviewed list of tools: Debian packages from signed
repositories, and upstream releases pinned by SHA-256. It ends in exactly one outcome.

> **Status.** Tested with unit tests and an end-to-end test on a stand-in system (Ubuntu
> sandbox, test repositories and keys, a substitute for `sqv`). **It has not run on a real
> Debian 13 or Qubes system, and no real release has been downloaded.** Complete
> [Before first real use](#before-first-real-use) first.

Requirements: Debian 13 amd64, `python3` (standard library only), root for `apply`.
Use only on systems and engagements you are authorized for.

## Set up a Qubes template

**1. On a trusted, networked machine or qube** (any Linux with Python 3.11+):

```bash
python3 -m unittest discover -s tests
$EDITOR manifest.toml          # tools, versions, trusted signing keys
./redteam-toolkit pin          # downloads each release once and writes lock.json
git diff lock.json             # review, then commit and sign the tag
find . -type f ! -name toolkit.sig ! -path '*/__pycache__/*' ! -path './.git/*' -print0 |
  LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum   # fingerprint: record it
```

**2. In dom0**, start from a clean template and update it with the Qubes Update tool:

```bash
qvm-clone debian-13-xfce debian-13-rtk
```

**3. Copy the reviewed directory** into the template (`qvm-copy redteam-toolkit`), then in
the template put it where only root can change it:

```bash
sudo install -d -m 755 /opt/redteam-toolkit
sudo cp -r ~/QubesIncoming/<source-qube>/redteam-toolkit /opt/redteam-toolkit/src
cd /opt/redteam-toolkit/src      # run the fingerprint command here: it must match
sudo ./redteam-toolkit apply --authorization CHG-1234
```

Compare the fingerprint **before** the first run: a modified toolkit could print anything.

**Verify the toolkit automatically (optional).** Instead of comparing the fingerprint by
eye every time, have your release process sign it once:

```bash
FP=$(find . -type f ! -name toolkit.sig ! -path '*/__pycache__/*' ! -path './.git/*' -print0 |
  LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)
printf 'redteam-toolkit fingerprint 1\nsha256 %s\n' "$FP" |
  gpg --clearsign --local-user <your-release-key> > toolkit.sig
```

List that key's fingerprint under `[trust.source] signers` in `manifest.toml`, ship
`toolkit.sig` alongside the reviewed copy, and `apply`/`verify`/`rollback` then refuse to
run unless `toolkit.sig` verifies against this exact copy — the manual compare above is
no longer the only check. It stays empty (and `toolkit.sig` unused) until you do this.

(Minimal templates have no `sudo` for `user`: open a root shell with
`qvm-run -u root` from dom0.)

The first run on Qubes is **refused**: `manifest.toml` ships without the Qubes signing key.
The message names the key that signed the Qubes repository (if it reports a missing keyring
instead, correct `[trust.qubes] keyring` first). Compare it with the Qubes
security pack (<https://github.com/QubesOS/qubes-secpack>), and only then add it to
`[trust.qubes] signers`. Make that change in your reviewed copy, record the new
fingerprint, and copy it again (remove the old `/opt/redteam-toolkit/src` first).

**4. Shut the template down**, create an app qube from it, and in the app qube run:

```bash
sudo /opt/redteam-toolkit/src/redteam-toolkit verify
```

Its `toolkit sha256` line must equal the fingerprint you recorded.
On plain Debian 13 do step 1, copy the directory as in step 3, then run `apply` and `verify`.

## Commands and outcomes

| Command | Needs | Does |
|---|---|---|
| `apply --authorization REF [--proxy URL]` | root, network | install, then verify |
| `verify` | root, offline | check this system against manifest and lock |
| `rollback --authorization REF` | root | activate the previous release files |
| `pin [--allow-fresh] [--replace]` | network, no root | write `lock.json` |

| Outcome | Exit | Meaning |
|---|---|---|
| READY | 0 | every check passed (`pin` prints PINNED and `rollback` RESTORED instead) |
| FAILED | 1 | a step or check failed; read the FAIL lines |
| REFUSED | 2 | preconditions not met; nothing was installed |

There are no prompts and no "continue anyway". A refused run may have refreshed apt's
package lists and the download cache.

## Who says this is Debian 13?

`/etc/os-release` is a text file, so it is only the first and weakest answer.

| Evidence | Proves | Does not prove |
|---|---|---|
| `os-release`, `debian_version`, `base-files`, architecture | the system is consistent about what it is | anything against deliberate change |
| Each package index apt uses is signed (`sqv`) by a **key listed in the manifest**, and the stored index matches the signed hash | sources are genuine Debian trixie or Qubes; no testing, third-party or expired metadata; security suite present | what was installed before |
| Every installed package version appears in those indexes | no leftover releases, local `.deb` files or pending updates | that a rebuilt package reusing an official version number is genuine |
| `dpkg --verify` on core packages | no corruption or careless edits of `apt`, `dpkg`, `sqv`, Python and others | safety from an attacker with root, who can rewrite the records |

**No program running inside a system can prove that system is uncompromised.** For that,
rely on where it came from: a template installed through dom0's signed packages, cloned,
used only for this, and rebuilt instead of repaired when in doubt.

## What `apply` does

1. **Preconditions** (nothing changes): the checks above for the system, a persistent root
   filesystem (app and disposable qubes are refused), disk space, free command names, and
   a toolkit that only root can modify.
2. **Sources:** `apt-get update`, signature chain, package origin, and a simulated install
   that must remove nothing.
3. **Downloads:** every release, over verified HTTPS (in a template through the updates
   proxy), accepted only with the locked size and SHA-256.
4. **Changes:** apt packages; then a new release directory where each file must match the
   lock and each program must start as `nobody` without network and report the pinned
   version. Only a complete set becomes current, in one rename.
5. **Proof:** the same checks `verify` runs.

A failure while building leaves the previous release active. If only the final
verification fails, the new release stays active and the run reports FAILED. Installed apt
packages are never removed.

## Day to day

- **Update a tool:** change `version` in the manifest, `pin`, review the lock diff, copy,
  `apply` in the template, restart the app qubes.
- **`pin` refuses** files uploaded less than `min_age_days` ago, and new bytes for a version
  already pinned. Treat the second as a possible supply-chain incident.
- **Before an engagement:** update the template, then `verify`. Debian security metadata
  expires after days; a stale template fails on purpose.
- **Rollback** restores release files only. `verify` stays failed until `lock.json` (from
  version control) matches the restored release.
- **Evidence:** logs and JSON reports are in `/var/log/redteam-toolkit/`. Each report
  records the sha256 of the one before it (`previous_sha256`), so an old report edited or
  deleted after the fact no longer matches what a later one recorded — copy reports out to
  storage this system cannot reach for anything stronger than that. App qubes lose them at
  shutdown, so copy them out regardless. Record the "record sha256" of the active release.

## What it changes

`/opt/redteam-toolkit/` (releases; the newest three are kept), command links in `/usr/bin`
(never over an existing file), `/etc/sysctl.d/90-redteam-toolkit.conf` (no core dumps,
restricted kernel information and ptrace), `/var/cache/redteam-toolkit/`, the log
directory, and the listed apt packages. It does **not** create users or manage firewall,
SSH, swap or automatic updates; in Qubes those belong to dom0, service qubes and the
Qubes updater.

## Tools

| Source | Installed commands |
|---|---|
| Debian | `nmap`, `sqlmap`, `hydra`, `/usr/sbin/john`, `python3-impacket` (library; `dpkg -L python3-impacket` shows where its example scripts are) |
| Pinned releases | `nuclei`, `httpx-toolkit`, `katana`, `naabu`, `subfinder`, `ffuf`, `chisel`, `ligolo-proxy` |
| Data only | `/opt/redteam-toolkit/current/share/linpeas.sh` |

Add a Debian package with an `[[apt]]` entry; `masscan`, `aircrack-ng` and `amass` are
listed but disabled. Left out deliberately:

- **nuclei templates** are not managed. nuclei downloads them itself, unpinned. For an
  engagement pass a reviewed copy with `-t` and keep `-duc`.
- **NetExec:** its release file names could not be confirmed.
- **BloodHound CE:** needs containers and substantial memory; give it its own qube.
- **Sliver:** its installer and signatures could not be checked. Build C2 separately.
- **gobuster, bettercap:** gobuster overlaps `ffuf`; add either as an `[[apt]]` entry if needed.

## Limits

- Pinning is trust on first use plus your review. `pin` checks GitHub's published digest
  (and a checksum file where configured); both come from the same publisher. It does **not**
  verify signatures or build provenance. Where a project publishes attestations, check them
  before committing the lock (`gh attestation verify`).
- Start checks show that a program runs and reports its version, not that it works well.
- Root in the same system can defeat any local check. Compare the printed fingerprints
  with records kept elsewhere, or sign the fingerprint (see "Verify the toolkit
  automatically") so a changed copy must forge a signature, not just a printed value.
- Full Qubes templates give `user` passwordless root, so file ownership is a guard
  against mistakes there, not a boundary.
- Kernel settings apply to every qube based on the template and will limit debuggers
  (`ptrace`) and kernel exploit development. Edit `rtk/settings.py` if you need those.

## Before first real use

1. On a Debian 13 system, run `sudo python3 tests/e2e.py`. It uses the real `sqv`, which
   the development environment did not have: the tool relies on `sqv` printing signer
   fingerprints. If it does not, `apply` refuses; it does not accept.
2. Confirm the Debian fingerprints in the manifest through a second channel.
3. Check the lines marked `UNCONFIRMED` in the manifest (asset names, one version flag, the
   Qubes keyring path). Also unconfirmed: the Debian keyring path and the suite name the
   Qubes repository signs (`trixie` is expected). A wrong value stops `pin` or `apply` with
   a message; `pin` lists the real asset names.
4. Run `apply` on a throwaway clone. The package-origin and file-integrity checks are
   strict; read every refusal before adding an exception.

## Development

```bash
python3 -m unittest discover -s tests   # no root needed
sudo python3 tests/e2e.py               # private namespaces; needs gpg, openssl, dpkg-deb
ruff check . && mypy --strict rtk && bandit -r rtk -ll   # style and static analysis
```

`.github/workflows/ci.yml` runs all three test commands above on every push and pull
request (the unit tests and lint always; the e2e run depends on the runner supporting
unshare and overlayfs, so treat a failure there as a sign to check the runner, not
necessarily the code).

| Module | Responsibility |
|---|---|
| `config.py` | manifest and lock, strictly validated |
| `host.py` | system identity, package integrity, qube type |
| `apt.py` | signature chain, package origin, installation |
| `fetch.py`, `archive.py` | verified downloads, safe extraction |
| `smoke.py`, `store.py` | confined start checks, releases and activation |
| `settings.py` | command links and kernel settings |
| `install.py`, `verify.py`, `pin.py`, `cli.py` | the commands |

MIT License, see `LICENSE`.
