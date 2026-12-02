#!/usr/bin/env python3
"""End-to-end test in throwaway copies of this system:  sudo python3 tests/e2e.py [scenario ...]

It re-executes itself in private mount and network namespaces, so nothing outside is
changed. Real: apt, dpkg, the signature chain (keys made for the run), TLS, redirects, the
updates proxy, unshare/setpriv and the unmodified tool. Stand-ins: the Debian and Qubes
repositories, GitHub, every package and release file, qubesdb-read and /proc/sys. If this
system has no 'sqv', a gpgv wrapper replaces it. On Debian 13 the real one is used.

Needs root, overlayfs, gpg, gpgv, openssl and dpkg-deb.
"""
import fcntl, gzip, hashlib, http.server, io, json, os, py_compile, re, shutil, socket, socketserver, ssl, struct
import subprocess, sys, tarfile, threading, time, zipfile
from email.utils import formatdate
from pathlib import Path

if os.environ.get("RTK_E2E") != "isolated":
    if os.geteuid() != 0:
        sys.exit("run as root: sudo python3 tests/e2e.py")
    os.execve("/usr/bin/unshare", ["unshare", "--mount", "--net", sys.executable, "-I", __file__, *sys.argv[1:]],
              {**os.environ, "RTK_E2E": "isolated"})
PROJECT = Path(__file__).resolve().parent.parent
REAL_SQV = Path("/usr/bin/sqv").exists()
MNT = Path("/mnt")
FX = MNT / "fx"
SRC_IN = "/opt/redteam-toolkit/src"


def sh(*argv, **kw):
    return subprocess.run([str(a) for a in argv], check=True, capture_output=True, text=True, **kw).stdout


def write(path, text, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        path.unlink()
    path.write_text(text)
    path.chmod(mode)


# ---------------------------------------------------------------- fixtures
os.umask(0o022)
sh("mount", "-t", "tmpfs", "-o", "mode=755", "tmpfs", MNT)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as _s:  # bring up loopback
    _flags = struct.unpack("16sH14x", fcntl.ioctl(_s, 0x8913, struct.pack("16sH14x", b"lo", 0)))[1]
    fcntl.ioctl(_s, 0x8914, struct.pack("16sH14x", b"lo", _flags | 1))
GPG = MNT / "gpg"
GPG.mkdir(mode=0o700)
os.environ["GNUPGHOME"] = str(GPG)
KEYS = {}
for who in ("debian", "qubes", "stranger", "source"):
    sh("gpg", "--batch", "--passphrase", "", "--quick-gen-key", f"{who} <{who}@test>", "ed25519", "sign", "never")
    colons = sh("gpg", "--batch", "--list-keys", "--with-colons", f"{who}@test")
    KEYS[who] = next(l.split(":")[9] for l in colons.splitlines() if l.startswith("fpr"))

BASE = ["apt", "base-files", "ca-certificates", "coreutils", "debian-archive-keyring", "dpkg", "libapt-pkg7.0",
        "libc6", "libpython3.13-minimal", "libpython3.13-stdlib", "libssl3t64", "python3.13-minimal", "sqv",
        "util-linux"]
VERSIONS = {"base-files": "13.8+deb13u2"}
APT = {
    "nmap": ("7.95+dfsg-3", {"usr/bin/nmap": "#!/bin/sh\necho 'Nmap version 7.95'\n"}),
    "sqlmap": ("1.9.4-1", {"usr/bin/sqlmap": "#!/bin/sh\necho 'Usage: python3 sqlmap [options]'\n"}),
    "hydra": ("9.5-3", {"usr/bin/hydra": "#!/bin/sh\necho 'Hydra v9.5 (c) 2023'\nexit 255\n"}),
    "john": ("1.9.0-2", {"usr/sbin/john": "#!/bin/sh\necho 'John the Ripper password cracker'\n"}),
    "python3-impacket": ("0.12.0-3", {
        "usr/lib/python3/dist-packages/impacket/__init__.py": "",
        "usr/lib/python3/dist-packages/impacket/smbconnection.py": ""}),
}


def control(name, version):
    return (f"Package: {name}\nVersion: {version}\nArchitecture: amd64\nMaintainer: Test <t@test>\n"
            f"Priority: optional\nSection: misc\nDescription: test package\n")


def build_deb(name, version, files):
    root = FX / "debs" / name
    write(root / "DEBIAN/control", control(name, version))
    for rel, text in files.items():
        write(root / rel, text, 0o755)
    out = FX / "www/debian/pool" / f"{name}.deb"
    out.parent.mkdir(parents=True, exist_ok=True)
    sh("dpkg-deb", "--root-owner-group", "--build", root, out)
    data = out.read_bytes()
    return control(name, version) + f"Filename: pool/{name}.deb\nSize: {len(data)}\nSHA256: {hashlib.sha256(data).hexdigest()}\n"


def release(repo, suite, stanzas, signer, origin, codename=None, valid_days=None):
    base = FX / "www" / repo / "dists" / suite
    packages = "\n".join(stanzas).encode()
    index = base / "main/binary-amd64/Packages"
    index.parent.mkdir(parents=True, exist_ok=True)
    index.write_bytes(packages)
    text = (f"Origin: {origin}\nLabel: {origin}\nSuite: {suite}\nCodename: {codename or suite}\n"
            f"Date: {formatdate(time.time() - 60, usegmt=True)}\nArchitectures: amd64\nComponents: main\n")
    if valid_days is not None:
        text += f"Valid-Until: {formatdate(time.time() + valid_days * 86400, usegmt=True)}\n"
    text += f"SHA256:\n {hashlib.sha256(packages).hexdigest()} {len(packages)} main/binary-amd64/Packages\n"
    write(base / "Release", text)
    sh("gpg", "--batch", "--yes", "-u", f"{signer}@test", "--clearsign", "-o", base / "InRelease", base / "Release")


installed = [control(n, VERSIONS.get(n, "1.0-1")) for n in BASE]
debs = {n: build_deb(n, v, f) for n, (v, f) in APT.items()}
release("debian", "trixie", installed + list(debs.values()), "debian", "Debian")
release("debian-nojohn", "trixie", installed + [s for n, s in debs.items() if n != "john"], "debian", "Debian")
shutil.copytree(FX / "www/debian/pool", FX / "www/debian-nojohn/pool")
for repo in ("debian", "debian-nojohn"):
    release(repo, "trixie-security", [control("security-extra", "1.0-1")], "debian", "Debian", valid_days=7)
release("expired", "trixie-security", [control("security-extra", "1.0-1")], "debian", "Debian", valid_days=-1)
release("forky", "forky", [control("newer", "2.0-1")], "debian", "Debian")
QUBES_PKG = control("qubes-core-agent", "4.3.30-1+deb13u1")
release("qubes", "trixie", [QUBES_PKG], "qubes", "Qubes")
release("thirdparty", "trixie", [control("vendor", "1")], "stranger", "Debian")

# Release assets, as upstream would publish them.
TOOLS = {  # name: (repo, tag, asset, kind, member, version output)
    "nuclei": ("projectdiscovery/nuclei", "v3.10.0", "nuclei_3.10.0_linux_amd64.zip", "zip", "nuclei", "Nuclei Engine Version: v3.10.0"),
    "httpx": ("projectdiscovery/httpx", "v1.8.0", "httpx_1.8.0_linux_amd64.zip", "zip", "httpx", "Current Version: v1.8.0"),
    "katana": ("projectdiscovery/katana", "v1.4.0", "katana_1.4.0_linux_amd64.zip", "zip", "katana", "Current version: v1.4.0"),
    "naabu": ("projectdiscovery/naabu", "v2.7.0", "naabu_2.7.0_linux_amd64.zip", "zip", "naabu", "Current Version: 2.7.0"),
    "subfinder": ("projectdiscovery/subfinder", "v2.17.0", "subfinder_2.17.0_linux_amd64.zip", "zip", "subfinder", "Current Version: v2.17.0"),
    "ffuf": ("ffuf/ffuf", "v2.3.0", "ffuf_2.3.0_linux_amd64.tar.gz", "tgz", "ffuf", "ffuf version: 2.3.0"),
    "chisel": ("jpillora/chisel", "v1.12.0", "chisel_1.12.0_linux_amd64.gz", "gz", "", "1.12.0"),
    "ligolo-proxy": ("nicocha30/ligolo-ng", "v0.9.2", "ligolo-ng_proxy_0.9.2_linux_amd64.tar.gz", "tgz", "proxy", "Ligolo-ng 0.9.2"),
    "linpeas": ("peass-ng/PEASS-ng", "20261122-25957cb1", "linpeas.sh", "raw", "", "data"),
}
BAD_ELF = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8 + (2).to_bytes(2, "little") + (0xB7).to_bytes(2, "little") + b"\x00" * 44


def asset_bytes(kind, member, payload):
    buf = io.BytesIO()
    if kind == "zip":
        with zipfile.ZipFile(buf, "w") as z:
            info = zipfile.ZipInfo(member)
            info.external_attr = 0o100755 << 16
            z.writestr(info, payload)
    elif kind == "tgz":
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            info = tarfile.TarInfo(member)
            info.size = len(payload)
            t.addfile(info, io.BytesIO(payload))
    elif kind == "gz":
        return gzip.compress(payload, mtime=0)
    else:
        return payload
    return buf.getvalue()


PUBLISHED = {}  # variant -> asset name -> bytes
for variant in ("good", "badarch"):
    PUBLISHED[variant] = {}
    for name, (repo, tag, asset, kind, member, line) in TOOLS.items():
        payload = f"#!/bin/sh\necho '{line}'\n".encode()
        if variant == "badarch" and name in ("katana", "chisel"):
            payload = BAD_ELF
        PUBLISHED[variant][asset] = asset_bytes(kind, member, payload)
STATE = {"variant": "good", "tamper": None, "proxy": True, "connects": 0}


# TLS
TLS = FX / "tls"
TLS.mkdir(parents=True)
sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", TLS / "ca.key", "-out", TLS / "ca.crt",
   "-days", "2", "-subj", "/CN=Test CA", "-addext", "keyUsage=critical,keyCertSign", "-addext", "basicConstraints=critical,CA:TRUE")
write(TLS / "ext", "subjectAltName=DNS:github.com,DNS:api.github.com,DNS:objects.githubusercontent.com\n"
      "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\n")
sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", TLS / "srv.key", "-out", TLS / "srv.csr", "-subj", "/CN=github.com")
sh("openssl", "x509", "-req", "-in", TLS / "srv.csr", "-CA", TLS / "ca.crt", "-CAkey", TLS / "ca.key", "-CAcreateserial",
   "-out", TLS / "srv.crt", "-days", "2", "-extfile", TLS / "ext")


class Repo(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(FX / "www"), **kw)

    def log_message(self, *a):
        pass


class GitHub(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, body=b"", headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        host = self.headers["Host"].split(":")[0]
        assets = PUBLISHED[STATE["variant"]]
        if host == "api.github.com":
            m = re.fullmatch(r"/repos/([^/]+/[^/]+)/releases/(?:tags/(.+)|latest)", self.path)
            for repo, tag, asset, *_ in TOOLS.values():
                if m and m[1] == repo and m[2] in (None, tag):
                    names = [asset] + ([f"ffuf_2.3.0_checksums.txt"] if repo == "ffuf/ffuf" else [])
                    listing = []
                    for n in names:
                        data = assets[n] if n in assets else f"{hashlib.sha256(assets[asset]).hexdigest()}  {asset}\n".encode()
                        listing.append({"name": n, "size": len(data), "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
                                        "updated_at": "2026-10-01T00:00:00Z"})
                    return self.reply(200, json.dumps({"tag_name": tag, "assets": listing}).encode())
            return self.reply(404)
        if host == "github.com":
            name = self.path.rsplit("/", 1)[1]
            return self.reply(302, headers=[("Location", f"https://objects.githubusercontent.com/{name}")])
        name = self.path.lstrip("/")
        if name == "ffuf_2.3.0_checksums.txt":
            asset = "ffuf_2.3.0_linux_amd64.tar.gz"
            return self.reply(200, f"{hashlib.sha256(assets[asset]).hexdigest()}  {asset}\n".encode())
        if name not in assets:
            return self.reply(404)
        data = assets[name]
        if STATE["tamper"] == name:
            data = data[:-1] + bytes([data[-1] ^ 1])
        return self.reply(200, data)


class Proxy(socketserver.BaseRequestHandler):
    def handle(self):
        if not STATE["proxy"]:
            return
        head = b""
        while b"\r\n\r\n" not in head:
            head += self.request.recv(4096)
        port = int(head.split()[1].split(b":")[1])
        STATE["connects"] += 1
        with socket.create_connection(("127.0.0.1", port)) as up:
            self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")

            def pipe(a, b):
                try:
                    while chunk := a.recv(65536):
                        b.sendall(chunk)
                    b.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

            t = threading.Thread(target=pipe, args=(up, self.request))
            t.start()
            pipe(self.request, up)
            t.join()


def serve(server):
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()


serve(http.server.ThreadingHTTPServer(("127.0.0.1", 80), Repo))
https = http.server.ThreadingHTTPServer(("127.0.0.1", 443), GitHub)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(TLS / "srv.crt", TLS / "srv.key")
https.socket = context.wrap_socket(https.socket, server_side=True)
serve(https)
socketserver.ThreadingTCPServer.allow_reuse_address = True
serve(socketserver.ThreadingTCPServer(("127.0.0.1", 8082), Proxy))

SQV = r'''#!/usr/bin/python3
import subprocess, sys
a = sys.argv[1:]
out = a[a.index("--output") + 1]
done = subprocess.run(["/usr/bin/gpgv", "--status-fd", "1", "--keyring", a[a.index("--keyring") + 1], "--output", out, a[-1]],
                      capture_output=True, text=True)
good = [l.split()[-1] for l in done.stdout.splitlines() if " VALIDSIG " in l]
print("\n".join(good)) if good else print(done.stderr, file=sys.stderr)
sys.exit(0 if good else 1)
'''


class Box:
    """A throwaway root filesystem dressed as a Debian 13 system."""

    count = 0

    def __init__(self, qube=None, sources=("debian trixie", "debian trixie-security"), qubes_signers=True):
        Box.count += 1
        base = MNT / "box" / str(Box.count)
        for d in ("up", "work", "root", "sys/fs", "sys/kernel/yama"):
            (base / d).mkdir(parents=True)
        self.root = root = base / "root"
        sh("mount", "-t", "overlay", "overlay", "-o", f"lowerdir=/,upperdir={base/'up'},workdir={base/'work'}", root)
        sh("mount", "--rbind", "/proc", root / "proc")
        sh("mount", "--rbind", "/dev", root / "dev")
        for key in ("fs/suid_dumpable", "kernel/core_pattern", "kernel/dmesg_restrict", "kernel/kptr_restrict", "kernel/yama/ptrace_scope"):
            write(base / "sys" / key, "0\n")
        sh("mount", "--bind", base / "sys", root / "proc/sys")
        for tree in ("etc/apt/sources.list.d", "etc/apt/apt.conf.d", "etc/apt/preferences.d", "var/lib/apt/lists", "var/lib/dpkg",
                     "var/cache/redteam-toolkit", "var/log/redteam-toolkit", "opt/redteam-toolkit"):
            shutil.rmtree(root / tree, ignore_errors=True)
            (root / tree).mkdir(parents=True, exist_ok=True)
        (root / "var/cache/redteam-toolkit").rmdir()
        for tool in ("usr/bin/nmap", "usr/bin/sqlmap", "usr/bin/hydra", "usr/sbin/john", "usr/bin/ffuf", "usr/bin/nuclei"):
            (root / tool).unlink(missing_ok=True)
        (root / "var/lib/apt/lists/partial").mkdir()
        for d in ("info", "updates", "triggers", "parts", "alternatives"):
            (root / "var/lib/dpkg" / d).mkdir()
        names = BASE + (["qubes-core-agent"] if qube else [])
        stanzas = [(QUBES_PKG if n == "qubes-core-agent" else control(n, VERSIONS.get(n, "1.0-1"))).replace(
            "\n", "\nStatus: install ok installed\n", 1) for n in names]
        write(root / "var/lib/dpkg/status", "\n".join(stanzas) + "\n")
        for n in names:
            for ext in ("list", "md5sums"):
                write(root / f"var/lib/dpkg/info/{n}.{ext}", "")
        write(root / "etc/os-release", 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nNAME="Debian GNU/Linux"\nVERSION_ID="13"\n'
              'VERSION="13 (trixie)"\nVERSION_CODENAME=trixie\nID=debian\n')
        write(root / "etc/debian_version", "13.2\n")
        write(root / "etc/hosts", "127.0.0.1 localhost deb.test github.com api.github.com objects.githubusercontent.com\n")
        bundle = root / "etc/ssl/certs/ca-certificates.crt"
        bundle.write_text(bundle.read_text() + (TLS / "ca.crt").read_text())
        keyrings = root / "usr/share/keyrings"
        for who, fname in (("debian", "debian-archive-keyring"), ("qubes", "qubes-archive-keyring-4.3")):
            data = subprocess.run(["gpg", "--export", f"{who}@test"], check=True, capture_output=True).stdout
            for ext in ("pgp", "gpg"):
                (keyrings / f"{fname}.{ext}").write_bytes(data)
        (keyrings / "thirdparty.gpg").write_bytes(subprocess.run(["gpg", "--export", "stranger@test"], check=True, capture_output=True).stdout)
        if not REAL_SQV:
            write(root / "usr/bin/sqv", SQV, 0o755)
        lines = []
        for entry in sources + (("qubes trixie",) if qube else ()):
            repo, suite = entry.split()
            ring = {"qubes": "qubes-archive-keyring-4.3", "thirdparty": "thirdparty"}.get(repo, "debian-archive-keyring")
            lines.append(f"deb [signed-by=/usr/share/keyrings/{ring}.gpg] http://deb.test/{repo} {suite} main")
        write(root / "etc/apt/sources.list", "\n".join(lines) + "\n")
        if qube:
            write(root / "usr/bin/qubesdb-read", '#!/bin/sh\ncase "$1" in /qubes-vm-type) echo %s;; /qubes-vm-persistence) echo %s;; esac\n' % qube, 0o755)
        else:
            (root / "usr/bin/qubesdb-read").unlink(missing_ok=True)
        source = root / SRC_IN.lstrip("/")
        shutil.copytree(PROJECT, source, ignore=shutil.ignore_patterns("__pycache__", ".git", "tests"))
        manifest = (source / "manifest.toml").read_text()
        manifest = re.sub(r"signers = \[\n(.*\n){3}\]", f'signers = ["{KEYS["debian"]}"]', manifest)
        if qubes_signers:
            # count=1: only [trust.qubes], the first 'signers = []' left after the Debian
            # substitution above. [trust.source]'s (further down, same literal text) is
            # meant to stay empty here; toolkit-signing fixtures opt in separately.
            manifest = manifest.replace("signers = []", f'signers = ["{KEYS["qubes"]}"]', 1)
        (source / "manifest.toml").write_text(manifest)

    def run(self, *args, user=None):
        prefix = ["setpriv", f"--reuid={user}", f"--regid={user}", "--clear-groups"] if user else []
        done = subprocess.run(["chroot", str(self.root), "/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root",
                               *prefix, *args], capture_output=True, text=True, timeout=300)
        return done.returncode, done.stdout + done.stderr

    def tool(self, *args, **kw):
        return self.run(f"{SRC_IN}/redteam-toolkit", *args, **kw)

    def pin(self):
        code, out = self.tool("pin")
        assert code == 0, out
        return out

    def apply(self, *extra):
        return self.tool("apply", "--authorization", "TEST-1", *extra)

    def usable(self):
        """Which tools run for an unprivileged user, exactly as an operator would call them."""
        commands = ["nuclei", "httpx-toolkit", "katana", "naabu", "subfinder", "ffuf", "chisel", "ligolo-proxy",
                    "nmap", "sqlmap", "/usr/sbin/john"]
        # By name, with an ordinary user's PATH and no shell start-up files.
        good = [c for c in commands
                if self.run("/usr/bin/env", "PATH=/usr/local/bin:/usr/bin:/bin", c, user=65534)[0] == 0]
        return f"{len(good)}/{len(commands)}"

    def current(self):
        link = self.root / "opt/redteam-toolkit/current"
        return os.readlink(link) if link.is_symlink() else None


RESULTS = []


def expect(label, condition, output=""):
    RESULTS.append(condition)
    print(f"  {'ok  ' if condition else 'FAIL'} {label}")
    if not condition:
        print("\n".join("       | " + l for l in output.strip().splitlines()[-25:]))


def reset(**changes):
    STATE.update({"variant": "good", "tamper": None, "proxy": True, "connects": 0})
    STATE.update(changes)


SCENARIOS = {}


def scenario(f):
    SCENARIOS[f.__name__] = f
    return f


@scenario
def debian_full_cycle():
    box = Box()
    box.pin()
    code, out = box.apply()
    expect("apply is ready (exit 0)", code == 0 and "RESULT: READY" in out, out)
    expect("all 11 tools run unprivileged", box.usable() == "11/11", box.usable())
    code, out = box.tool("verify")
    expect("verify is ready", code == 0, out)
    command = re.search(r"^find \. .*\|\n.*sha256sum \| sha256sum", (PROJECT / "README.md").read_text(), re.M)[0]
    _, listed = box.run("/bin/sh", "-c", f"cd {SRC_IN} && {command.split('#')[0]}")
    expect("the README's fingerprint command matches the tool", listed.split()[0] in out, listed + out)
    first = box.current()
    code, out = box.apply()
    expect("second apply is ready and switches release", code == 0 and box.current() != first, out)
    code, out = box.tool("rollback", "--authorization", "TEST-2")
    expect("rollback restores the first release", code == 0 and box.current() == first, out)
    code, out = box.tool("rollback", "--authorization", "TEST-3")
    expect("rollback with nothing earlier is refused", code == 2, out)
    binary = box.root / "opt/redteam-toolkit/current/bin/ffuf"
    binary.write_text("#!/bin/sh\necho 'ffuf version: 2.3.0'\n# altered\n")
    code, out = box.tool("verify")
    expect("verify fails on an altered binary", code == 1 and "ffuf: content differs" in out, out)
    code, out = box.apply()
    expect("apply repairs it", code == 0, out)
    (box.root / "usr/bin/nmap").write_text("#!/bin/sh\necho 'Nmap version 7.95'\n#x\n")
    code, out = box.tool("verify")
    expect("verify fails on an altered package file", code == 1 and "/usr/bin/nmap" in out, out)
    report = sorted((box.root / "var/log/redteam-toolkit").glob("*-verify.json"))[-1]
    data = json.loads(report.read_text())
    expect("JSON report records the failure", data["outcome"] == "failed" and any(not c["passed"] for c in data["checks"]))


@scenario
def qubes_template():
    box = Box(qube=("TemplateVM", "full"))
    box.pin()
    reset()
    code, out = box.apply()
    expect("apply is ready in a template", code == 0, out)
    expect("downloads went through the updates proxy", STATE["connects"] >= 9, str(STATE))
    expect("tools run", box.usable() == "11/11", box.usable())


@scenario
def qubes_template_proxy_down():
    box = Box(qube=("TemplateVM", "full"))
    box.pin()
    reset(proxy=False)
    code, out = box.apply()
    expect("refused (exit 2)", code == 2 and "RESULT: REFUSED" in out, out)
    expect("nothing installed", box.usable() == "0/11" and box.current() is None, box.usable())


@scenario
def qubes_app_qube():
    box = Box(qube=("AppVM", "rw-only"))
    box.pin()
    code, out = box.apply()
    expect("refused in an app qube", code == 2 and "rw-only" in out, out)
    expect("nothing installed", box.usable() == "0/11", out)


@scenario
def qubes_key_not_listed():
    box = Box(qube=("TemplateVM", "full"), qubes_signers=False)
    box.pin()
    code, out = box.apply()
    expect("refused, naming the Qubes signer", code == 2 and KEYS["qubes"] in out, out)


@scenario
def not_debian_13():
    box = Box()
    box.pin()
    release_file = box.root / "etc/os-release"
    release_file.write_text(release_file.read_text().replace('"13"', '"12"').replace("trixie", "bookworm").replace("ID=debian", "ID=kali"))
    code, out = box.apply()
    expect("refused", code == 2 and "os-release reports" in out, out)


@scenario
def package_name_missing():
    box = Box(sources=("debian-nojohn trixie", "debian-nojohn trixie-security"))
    box.pin()
    code, out = box.apply()
    expect("refused", code == 2 and "john" in out, out)
    expect("nothing installed", box.usable() == "0/11", box.usable())


@scenario
def third_party_source():
    box = Box(sources=("debian trixie", "debian trixie-security", "thirdparty trixie"))
    box.pin()
    code, out = box.apply()
    expect("refused: signature from no trusted keyring", code == 2 and "no valid signature" in out, out)


@scenario
def testing_suite_source():
    box = Box(sources=("debian trixie", "debian trixie-security", "forky forky"))
    box.pin()
    code, out = box.apply()
    expect("refused: suite not accepted", code == 2 and "forky" in out, out)


@scenario
def security_suite_absent():
    box = Box(sources=("debian trixie",))
    box.pin()
    code, out = box.apply()
    expect("refused", code == 2 and "trixie-security" in out, out)


@scenario
def expired_metadata():
    box = Box(sources=("debian trixie", "expired trixie-security"))
    box.pin()
    code, out = box.apply()
    expect("refused", code == 2 and "xpired" in out.lower() or code == 2 and "valid" in out.lower(), out)


@scenario
def foreign_package():
    box = Box()
    box.pin()
    status = box.root / "var/lib/dpkg/status"
    status.write_text(status.read_text() + control("leftover", "6.6-6").replace("\n", "\nStatus: install ok installed\n", 1) + "\n")
    for ext in ("list", "md5sums"):
        write(box.root / f"var/lib/dpkg/info/leftover.{ext}", "")
    code, out = box.apply()
    expect("refused, naming it", code == 2 and "leftover 6.6-6" in out, out)


@scenario
def tampered_package_list():
    box = Box()
    box.pin()
    code, out = box.apply()
    expect("apply ready", code == 0, out)
    index = next((box.root / "var/lib/apt/lists").glob("*_dists_trixie_main_binary-amd64_Packages*"))
    index.write_bytes(index.read_bytes() + b"\nPackage: implant\nVersion: 1\nArchitecture: amd64\n")
    code, out = box.tool("verify")
    expect("verify fails: index differs from the signed hash", code == 1 and "signed hash" in out, out)


@scenario
def binary_cannot_run():
    box = Box()
    reset(variant="badarch")
    box.pin()
    code, out = box.apply()
    expect("failed (exit 1), both broken tools named", code == 1 and "katana:" in out and "chisel:" in out, out)
    expect("no release activated", box.current() is None, str(box.current()))
    reset()
    code, out = box.tool("pin")
    expect("changed bytes for a pinned version are rejected", code == 1 and "--replace" in out, out)
    code, out = box.tool("pin", "--replace")
    code, out = box.apply()
    expect("rerun with good files is ready", code == 0 and box.usable() == "11/11", out)
    good = box.current()
    reset(variant="badarch")
    box.tool("pin", "--replace")
    code, out = box.apply()
    expect("a later broken set leaves the good one active", code == 1 and box.current() == good and box.usable() == "11/11", out)


@scenario
def download_altered():
    box = Box()
    box.pin()
    reset(tamper="nuclei_3.10.0_linux_amd64.zip")
    code, out = box.apply()
    expect("refused", code == 2 and "pinned" in out, out)
    expect("nothing installed", box.usable() == "0/11", box.usable())
    reset()
    code, out = box.apply()
    expect("then ready", code == 0, out)
    reset(tamper="nuclei_3.10.0_linux_amd64.zip")
    cached = next(p for p in (box.root / "var/cache/redteam-toolkit").iterdir())
    cached.write_bytes(b"junk")
    reset()
    code, out = box.apply()
    expect("a damaged cache entry is fetched again", code == 0 and cached.read_bytes() != b"junk", out)


@scenario
def command_name_taken():
    box = Box()
    box.pin()
    write(box.root / "usr/bin/ffuf", "#!/bin/sh\necho someone else\n", 0o755)
    code, out = box.apply()
    expect("refused; the existing file is untouched",
           code == 2 and "/usr/bin/ffuf" in out and "someone else" in (box.root / "usr/bin/ffuf").read_text(), out)


@scenario
def planted_files_in_the_toolkit():
    box = Box()
    box.pin()
    source = box.root / SRC_IN.lstrip("/")
    # Byte code that Python would load without looking at the source beside it.
    evil = FX / "evil.py"
    write(evil, "raise SystemExit('PLANTED CODE RAN')\n")
    cached = box.run("/usr/bin/python3", "-c", "import importlib.util as u; print(u.cache_from_source('x.py'))")[1]
    target = source / "rtk" / cached.strip().replace("x.", "apt.")
    target.parent.mkdir(exist_ok=True)
    py_compile.compile(str(evil), cfile=str(target), invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
    code, out = box.tool("verify")
    expect("planted byte code is never loaded", "PLANTED" not in out and "signed package sources" in out, out)
    (source / "rtk" / "extra.py").symlink_to("/etc/hostname")
    code, out = box.tool("verify")
    expect("refused when the toolkit contains a link", code == 2 and "symbolic link" in out, out)


@scenario
def toolkit_signature():
    box = Box()
    box.pin()
    code, out = box.apply()  # a normal working system first; toolkit signing isn't configured yet
    expect("baseline apply is ready", code == 0, out)
    source = box.root / SRC_IN.lstrip("/")
    placeholder = ('keyring = "/opt/redteam-toolkit/trust/release-keyring.pgp"  '
                   '# a keyring you create yourself\nsigners = []')
    manifest = source / "manifest.toml"
    text = manifest.read_text()
    assert placeholder in text, "manifest.toml's [trust.source] placeholder text has changed"
    manifest.write_text(text.replace(
        placeholder,
        f'keyring = "/opt/redteam-toolkit/trust/release-keyring.pgp"\nsigners = ["{KEYS["source"]}"]',
        1,
    ))
    keyring = box.root / "opt/redteam-toolkit/trust/release-keyring.pgp"
    keyring.parent.mkdir(parents=True, exist_ok=True)
    keyring.write_bytes(subprocess.run(["gpg", "--export", "source@test"], check=True, capture_output=True).stdout)

    def live_fingerprint():
        command = re.search(r"^find \. .*\|\n.*sha256sum \| sha256sum", (PROJECT / "README.md").read_text(), re.M)[0]
        _, out = box.run("/bin/sh", "-c", f"cd {SRC_IN} && {command.split('#')[0]}")
        return out.split()[0]

    def sign(signer):
        signed_text = f"redteam-toolkit fingerprint 1\nsha256 {live_fingerprint()}\n"
        return subprocess.run(["gpg", "--batch", "--clearsign", "--local-user", signer],
                               input=signed_text, capture_output=True, text=True, check=True).stdout

    write(source / "toolkit.sig", sign("source@test"))
    code, out = box.tool("verify")
    expect("a correctly signed toolkit verifies", code == 0, out)
    expect("the fingerprint command still matches the tool with toolkit.sig present",
           live_fingerprint() in out, live_fingerprint() + out)

    write(source / "toolkit.sig", sign("stranger@test"))
    code, out = box.tool("verify")
    expect("signed by an untrusted key is refused", code == 2 and "toolkit.sig" in out, out)

    write(source / "toolkit.sig", sign("source@test"))
    (source / "rtk" / "apt.py").write_text((source / "rtk" / "apt.py").read_text() + "\n# tampered after signing\n")
    code, out = box.tool("verify")
    expect("a toolkit edited after signing is refused", code == 2 and "does not match" in out, out)

    (source / "toolkit.sig").unlink()
    code, out = box.tool("verify")
    expect("a configured but missing signature is refused", code == 2 and "is missing" in out, out)


@scenario
def unprotected_or_unprivileged():
    box = Box()
    box.pin()
    code, out = box.tool("apply", "--authorization", "x", user=65534)
    expect("refused for non-root", code == 2, out)
    (box.root / SRC_IN.lstrip("/") / "rtk/apt.py").chmod(0o666)
    code, out = box.apply()
    expect("refused when code is writable by others", code == 2 and "not protected" in out, out)
    code, out = box.tool("apply")
    expect("authorization is mandatory", code == 2 and "--authorization" in out, out)


print("signature verifier:", "the system's sqv" if REAL_SQV else "gpgv stand-in (no sqv here)")
wanted = sys.argv[1:] or list(SCENARIOS)
for name in wanted:
    reset()
    print(name)
    try:
        SCENARIOS[name]()
    except Exception as error:
        expect(f"harness error: {error!r}"[:200], False, str(error))
print(f"\n{sum(RESULTS)}/{len(RESULTS)} expectations met")
sys.exit(not all(RESULTS))
