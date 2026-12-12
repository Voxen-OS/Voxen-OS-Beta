#!/usr/bin/env python3
"""The vault: seals the project's files for a public repository, and opens them again in CI.

  vault.py keygen                  print a new random key (128 hex characters). Keep it secret; it is never stored here.
  vault.py seal SRC_DIR DEST_DIR   write every tracked file of the git repository SRC_DIR into DEST_DIR, encrypted
  vault.py open SRC_DIR DEST_DIR   the reverse: decrypt a sealed tree into DEST_DIR
  vault.py sealtext                stdin -> base64 on stdout (a log that is safe to print in a public job log)
  vault.py opentext                the reverse

The key comes from the environment variable VOXEN_VAULT_KEY. File names stay readable; contents do not.
Encryption is AES-SIV (authenticated, deterministic): the same file gives the same bytes, so an unchanged file is not
a change in git, and a file moved to another name or edited by someone without the key fails to open. The file's
path is bound to its contents. Needs the Python package 'cryptography'.
"""
import os, secrets, subprocess, sys
from cryptography.hazmat.primitives.ciphers.aead import AESSIV

MAGIC = b"VOXENVAULT1\n"
# never sealed: the private programs, build output, screenshot history (900 MB), and what stays plain in the public
# repository (workflows, this script, the public/ stub files)
SKIP = ("private/", "out/", "third_party/", "releases/", ".github/", "build/vault.py", "public/")


def key():
    k = os.environ.get("VOXEN_VAULT_KEY", "").strip()
    if len(k) != 128:
        sys.exit("VOXEN_VAULT_KEY must be 128 hex characters (python3 build/vault.py keygen)")
    return bytes.fromhex(k)


def files(src):
    out = subprocess.run(["git", "-C", src, "ls-files", "-z"], check=True, capture_output=True).stdout
    return [p.decode() for p in out.split(b"\0") if p and not p.decode().startswith(SKIP)]


def wipe(dest):
    for root, dirs, names in os.walk(dest, topdown=False):
        if ".git" in root.split(os.sep):
            continue
        for n in names:
            os.remove(os.path.join(root, n))
        for d in dirs:
            if d != ".git":
                p = os.path.join(root, d)
                if not os.listdir(p):
                    os.rmdir(p)


def put(dest, path, data):
    full = os.path.join(dest, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "wb") as f:
        f.write(data)


def seal(src, dest):
    siv = AESSIV(key())
    os.makedirs(dest, exist_ok=True)
    wipe(dest)
    n = 0
    for p in files(src):
        full = os.path.join(src, p)
        if os.path.islink(full) or not os.path.isfile(full):
            continue
        put(dest, p, MAGIC + siv.encrypt(open(full, "rb").read(), [p.encode()]))
        n += 1
        if os.access(full, os.X_OK):
            os.chmod(os.path.join(dest, p), 0o755)
    print(f"sealed {n} files")


def unseal(src, dest):
    siv = AESSIV(key())
    n = 0
    for root, dirs, names in os.walk(src):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in names:
            full = os.path.join(root, name)
            p = os.path.relpath(full, src)
            raw = open(full, "rb").read()
            if not raw.startswith(MAGIC):
                continue  # a plain file of the public repository (README, workflow): not part of the project
            put(dest, p, siv.decrypt(raw[len(MAGIC):], [p.encode()]))
            if os.access(full, os.X_OK):
                os.chmod(os.path.join(dest, p), 0o755)
            n += 1
    print(f"opened {n} files")


def sealtext():
    import base64
    data = sys.stdin.buffer.read()
    sys.stdout.write(base64.b64encode(AESSIV(key()).encrypt(data, [b"log"])).decode() + "\n")


def opentext():
    import base64
    raw = base64.b64decode("".join(sys.stdin.read().split()))
    sys.stdout.buffer.write(AESSIV(key()).decrypt(raw, [b"log"]))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["sealtext"]:
        sealtext()
    elif a[:1] == ["opentext"]:
        opentext()
    elif a[:1] == ["keygen"]:
        print(secrets.token_hex(64))
    elif len(a) == 3 and a[0] == "seal":
        seal(a[1], a[2])
    elif len(a) == 3 and a[0] == "open":
        unseal(a[1], a[2])
    else:
        sys.exit(__doc__)
