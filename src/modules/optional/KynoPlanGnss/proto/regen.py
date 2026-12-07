#!/usr/bin/env python3
"""Regenerate (or check) the nanopb code for the vendored KynoPlan GNSS contract schema.

    ~/.platformio/penv/bin/python src/modules/optional/KynoPlanGnss/proto/regen.py [--check]
        [--protocol-repo ../kynoplan-protocol] [--ref <CONTRACT_REF>] [--vendored]

Refuses unless the ref resolves to the pinned contract commit, the vendored .proto/.options are byte-equal to that
commit, and the generator is the pinned nanopb. Writes generated/kynoplan_gnss.pb.h and .pb.c.inc; with --check it
generates into a temporary directory and exits 1 if the committed files are stale. See VENDORED.txt.

With --vendored (for CI, where the protocol repo is absent) the tag check is replaced by the sha256 pins in
VENDORED.txt: the vendored .proto/.options and test/support/KpProtocolVectorsV1.h must match them.
Tag mode also runs the tag's own tools/export_c_v1_vectors.py --check on KpProtocolVectorsV1.h. Both modes check
the micro-ecc sha256 pins in ../third_party/micro-ecc/VENDORED.txt.
"""

import argparse
import glob
import hashlib
import os
import re
import subprocess
import sys
import tempfile

PROTO_DIR = os.path.dirname(os.path.abspath(__file__))
MODULE_DIR = os.path.dirname(PROTO_DIR)
FIRMWARE_ROOT = os.path.abspath(os.path.join(MODULE_DIR, "..", "..", "..", ".."))
GENERATED_DIR = os.path.join(MODULE_DIR, "generated")

# Contract v1.1 draft (#47), untagged: re-point both to the merged contract tag before this ships.
CONTRACT_REF = "5054f4655856506bffc21196219a20604118ce3d"
CONTRACT_COMMIT = "5054f4655856506bffc21196219a20604118ce3d"
CONTRACT_PATH = "proto/kynoplan/gnss/v1"
VENDORED = ("kynoplan_gnss.proto", "kynoplan_gnss.options")
OUTPUTS = ("kynoplan_gnss.pb.h", "kynoplan_gnss.pb.c.inc")
VENDORED_TXT = os.path.join(PROTO_DIR, "VENDORED.txt")
VECTORS_HEADER = os.path.join(FIRMWARE_ROOT, "test", "support", "KpProtocolVectorsV1.h")
PIN_LINE = re.compile(r"^\s+(\S+)\s+sha256 ([0-9a-f]{64})\s*$", re.MULTILINE)
V1_EXPORTER = "tools/export_c_v1_vectors.py"
V1_EXPORTER_DEPS = ("tools/export_c_protocol_vectors.py",)  # imported from its own directory
MICRO_ECC_DIR = os.path.join(MODULE_DIR, "third_party", "micro-ecc")
MICRO_ECC_UNPINNED = ("VENDORED.txt", ".clang-format")
NANOPB_VERSION = "nanopb-0.4.9.3"
NANOPB_PIN = (
    "https://github.com/nanopb/nanopb/archive/0.4.93.zip"  # platformio.ini lib_deps
)

# A field-list entry whose allocation is not STATIC needs callbacks or PB_ENABLE_MALLOC.
NON_STATIC_FIELD = re.compile(r"X\(a,\s*(CALLBACK|POINTER)\s*,")


def fail(msg):
    print(f"regen: {msg}", file=sys.stderr)
    sys.exit(2)


def git(repo, *args, binary=False):
    r = subprocess.run(["git", "-C", repo, *args], capture_output=True)
    if r.returncode:
        fail(f"git {' '.join(args)}: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout if binary else r.stdout.decode()


def check_contract(repo, ref):
    sha = git(repo, "rev-parse", "--verify", ref + "^{commit}").strip()
    if sha != CONTRACT_COMMIT:
        fail(f"{ref} resolves to {sha}, expected {CONTRACT_COMMIT}")
    for name in VENDORED:
        want = git(repo, "show", f"{sha}:{CONTRACT_PATH}/{name}", binary=True)
        with open(os.path.join(PROTO_DIR, name), "rb") as f:
            if f.read() != want:
                fail(f"proto/{name} differs from {ref}:{CONTRACT_PATH}/{name}")
    check_vectors_at_tag(repo, sha, ref)


def check_vectors_at_tag(repo, sha, ref):
    """Run the tag's own exporter with --check on the vendored vectors header (read from the tag, not the worktree)."""
    git_dir = git(repo, "rev-parse", "--absolute-git-dir").strip()
    with tempfile.TemporaryDirectory(prefix="kp-regen-") as tmp:
        os.makedirs(os.path.join(tmp, "tools"))
        for rel in (V1_EXPORTER, *V1_EXPORTER_DEPS):
            with open(os.path.join(tmp, rel), "wb") as f:
                f.write(git(repo, "show", f"{sha}:{rel}", binary=True))
        # The exporter runs `git -C <its parent dir>`; GIT_DIR points that at the protocol repo.
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env["GIT_DIR"] = git_dir
        cmd = [
            sys.executable,
            "-I",
            os.path.join(tmp, V1_EXPORTER),
            VECTORS_HEADER,
            "--ref",
            ref,
            "--check",
        ]
        r = subprocess.run(cmd, cwd=tmp, env=env, capture_output=True, text=True)
    out = (r.stdout + r.stderr).strip()
    if r.returncode or not out.startswith("OK "):
        fail(
            f"{os.path.basename(VECTORS_HEADER)} does not match {ref}'s {V1_EXPORTER} --check (exit {r.returncode}): "
            f"{out[-600:]}"
        )


def check_pins(manifest, files):
    """files: {name: path}; every name needs a `<name>  sha256 <hex>` line in manifest that matches the file."""
    with open(manifest, encoding="utf-8") as f:
        pins = dict(PIN_LINE.findall(f.read()))
    label = os.path.relpath(manifest, MODULE_DIR)
    for name, path in files.items():
        if name not in pins:
            fail(f"{label} pins no sha256 for {name}")
        with open(path, "rb") as f:
            got = hashlib.sha256(f.read()).hexdigest()
        if got != pins[name]:
            fail(f"{name} has sha256 {got}, {label} pins {pins[name]}")


def check_vendored_pins():
    files = {name: os.path.join(PROTO_DIR, name) for name in VENDORED}
    files[os.path.basename(VECTORS_HEADER)] = VECTORS_HEADER
    check_pins(VENDORED_TXT, files)


def check_micro_ecc_pins():
    names = sorted(set(os.listdir(MICRO_ECC_DIR)) - set(MICRO_ECC_UNPINNED))
    check_pins(
        os.path.join(MICRO_ECC_DIR, "VENDORED.txt"),
        {name: os.path.join(MICRO_ECC_DIR, name) for name in names},
    )


def find_generator():
    with open(os.path.join(FIRMWARE_ROOT, "platformio.ini"), encoding="utf-8") as f:
        if NANOPB_PIN not in f.read():
            fail(
                f"platformio.ini no longer pins {NANOPB_PIN}; update NANOPB_PIN/NANOPB_VERSION together"
            )
    pattern = os.path.join(
        FIRMWARE_ROOT,
        ".pio",
        "libdeps",
        "*",
        "Nanopb",
        "generator",
        "nanopb_generator.py",
    )
    for gen in sorted(glob.glob(pattern)):
        with open(gen, encoding="utf-8") as f:
            if f'nanopb_version = "{NANOPB_VERSION}"' in f.read():
                return gen
    fail(
        f"no {NANOPB_VERSION} generator under .pio/libdeps/*/Nanopb (run a PlatformIO build first)"
    )


def generate(gen, outdir):
    cmd = [
        sys.executable,
        gen,
        "--protoc-opt=--experimental_allow_proto3_optional",
        "--error-on-unmatched",
        "-q",
        "-I",
        "proto",
        "-S",
        ".c.inc",
        "-D",
        outdir,
        "kynoplan_gnss.proto",
    ]
    r = subprocess.run(cmd, cwd=MODULE_DIR, capture_output=True, text=True)
    if r.returncode:
        fail(f"nanopb generator failed:\n{r.stdout}{r.stderr}")
    texts = {}
    for name in OUTPUTS:
        with open(os.path.join(outdir, name), encoding="utf-8") as f:
            # nanopb ends the .c with blank lines; git diff --check flags a blank line at EOF
            texts[name] = f.read().rstrip("\n") + "\n"
        if f"Generated by {NANOPB_VERSION}" not in texts[name]:
            fail(f"{name} was not generated by {NANOPB_VERSION}")
        if (
            "pb_callback_t" in texts[name]
            or "PB_ENABLE_MALLOC" in texts[name]
            or NON_STATIC_FIELD.search(texts[name])
        ):
            fail(
                f"{name} has a callback or pointer field; every field must be static (fix the .options upstream)"
            )
    return texts


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "--check", action="store_true", help="exit 1 if generated/ is stale"
    )
    ap.add_argument(
        "--protocol-repo",
        default=os.path.join(FIRMWARE_ROOT, "..", "kynoplan-protocol"),
    )
    ap.add_argument("--ref", default=CONTRACT_REF)
    ap.add_argument(
        "--vendored",
        action="store_true",
        help="check the VENDORED.txt sha256 pins instead of the protocol repo tag",
    )
    args = ap.parse_args()

    if args.vendored:
        check_vendored_pins()
    else:
        check_contract(args.protocol_repo, args.ref)
    check_micro_ecc_pins()
    gen = find_generator()
    with tempfile.TemporaryDirectory() as tmp:
        texts = generate(gen, tmp)
    stale = []
    for name, text in texts.items():
        path = os.path.join(GENERATED_DIR, name)
        try:
            with open(path, encoding="utf-8") as f:
                current = f.read()
        except OSError:
            current = None
        if current != text:
            stale.append(name)
            if not args.check:
                os.makedirs(GENERATED_DIR, exist_ok=True)
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
    if args.check:
        print(
            f"STALE generated/{', '.join(stale)}"
            if stale
            else "OK generated/ matches "
            + ("the VENDORED.txt pins" if args.vendored else CONTRACT_REF)
        )
        return 1 if stale else 0
    print(
        f"wrote generated/{', '.join(stale)}"
        if stale
        else "generated/ already up to date"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
