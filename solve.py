#!/usr/bin/env python3
"""solve.py — Ticket #006, patch-that-wasnt.

End-to-end solution against the artifact folder (default ./artifacts, or the
live handout server with --remote http://localhost:8083):
  1. diff php.ini vs its .bak → discover auto_prepend_file persistence
  2. confirm the dropper is timestomped (stat-dump: mtime 2024 vs ctime 2026)
  3. pull the C2 domain out of the dropper's XOR blob
  4. collect the three TXT chunks from capture.pcap → base64 → flag
  5. prove the honeypot decoy (opt/triage/flag.txt) is NOT the flag
"""
import argparse
import base64
import io
import re
import struct
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

XOR_KEY = b"N1ghtF4ll"


def load_artifacts(base: Path):
    tar_p = base / "host-fs-slice.tar"
    if tar_p.exists():
        return tar_p, base / "stat-dump.txt", base / "capture.pcap"
    return None, None, None


def fetch_remote(base_url: str, workdir: Path):
    import urllib.request
    workdir.mkdir(exist_ok=True)
    for name in ("host-fs-slice.tar", "stat-dump.txt", "capture.pcap"):
        urllib.request.urlretrieve(f"{base_url}/artifacts/{name}", workdir / name)
        print(f"[+] fetched {name}")


def step1_persistence(tar_path: Path) -> str:
    with tarfile.open(tar_path) as tf:
        ini = tf.extractfile("etc/php/8.3/fpm/php.ini").read().decode()
        bak = tf.extractfile("etc/php/8.3/fpm/php.ini.bak-20261011").read().decode()
    patch_lines = [l for l in ini.splitlines() if l not in bak.splitlines()]
    prepend = [l for l in patch_lines if "auto_prepend_file" in l]
    assert prepend, "no auto_prepend_file diff found"
    print(f"[+] php.ini diff introduced: {prepend[0].strip()}")
    return prepend[0].split("=", 1)[1].strip()


def step2_timestomp(tar_path: Path, stat_path: Path, dropper: str):
    member_path = dropper.strip().lstrip("/")
    with tarfile.open(tar_path) as tf:
        tf.getmember(member_path)
    stat = stat_path.read_text()
    line = [l for l in stat.splitlines()
            if l.startswith(dropper.strip().lstrip("/"))][0]
    fields = [f.strip() for f in line.split("|")]
    mtime, ctime = fields[4], fields[5]
    assert mtime[:4] in ("2024", "2025") and mtime[:4] != ctime[:4], "stomp missing"
    print(f"[+] timestomp confirmed: mtime={mtime} but ctime={ctime}")


def step3_c2(tar_path: Path, dropper: str) -> str:
    with tarfile.open(tar_path) as tf:
        src = tf.extractfile(dropper.strip().lstrip("/")).read().decode()
    hexblob = re.search(r"\$__b = '([0-9a-f]+)'", src).group(1)
    raw = bytes.fromhex(hexblob)
    dec = bytes(b ^ XOR_KEY[i % len(XOR_KEY)] for i, b in enumerate(raw)).decode()
    dom = re.search(r"\$__d = '([^']+)'", dec).group(1)
    sub = re.search(r"\$__q = '([^']*)' \. \$__d", dec).group(1)
    print(f"[+] decoded beacon target: {sub}{dom}")
    return f"{sub}{dom}"


def step4_beacon(pcap_path: Path, beacon_name: str) -> str:
    data = pcap_path.read_bytes()
    off = 24  # pcap global header
    txts = []
    while off < len(data):
        ts_sec, ts_usec, incl, _orig = struct.unpack_from("<IIII", data, off)
        off += 16
        frame = data[off:off + incl]
        off += incl
        iph = 14  # ethernet
        ihl = (frame[iph] & 0xf) * 4
        udpo = iph + ihl
        dport = struct.unpack_from("!H", frame, udpo + 2)[0]
        if dport != 53:
            continue
        dnso = udpo + 8
        ancount = struct.unpack_from("!H", frame, dnso + 6)[0]
        if not ancount:
            continue
        # skip question
        p = dnso + 12
        while frame[p]:
            p += frame[p] + 1
        p += 5
        # answer (single record, name pointer c00c); require TXT (16)
        p += 2
        rtype = struct.unpack_from("!H", frame, p)[0]
        rdlen = struct.unpack_from("!H", frame, p + 8)[0]
        rdata = frame[p + 10:p + 10 + rdlen]
        if rtype != 16:
            continue
        # TXT run(s)
        p2 = 0
        while p2 < rdlen:
            n = rdata[p2]
            txts.append(rdata[p2 + 1:p2 + 1 + n])
            p2 += 1 + n
    txts = [t for t in txts if t]
    flag = base64.b64decode(b"".join(txts)).decode()
    print(f"[+] {len(txts)} TXT chunk(s) from {beacon_name} -> {flag}")
    return flag


def step5_honeypot(tar_path: Path) -> str:
    with tarfile.open(tar_path) as tf:
        decoy = tf.extractfile("opt/triage/flag.txt").read().decode().strip()
    assert "{decoy" in decoy, "honeypot flag not found"
    print(f"[!] honeypot tripped (correctly ignored): {decoy}")
    return decoy


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--remote", metavar="BASEURL",
                    help="fetch artifacts from the handout server first")
    ap.add_argument("--zip", metavar="BUNDLE",
                    help="path to a generated Option B .zip bundle")
    ap.add_argument("--artifacts", default=str(Path(__file__).parent / "artifacts"))
    args = ap.parse_args()

    tmp_ctx = None
    try:
        if args.zip:
            tmp_ctx = tempfile.TemporaryDirectory()
            base = Path(tmp_ctx.name)
            with zipfile.ZipFile(args.zip, "r") as zf:
                zf.extractall(base)
        else:
            base = Path(args.artifacts)
            if args.remote:
                fetch_remote(args.remote.rstrip("/"), base)

        tar_p, stat_p, pcap_p = load_artifacts(base)
        assert tar_p and stat_p and pcap_p, "artifacts missing"
        dropper = step1_persistence(tar_p)
        step2_timestomp(tar_p, stat_p, dropper)
        beacon = step3_c2(tar_p, dropper)
        flag = step4_beacon(pcap_p, beacon)
        decoy = step5_honeypot(tar_p)
        assert re.fullmatch(r"[A-Za-z0-9_-]+\{[^}]+\}", flag) and flag != decoy, (
            f"unexpected flag format: {flag!r}"
        )
        print(f"\n[+] FLAG: {flag}")
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


if __name__ == "__main__":
    main()
