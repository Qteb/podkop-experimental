#!/usr/bin/env python3
"""Verify the assembled package files before publishing an OpenWrt release."""

import argparse
import json
from pathlib import Path


def expected_names(matrix, version):
    rows = matrix["include"]
    if {row["format"] for row in rows} != {"apk", "ipk"}:
        raise ValueError("the release requires both APK and IPK targets")
    names = {
        f"luci-app-podkop-exp-{version}-r1.apk",
        f"luci-app-podkop-exp-v{version}-r1-all.ipk",
        f"luci-i18n-podkop-exp-ru-{version}.apk",
        f"luci-i18n-podkop-exp-ru-{version}.ipk",
    }
    for row in rows:
        suffix = row["format"]
        arch = row["pkgarch"].replace("_", "-")
        package_version = f"v{version}" if suffix == "ipk" else version
        name = f"podkop-exp-{package_version}-r1-{arch}.{suffix}"
        if name in names:
            raise ValueError(f"duplicate architecture in the release matrix: {name}")
        names.add(name)
    return names


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("version")
    parser.add_argument("matrix", type=Path)
    args = parser.parse_args()
    try:
        expected = expected_names(json.loads(args.matrix.read_text()), args.version)
        actual = {file.name for file in args.directory.iterdir() if file.is_file()}
        if expected != actual:
            missing = ", ".join(sorted(expected - actual)) or "none"
            extra = ", ".join(sorted(actual - expected)) or "none"
            raise ValueError(f"missing packages: {missing}; unexpected files: {extra}")
        for name in sorted(expected):
            with (args.directory / name).open("rb") as package:
                header = package.read(3)
            magic = b"ADB" if name.endswith(".apk") else b"\x1f\x8b\x08"
            if header != magic:
                raise ValueError(f"invalid package header: {name}")
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"{error}\n")
    print(f"Verified {len(expected)} APK and IPK packages")


if __name__ == "__main__":
    main()
