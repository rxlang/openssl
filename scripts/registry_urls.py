#!/usr/bin/env python3
"""为 xen publish --urls-json 生成各平台分发条目（校验本地文件存在、计算 sha256 与大小）。
用法: python3 scripts/registry_urls.py <dist_dir> <release_base_url> [arch1 arch2 ...]
release_base_url 例: https://github.com/rxlang/fiso/releases/download/v0.1.0
输出: JSON 数组到 stdout（每项 platform/url/sha256/size）。
"""
import hashlib
import json
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PKG_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, ".."))
name = json.load(open(os.path.join(PKG_DIR, "x.mod.json"), encoding="utf-8"))["name"]
ver = json.load(open(os.path.join(PKG_DIR, "x.mod.json"), encoding="utf-8"))["version"]

dist_dir = sys.argv[1]
base_url = sys.argv[2].rstrip("/")
arches = sys.argv[3:] or ["x86_64", "aarch64", "armv7", "x86", "aarch64-bionic", "armv7-bionic"]

items = []
for arch in arches:
    fn = f"{name}-{ver}-{arch}.xe"
    path = os.path.join(dist_dir, fn)
    if not os.path.isfile(path):
        raise SystemExit(f"缺少平台包文件: {path}")
    data = open(path, "rb").read()
    items.append({
        "platform": arch,
        "url": f"{base_url}/{fn}",
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
    })
print(json.dumps(items))
