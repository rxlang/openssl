#!/usr/bin/env python3
"""扫描 .c++/<name>.cpp 的 kEntries 与 add("CONST",...) 自动生成 export.x。"""
import json
import os
import re
import subprocess
import sys

TOOLS = os.path.dirname(os.path.abspath(__file__))

pkg_dir = sys.argv[1]
extra_const_file = sys.argv[2] if len(sys.argv) > 2 else None
name = json.load(open(os.path.join(pkg_dir, "x.mod.json"), encoding="utf-8"))["name"]
ver = json.load(open(os.path.join(pkg_dir, "x.mod.json"), encoding="utf-8"))["version"]
src = open(os.path.join(pkg_dir, ".c++", name + ".cpp"), encoding="utf-8").read()

# 注册表内 {"fn_name", fn_xxx}
funcs = []
for m in re.finditer(r'\{\s*"([a-zA-Z0-9_]+)"\s*,\s*(?:[a-zA-Z0-9_]+::)*fn_[a-zA-Z0-9_]+\s*\}', src):
    fn = m.group(1)
    if fn not in funcs:
        funcs.append(fn)

# 常量同时扫描 .cpp 与同级 .hpp（socket 等拆分多头的库会把 get_const 表放在头文件里）
all_src = src
cxx_dir = os.path.join(pkg_dir, ".c++")
for fn_file in sorted(os.listdir(cxx_dir)):
    if fn_file.endswith(".hpp"):
        with open(os.path.join(cxx_dir, fn_file), encoding="utf-8") as hf:
            all_src += "\n" + hf.read()

consts = []
for m in re.finditer(r'add\(\s*"([A-Z0-9_]+)"\s*,', all_src):
    c = m.group(1)
    if c not in consts:
        consts.append(c)
for m in re.finditer(r'\{\s*"([A-Z][A-Z0-9_]{2,})"\s*,', all_src):
    c = m.group(1)
    if c not in consts and c != "DNS" and c != "URI":
        consts.append(c)
if extra_const_file and os.path.isfile(extra_const_file):
    for c in json.load(open(extra_const_file, encoding="utf-8")):
        if c not in consts:
            consts.append(c)

spec = {"name": name, "version": ver, "functions": funcs, "consts": consts}
spec_path = os.path.join(pkg_dir, "exports.json")
json.dump(spec, open(spec_path, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
subprocess.run([sys.executable, os.path.join(TOOLS, "gen_export.py"), pkg_dir, spec_path], check=True)
