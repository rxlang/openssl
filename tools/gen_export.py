#!/usr/bin/env python3
"""根据 spec.json 生成 src/export.x（同时导出原生函数与按目标架构运行期求值的常量）。"""
import json
import os
import sys


def generate(pkg_dir, spec_path):
    with open(spec_path, encoding="utf-8") as f:
        spec = json.load(f)
    name = spec["name"]
    ver = spec.get("version", "0.1.0")
    funcs = spec["functions"]
    consts = spec["consts"]

    lines = [
        "# 本文件由 tools/gen_export.py 自动生成：导出面 = C++ 原生函数 + 架构相关常量",
        "import os",
        "import ffi",
        "",
        "def _load_native_lib():",
        "    bases = [os.getcwd() + '/.x/module/" + name + "/c++/', './.x/module/" + name + "/c++/']",
        "    xh = os.getenv('X_HOME', '')",
        "    if xh != '':",
        "        bases.append(xh + '/module/" + name + "/c++/')",
        "    h = os.getenv('HOME', '')",
        "    if h != '':",
        "        bases.append(h + '/.x/module/" + name + "/c++/')",
        "    archs = ['x86_64', 'aarch64-bionic', 'armv7-bionic', 'aarch64', 'armv7', 'x86']",
        "    for b in bases:",
        "        for a in archs:",
        "            p = b + a + '/" + name + ".so'",
        "            if os.isfile(p):",
        "                return ffi.load(p)",
        "    return ffi.load('" + name + ".so')",
        "",
        "_c = _load_native_lib()",
        f"VERSION = {json.dumps(ver)}",
    ]
    for fn in funcs:
        lines.append(f"{fn} = _c.{fn}")
    if "get_const" not in funcs:
        lines.append("get_const = _c.get_const")
    for c in consts:
        lines.append(f'{c} = _c.get_const("{c}")')
    lines.append("")
    out_path = os.path.join(pkg_dir, "src", "export.x")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"generated {out_path} ({len(funcs)} functions, {len(consts)} consts)")


if __name__ == "__main__":
    generate(sys.argv[1], sys.argv[2])
