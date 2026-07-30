#!/usr/bin/env python3
"""
resolve_offsets.py — 从原始 libcoldstart.so 解析证书校验相关符号的偏移。
用于 fb_ssl_bypass.js 版本失效时,确认符号是否改名 / 拿新偏移。

用法:
    python3 resolve_offsets.py libcoldstart_orig.so
依赖:
    pip install pyelftools
拿原始 so:
    adb shell su -c "cat /data/data/com.facebook.katana/lib-compressed/libcoldstart.so" > libcoldstart_orig.so
"""
import sys
import subprocess

try:
    from elftools.elf.elffile import ELFFile
except ImportError:
    sys.exit("need pyelftools:  pip install pyelftools")


# 脚本 HOOKS 里用到的符号(prefix 匹配),外加定位失败点用的探针符号
INTEREST = [
    ("verifyWithMetrics [CORE]", "_ZN8proxygen15SSLVerification17verifyWithMetrics"),
    ("X509_verify_cert",         "X509_verify_cert"),
    ("X509_STORE_CTX_get_error", "X509_STORE_CTX_get_error"),
    ("ecVerify",                 "_ZN4fizz7openssl6detail8ecVerify"),
    ("processConnect [probe]",   "_ZN4fizz6client18ClientStateMachine14processConnect"),
    ("verifySSLCertificate",     "_ZN8proxygen15SSLVerification24SSLVerificationCallbacks20verifySSLCertificate"),
]

# 额外:模糊列出所有含这些关键词的 verify 函数,便于发现改名
KEYWORDS = ["CertificateVerifier", "verifyWithMetrics", "verifySSLCertificate",
            "verifyCertificate", "ChainVerification"]


def demangle(name):
    try:
        r = subprocess.run(["c++filt", name], capture_output=True, text=True, timeout=5)
        return r.stdout.strip()
    except Exception:
        return name


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    path = sys.argv[1]
    e = ELFFile(open(path, "rb"))
    sym = e.get_section_by_name(".symtab") or e.get_section_by_name(".dynsym")
    if sym is None:
        sys.exit("no symbol table found")
    print(f"[*] using {sym.name}, {sym.num_symbols()} symbols\n")

    # 建索引:name -> value(仅 FUNC、value!=0)
    funcs = []
    for s in sym.iter_symbols():
        n = s.name
        if not n or s["st_info"]["type"] != "STT_FUNC" or s["st_value"] == 0:
            continue
        funcs.append((n, s["st_value"]))

    print("=== target symbols (used by fb_ssl_bypass.js) ===")
    for label, needle in INTEREST:
        hit = None
        for n, v in funcs:
            if n == needle or n.startswith(needle):
                hit = (n, v)
                break
        if hit:
            print(f"  [ok ] {label:28} +0x{hit[1]:x}")
        else:
            print(f"  [MISS] {label:28} (symbol not found — 可能改名)")

    print("\n=== fuzzy: all verify-related FUNC (spot renames) ===")
    seen = set()
    for n, v in sorted(funcs, key=lambda x: x[1]):
        if any(k in n for k in KEYWORDS) and n not in seen:
            seen.add(n)
            print(f"  +0x{v:x}  {demangle(n)[:110]}")


if __name__ == "__main__":
    main()
