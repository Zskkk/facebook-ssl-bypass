# facebook-ssl-bypass

**English** | [中文](README.md)

Frida script to bypass SSL pinning in Facebook / Meta apps that use the **fizz** TLS stack
(`fizz` + `proxygen` + statically-linked BoringSSL). The script **resolves offsets from
`.dynsym` by symbol name at runtime**, so it keeps working across app updates instead of
breaking whenever Facebook ships a new build.

- **Target:** `com.facebook.katana` (arm64)
- **Tested:** v380 – v571+ (same script, no edits between versions)

## How it's different

Facebook ships a self-built native stack — **fizz + proxygen + static BoringSSL** — so
Java `TrustManager` hooks don't work.

Existing scripts break on updates: they hard-code offsets, or match the verifier by its
**full mangled name** (one signature change and the lookup misses), or patch fragile byte
patterns. This script resolves the verifier by **mangled-name prefix at runtime**, so one
script covers **v380–v571+** with no edits.

## Usage

```bash
frida -U -f com.facebook.katana -l fb_ssl_bypass.js
```

Expected output:

```
[+] libcoldstart.so @ 0x... — 4/4 hooks installed, pinning bypassed.
[bypass] verifyWithMetrics rejected -> pass (pinning defeated; silencing further hits)
```

![captured traffic on v517](docs/fb-ssl-bypass-v517.png)

## How it works

fizz performs the TLS 1.3 handshake; the certificate **chain + pinning verdict** is
delegated to `proxygen::SSLVerification::verifyWithMetrics`. Forcing it (and the underlying
BoringSSL calls) to report success defeats pinning:

| function | symbol (match) | action |
|---|---|---|
| `verifyWithMetrics` | `_ZN8proxygen15SSLVerification17verifyWithMetrics` (prefix) | pre-verify → true, return → 1 **(verdict point)** |
| `X509_verify_cert` | exact | return → 1 (chain trust) |
| `X509_STORE_CTX_get_error` | exact | return → 0 (`X509_V_OK`) |
| `ecVerify` | `_ZN4fizz7openssl6detail8ecVerify` (prefix) | return → 1 (handshake signature, safety net) |

Note: the native libs are packed with **SuperPack** into `assets/lib/libs.spo`, so there is
no `libssl.so`/`libcrypto.so` in the APK's `lib/` dir — everything lives inside
`libcoldstart.so`, which is decompressed and loaded at runtime.

## When it breaks

If a future version renames the symbols, you'll see `4/4` drop or a
`verdict functions not found` message. Re-resolve from the real ELF:

```bash
# SuperPack caches the decompressed ELF on-device
adb shell su -c "cat /data/data/com.facebook.katana/lib-compressed/libcoldstart.so" > libcoldstart.so

# list the verify-related symbols (needs: pip install pyelftools)
python3 resolve_offsets.py libcoldstart.so
```

If `verifyWithMetrics` was renamed, update the `sym` prefix in the `HOOKS` array at the top
of `fb_ssl_bypass.js`. If the whole stack changed, probe-hook
`fizz::client::ClientStateMachine::processConnect` + `__cxa_throw` and read the backtrace to
find the new verdict function.


## Disclaimer

For educational purposes and authorized security research only — use it on apps/accounts you
own or are explicitly permitted to test. 