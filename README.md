# facebook-ssl-bypass

**中文** | [English](README.en.md)

用于绕过 Facebook / Meta 系 app SSL pinning 的 Frida 脚本,针对其 **fizz** TLS 网络栈
(`fizz` + `proxygen` + 静态链接的 BoringSSL)。脚本在**运行时从 `.dynsym` 按符号名解析偏移**,
因此 Facebook 每次发新版都无需改脚本,持续可用。

- **目标:** `com.facebook.katana`(arm64)
- **已测版本:** v380 – v571+(同一份脚本,版本之间零改动)

## 特点

Facebook 不用 OkHttp、Cronet,也不用系统 `TrustManager`,而是自研 native 网络栈
——**fizz(TLS 1.3)+ proxygen + 静态链接 BoringSSL**——所以 Java 层 hook `TrustManager` 完全无效。

现有脚本在版本更新后容易失效,原因不外乎:硬编码偏移(每个版本都变)、用**完整 mangled 符号名**
查找校验函数(签名一变查找就 miss)、或打死的字节码 pattern(重新编译就废)。本脚本改用
**运行时按 mangled 名前缀匹配**来定位校验函数,所以一份脚本覆盖 **v380–v571+**,无需任何改动。

## 使用

```bash
frida -U -f com.facebook.katana -l fb_ssl_bypass.js
```

预期输出:

```
[+] libcoldstart.so @ 0x... — 4/4 hooks installed, pinning bypassed.
[bypass] verifyWithMetrics rejected -> pass (pinning defeated; silencing further hits)
```

随后在 app 里触发一次新的 TLS 握手(打开 Marketplace、下拉刷新,或开关一次 WiFi),流量就会出现在代理里。
`[bypass]` 那行只在第一次拦截时打印一次,之后保持静默,避免刷屏。

![v517 抓包成功](docs/fb-ssl-bypass-v517.png)

## 工作原理

fizz 负责 TLS 1.3 握手;证书**链校验 + pinning 裁决**交给
`proxygen::SSLVerification::verifyWithMetrics`。让它(及底层 BoringSSL 调用)返回成功即可绕过 pinning:

| 函数 | 符号(匹配方式) | 动作 |
|---|---|---|
| `verifyWithMetrics` | `_ZN8proxygen15SSLVerification17verifyWithMetrics`(前缀) | 预校验结果 → true,返回值 → 1 **(判决点)** |
| `X509_verify_cert` | 精确 | 返回 → 1(链信任) |
| `X509_STORE_CTX_get_error` | 精确 | 返回 → 0(`X509_V_OK`) |
| `ecVerify` | `_ZN4fizz7openssl6detail8ecVerify`(前缀) | 返回 → 1(握手签名验签,保险) |

注意:native 库被 **SuperPack** 打包进 `assets/lib/libs.spo`,所以 APK 的 `lib/` 目录里没有
`libssl.so`/`libcrypto.so`——所有逻辑都在 `libcoldstart.so` 里,该库在运行时才解压加载。

## 失效了怎么办

如果未来某个版本改了符号名,你会看到命中数从 `4/4` 下降,或出现
`verdict functions not found` 提示。从原始 ELF 重新解析:

```bash
# SuperPack 会把解压后的 ELF 缓存在设备上
adb shell su -c "cat /data/data/com.facebook.katana/lib-compressed/libcoldstart.so" > libcoldstart.so

# 列出证书校验相关符号(需要:pip install pyelftools)
python3 resolve_offsets.py libcoldstart.so
```

如果 `verifyWithMetrics` 被改名,把 `fb_ssl_bypass.js` 顶部 `HOOKS` 数组里的 `sym` 前缀改成新名即可。
如果整个网络栈大改,可探针 hook `fizz::client::ClientStateMachine::processConnect` + `__cxa_throw`,
读调用栈找到新的判决函数。

## 免责声明

仅用于教育目的与授权范围内的安全研究——只能用于你拥有或已获明确许可测试的 app / 账号。
