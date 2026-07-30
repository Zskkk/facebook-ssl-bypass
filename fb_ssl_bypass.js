/*
 * https://github.com/Zskkk/facebook-ssl-bypass
 * fb_ssl_bypass.js — SSL pinning bypass for Facebook/Meta apps (fizz TLS stack)
 *
 * Meta apps use a self-built stack: fizz (TLS 1.3) + proxygen + statically-linked
 * BoringSSL — not OkHttp/Cronet/system TrustManager. The cert chain + pinning verdict
 * is made by proxygen::SSLVerification::verifyWithMetrics; forcing it (and the
 * underlying BoringSSL calls) to report success defeats pinning.
 *
 * Self-resolving: resolves offsets from .dynsym by symbol NAME at runtime instead of
 * hardcoding addresses, so it keeps working across app updates (verified v380–v571+).
 *
 * Usage:  frida -U -f com.facebook.katana -l fb_ssl_bypass.js
 */

'use strict';

var TARGET_MODULE = 'libcoldstart.so';

// match: 'exact' = full symbol name; 'prefix' = mangled-name prefix (survives signature
// changes across versions, which is why plain getExportByName scripts break on updates).
var HOOKS = [
  // proxygen::SSLVerification::verifyWithMetrics(bool, x509_store_ctx_st*, string const&, ...)
  { key: 'verifyWithMetrics',        match: 'prefix', sym: '_ZN8proxygen15SSLVerification17verifyWithMetrics' },
  { key: 'X509_verify_cert',         match: 'exact',  sym: 'X509_verify_cert' },
  { key: 'X509_STORE_CTX_get_error', match: 'exact',  sym: 'X509_STORE_CTX_get_error' },
  // fizz::openssl::detail::ecVerify(...) — handshake signature check (safety net)
  { key: 'ecVerify',                 match: 'prefix', sym: '_ZN4fizz7openssl6detail8ecVerify' },
];

// ── ELF .dynsym parser (pure JS; dynsym/dynstr live in a PT_LOAD segment) ──────────
function resolveSymbols(mod) {
  var base = mod.base;
  var e_phoff = base.add(0x20).readU64();
  var e_phentsize = base.add(0x36).readU16();
  var e_phnum = base.add(0x38).readU16();

  var dynVA = null, dynSz = 0;
  for (var i = 0; i < e_phnum; i++) {
    var ph = base.add(e_phoff.add(i * e_phentsize));
    if (ph.readU32() === 2) { // PT_DYNAMIC
      dynVA = ph.add(0x10).readU64();
      dynSz = ph.add(0x28).readU64().toNumber();
      break;
    }
  }
  if (!dynVA) throw new Error('PT_DYNAMIC not found');

  var dyn = base.add(dynVA);
  var symtab = null, strtab = null, syment = 24, gnuhash = null, hash = null;
  var count = dynSz / 16;
  for (var j = 0; j < count; j++) {
    var tag = dyn.add(j * 16).readU64().toNumber();
    var val = dyn.add(j * 16 + 8).readU64();
    if (tag === 0) break;                                  // DT_NULL
    else if (tag === 6) symtab = base.add(val);            // DT_SYMTAB
    else if (tag === 5) strtab = base.add(val);            // DT_STRTAB
    else if (tag === 11) syment = val.toNumber();          // DT_SYMENT
    else if (tag === 4) hash = base.add(val);              // DT_HASH
    else if (tag === 0x6ffffef5) gnuhash = base.add(val);  // DT_GNU_HASH
  }
  if (!symtab || !strtab) throw new Error('DT_SYMTAB/DT_STRTAB not found');

  // symbol count: DT_HASH.nchain is exact; else derive from GNU_HASH
  var nsyms = 0;
  if (hash) nsyms = hash.add(4).readU32();
  else if (gnuhash) nsyms = gnuHashCount(gnuhash);
  if (!nsyms || nsyms > 200000) nsyms = 60000; // safety cap

  return { symtab: symtab, strtab: strtab, syment: syment, nsyms: nsyms, base: base };
}

function gnuHashCount(gnuhash) {
  var nbuckets = gnuhash.readU32();
  var symoffset = gnuhash.add(4).readU32();
  var bloom_size = gnuhash.add(8).readU32();
  var bucketsBase = gnuhash.add(16 + bloom_size * 8);
  var maxbucket = 0;
  for (var i = 0; i < nbuckets; i++) {
    var b = bucketsBase.add(i * 4).readU32();
    if (b > maxbucket) maxbucket = b;
  }
  if (maxbucket < symoffset) return symoffset;
  var chainBase = bucketsBase.add(nbuckets * 4);
  var idx = maxbucket;
  for (;;) {
    var h = chainBase.add((idx - symoffset) * 4).readU32();
    idx++;
    if (h & 1) break;
    if (idx > 200000) break;
  }
  return idx;
}

function findOffsets(info, hooks) {
  var out = {};
  for (var i = 0; i < info.nsyms; i++) {
    var sym = info.symtab.add(i * info.syment);
    var st_name = sym.readU32();
    if (st_name === 0) continue;
    if ((sym.add(4).readU8() & 0xf) !== 2) continue; // STT_FUNC only
    var st_value = sym.add(8).readU64();
    if (st_value.toNumber() === 0) continue;
    var name;
    try { name = info.strtab.add(st_name).readCString(); } catch (e) { continue; }
    if (!name) continue;
    for (var h = 0; h < hooks.length; h++) {
      var hk = hooks[h];
      if (out[hk.key]) continue;
      var hit = (hk.match === 'exact') ? (name === hk.sym) : (name.indexOf(hk.sym) === 0);
      if (hit) out[hk.key] = st_value;
    }
  }
  return out;
}

// print the first interception only, then stay silent
var bypassed = false;

// libc++ (__ndk1) std::string reader, SSO-aware
function readStdString(p) {
  try {
    var first = p.readU8();
    if (first & 1) {
      var size = p.add(Process.pointerSize).readU64().toNumber();
      return p.add(2 * Process.pointerSize).readPointer().readUtf8String(size);
    }
    return p.add(1).readUtf8String(first >> 1);
  } catch (e) { return null; }
}

function installHooks(mod, offs) {
  var base = mod.base;

  if (offs.verifyWithMetrics) {
    Interceptor.attach(base.add(offs.verifyWithMetrics), {
      onEnter: function (args) {
        this.host = readStdString(args[2]);
        if (args[0].toInt32() === 0) args[0] = ptr(1); // pre-verify result -> true
      },
      onLeave: function (ret) {
        if (ret.toInt32() !== 1) {
          if (!bypassed) {
            bypassed = true;
            console.log('[bypass] verifyWithMetrics rejected -> pass (pinning defeated; silencing further hits)');
          }
          ret.replace(1);
        }
      }
    });
  }
  if (offs.X509_verify_cert) {
    Interceptor.attach(base.add(offs.X509_verify_cert), {
      onLeave: function (ret) { if (ret.toInt32() !== 1) ret.replace(1); }
    });
  }
  if (offs.X509_STORE_CTX_get_error) {
    Interceptor.attach(base.add(offs.X509_STORE_CTX_get_error), {
      onLeave: function (ret) { if (ret.toInt32() !== 0) ret.replace(0); }
    });
  }
  if (offs.ecVerify) {
    Interceptor.attach(base.add(offs.ecVerify), {
      onLeave: function (ret) { if (ret.toInt32() !== 1) ret.replace(1); }
    });
  }
}

function tryInstall() {
  var mod = Process.findModuleByName(TARGET_MODULE);
  if (!mod) return false;

  var offs;
  try {
    offs = findOffsets(resolveSymbols(mod), HOOKS);
  } catch (e) {
    console.log('[!] symbol resolution failed: ' + e.message);
    return true;
  }

  if (!offs.verifyWithMetrics && !offs.X509_verify_cert) {
    console.log('[!] verdict functions not found — Meta may have renamed symbols or changed the stack.');
    return true;
  }

  installHooks(mod, offs);
  var found = HOOKS.filter(function (h) { return offs[h.key]; }).length;
  console.log('[+] ' + TARGET_MODULE + ' @ ' + mod.base + ' — ' + found + '/' + HOOKS.length + ' hooks installed, pinning bypassed.');
  return true;
}

// libcoldstart loads lazily; poll until present
var tries = 0;
var timer = setInterval(function () {
  if (tryInstall() || ++tries > 60) clearInterval(timer);
}, 500);
