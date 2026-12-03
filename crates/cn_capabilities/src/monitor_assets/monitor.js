// Generic Frida FLOW + MEMORY monitor for native libraries processing untrusted files.
// "Run a binary, watch entry->exit, document how sizes are computed and memory is handled" —
// not a fuzzer. Point it at any library by editing CONFIG below (or override via script options).
//
// What it does, per run:
//   - hooks the library's decode/parse ENTRY functions: logs args + return (+ optional dims read)
//   - hooks heap alloc + copy primitives (libc AND any library-specific wrappers)
//   - records every allocation [base,size] and FLAGS any memcpy/memmove whose length exceeds its
//     destination allocation  => an overflow you can see with real runtime values
//   - lazy-installs entry hooks on dlopen so it works when the lib is loaded after spawn
//
// Usage: spawn/attach the target under Frida and load this script (see monitor_run.py).
// Override CONFIG from the runner: rpc/exports not needed — just edit CONFIG or pass via
// `script = session.create_script(js.replace('/*CONFIG*/', json))`.
'use strict';

// ----- CONFIG (edit per target; default = libQmageDecoder) -----
var CONFIG = /*CONFIG*/ {
  lib: 'libQmageDecoder.so',
  // entry functions to trace (exported names). dimsAt: optional {arg, w, h} to read an out-struct.
  entries: [
    { name: 'QmageDecParseHeader' },
    { name: 'QmageDecodeFrame' },
    { name: 'QmageDecodeAniFrame' },
    { name: 'QmageDecCreateAniInfo' },
  ],
  // library-specific allocation wrappers: {name, sizeArg}  (libc malloc/calloc/realloc auto-added)
  allocFns: [
    { name: 'QuramQmage_Malloc', sizeArg: 0 },
    { name: 'QuramQmage_Calloc', sizeArg: 0, mulArg: 1 },
    { name: 'QuramQmage_ReAlloc', sizeArg: 1 },
  ],
  // library-specific copy wrappers: {name, dstArg, lenArg}  (libc memcpy/memmove auto-added)
  copyFns: [
    { name: 'QuramQmage_Memcpy', dstArg: 0, lenArg: 2 },
    { name: 'QuramQmage_Memmove', dstArg: 0, lenArg: 2 },
  ],
  nArgs: 6,            // how many args to log for entry funcs
  copyMin: 16,        // ignore copies smaller than this
  bigCopy: 0x10000,   // log non-overflow copies above this (visibility)
};

// ----- machinery (target-agnostic) -----
function exp(mod, name) {
  try {
    if (mod) { var m = Process.findModuleByName(mod); return m ? m.findExportByName(name) : null; }
    if (typeof Module.findGlobalExportByName === 'function') return Module.findGlobalExportByName(name);
    return Module.getExportByName(null, name);
  } catch (e) { return null; }
}
var allocs = [], MAXTRACK = 6000, traceMem = false, logN = 0;
function record(base, size, tag) {
  if (!base || base.isNull() || !size) return;
  allocs.push({ base: base, end: base.add(size), size: size, tag: tag });
  if (allocs.length > MAXTRACK) allocs.shift();
}
function findAlloc(p) {
  for (var i = allocs.length - 1; i >= 0; i--) {
    var a = allocs[i];
    if (p.compare(a.base) >= 0 && p.compare(a.end) < 0) return a;
  }
  return null;
}
function hookAlloc(name, sizeArg, mulArg, modLocal) {
  var f = exp(modLocal ? CONFIG.lib : null, name); if (!f) return;
  Interceptor.attach(f, {
    onEnter: function (a) {
      this.sz = a[sizeArg].toUInt32();
      if (mulArg !== undefined) this.sz = this.sz * a[mulArg].toUInt32();
    },
    onLeave: function (r) {
      if (this.sz) record(r, this.sz, name + '(' + this.sz + ')');
      if (traceMem && this.sz && logN++ < 80) console.log('    ' + name + '(' + this.sz + ') = ' + r);
    }
  });
}
function hookCopy(name, dstArg, lenArg, modLocal) {
  var f = exp(modLocal ? CONFIG.lib : null, name); if (!f) return;
  Interceptor.attach(f, {
    onEnter: function (a) {
      var dst = a[dstArg], n = a[lenArg].toUInt32();
      if (n < CONFIG.copyMin || dst.isNull()) return;
      var da = findAlloc(dst);
      if (da && !da.base.isNull()) {
        var room = da.end.sub(dst).toInt32();
        if (room >= 0 && n > room) {
          console.log('  !!! OVERFLOW ' + name + '(dst=' + dst + ', n=' + n + ') > room ' + room +
                      ' in ' + da.tag + ' base=' + da.base);
          console.log('      ' + Thread.backtrace(this.context, Backtracer.ACCURATE)
            .map(DebugSymbol.fromAddress)
            .filter(function (s) { return s.moduleName && s.moduleName.indexOf(CONFIG.lib.split('.')[0]) >= 0; })
            .slice(0, 8).join('\n      '));
        } else if (traceMem && n >= CONFIG.bigCopy) {
          console.log('    ' + name + '(n=' + n + ') -> ' + da.tag + ' (room ' + room + ') ok');
        }
      } else if (traceMem && n >= 0x100000) {
        console.log('    ' + name + '(dst=' + dst + ', n=' + n + ') [dst not tracked]');
      }
    }
  });
}
function hookEntry(e) {
  var f = exp(CONFIG.lib, e.name);
  if (!f) { console.log('[x] no export ' + e.name); return; }
  Interceptor.attach(f, {
    onEnter: function (a) {
      this.e = e;
      var s = '[>] ' + e.name + '(';
      for (var i = 0; i < CONFIG.nArgs; i++) s += (i ? ' ' : '') + 'a' + i + '=' + a[i];
      console.log(s + ')');
      if (e.dimsAt) this.dm = a[e.dimsAt.arg];
      traceMem = true; logN = 0;
    },
    onLeave: function (r) {
      traceMem = false;
      if (this.e.dimsAt && this.dm && !this.dm.isNull()) {
        try {
          var w = this.dm.add(this.e.dimsAt.w).readU32(), h = this.dm.add(this.e.dimsAt.h).readU32();
          console.log('[<] ' + this.e.name + ' ret=' + r + '  w=' + w + ' h=' + h +
                      ' (w*h*4=' + (w * h * 4) + ')');
          return;
        } catch (x) {}
      }
      console.log('[<] ' + this.e.name + ' ret=' + r);
    }
  });
}
// libc primitives (always)
hookAlloc('malloc', 0); hookAlloc('realloc', 1);
(function () { var f = exp(null, 'calloc'); if (!f) return; Interceptor.attach(f, {
  onEnter: function (a) { this.sz = a[0].toUInt32() * a[1].toUInt32(); },
  onLeave: function (r) { if (this.sz) record(r, this.sz, 'calloc(' + this.sz + ')');
    if (traceMem && this.sz && logN++ < 80) console.log('    calloc(' + this.sz + ') = ' + r); } }); })();
['memcpy', 'memmove', '__memcpy_chk'].forEach(function (n) { hookCopy(n, 0, 2, false); });
// library-specific wrappers
(CONFIG.allocFns || []).forEach(function (a) { hookAlloc(a.name, a.sizeArg, a.mulArg, true); });
(CONFIG.copyFns || []).forEach(function (c) { hookCopy(c.name, c.dstArg, c.lenArg, true); });

var entryHooked = false;
function installEntries() {
  if (entryHooked || !Process.findModuleByName(CONFIG.lib)) return;
  entryHooked = true;
  console.log('[*] ' + CONFIG.lib + ' loaded -> installing entry hooks');
  CONFIG.entries.forEach(hookEntry);
}
installEntries();
['android_dlopen_ext', 'dlopen'].forEach(function (n) {
  var f = exp(null, n); if (f) Interceptor.attach(f, { onLeave: function () { installEntries(); } });
});
console.log('[*] monitor armed on ' + CONFIG.lib);
