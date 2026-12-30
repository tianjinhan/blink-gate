/* blink-gate built-in proof of work. Pure JS SHA-256 so it runs on plain HTTP too. */
(function (global) {
  "use strict";

  var K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  // sha256FirstWord hashes an ASCII string (< 56 bytes, or padded into two blocks)
  // and returns the first 32-bit word of the digest plus its byte count check.
  // Ticket strings are ~160 chars, so implement full single/multi-block hashing
  // on a reusable byte buffer instead of assuming one block.
  var msgBuf = new Uint8Array(512);
  var w = new Uint32Array(64);

  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

  function sha256Bytes(bytes, len) {
    var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a,
        h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    var total = len + 9;
    var padded = ((total + 63) >> 6) << 6;
    for (var i = 0; i < padded; i++) msgBuf[i] = 0;
    for (i = 0; i < len; i++) msgBuf[i] = bytes[i];
    msgBuf[len] = 0x80;
    var bitLen = len * 8;
    msgBuf[padded - 4] = (bitLen >>> 24) & 0xff;
    msgBuf[padded - 3] = (bitLen >>> 16) & 0xff;
    msgBuf[padded - 2] = (bitLen >>> 8) & 0xff;
    msgBuf[padded - 1] = bitLen & 0xff;

    for (var off = 0; off < padded; off += 64) {
      var j;
      for (j = 0; j < 16; j++) {
        var o = off + j * 4;
        w[j] = (msgBuf[o] << 24) | (msgBuf[o + 1] << 16) | (msgBuf[o + 2] << 8) | msgBuf[o + 3];
      }
      for (j = 16; j < 64; j++) {
        var s0 = rotr(w[j - 15], 7) ^ rotr(w[j - 15], 18) ^ (w[j - 15] >>> 3);
        var s1 = rotr(w[j - 2], 17) ^ rotr(w[j - 2], 19) ^ (w[j - 2] >>> 10);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
      }
      var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (j = 0; j < 64; j++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var t1 = (h + S1 + ch + K[j] + w[j]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }
    return [h0, h1, h2, h3, h4, h5, h6, h7];
  }

  function toBytes(str) {
    var out = [], i, c;
    for (i = 0; i < str.length; i++) {
      c = str.charCodeAt(i);
      if (c < 0x80) {
        out.push(c);
      } else if (c < 0x800) {
        out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
        var c2 = str.charCodeAt(++i);
        c = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
        out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
      } else {
        out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
      }
    }
    return new Uint8Array(out);
  }

  function sha256Hex(str) {
    var bytes = toBytes(str), i;
    var h = sha256Bytes(bytes, bytes.length);
    var out = "";
    for (i = 0; i < 8; i++) out += ("00000000" + h[i].toString(16)).slice(-8);
    return out;
  }

  // Count leading zero bits from the 8 big-endian digest words.
  function zeroBits(h) {
    var bits = 0;
    for (var i = 0; i < 8; i++) {
      var word = h[i];
      if (word === 0) { bits += 32; continue; }
      bits += Math.clz32(word);
      break;
    }
    return bits;
  }

  // solve yields periodically so the page never freezes.
  // opts: {ticket, bits, onProgress(ratio), onDone(nonce)}
  function solve(opts, hooks) {
    var prefix = opts.ticket + ":";
    var prefixBytes = new Uint8Array(prefix.length);
    for (var i = 0; i < prefix.length; i++) prefixBytes[i] = prefix.charCodeAt(i);
    var pLen = prefix.length;
    var buf = new Uint8Array(pLen + 22);
    buf.set(prefixBytes, 0);

    var nonce = 0, bestBits = -1;
    var target = opts.bits;

    function step() {
      var batchEnd = nonce + 4000;
      var found = "";
      for (; nonce < batchEnd; nonce++) {
        var nstr = String(nonce);
        for (var k = 0; k < nstr.length; k++) buf[pLen + k] = nstr.charCodeAt(k);
        var digest = sha256Bytes(buf, pLen + nstr.length);
        var zb = zeroBits(digest);
        if (zb > bestBits) bestBits = zb;
        if (zb >= target) {
          found = nstr;
          break;
        }
      }
      if (found !== "") {
        if (hooks && hooks.onDone) hooks.onDone(found);
        return;
      }
      if (hooks && hooks.onProgress) {
        // Expected tries is 2^target; report how far along the average we are.
        var expected = Math.pow(2, target);
        var ratio = Math.min(0.97, nonce / (expected * 1.4));
        hooks.onProgress(ratio, nonce, bestBits);
      }
      global.setTimeout(step, 0);
    }
    step();
  }

  global.BlinkPoW = {
    sha256Hex: sha256Hex,
    leadingZeroBitsOfHex: function (hexStr) {
      var n = 0;
      for (var i = 0; i < hexStr.length; i++) {
        var v = parseInt(hexStr[i], 16);
        if (v === 0) { n += 4; continue; }
        if (v < 2) return n + 3;
        if (v < 4) return n + 2;
        if (v < 8) return n + 1;
        return n;
      }
      return n;
    },
    leadingZeroBitsOfWords: zeroBits,
    solve: solve
  };
})(typeof window !== "undefined" ? window : globalThis);
