// Draws a QR code, for a phone's camera (ISO/IEC 18004). Only what this needs:
// text as bytes, error correction M, and versions 1 to 10, which hold 213 bytes.
import { el } from "./dom.js";

/** For each version: the check bytes of a block, and the blocks. */
const CHECKS = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26];
const BLOCKS = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5];
const QUIET = 4;

/** Bytes of a version, for text and checks together. */
function capacity(version) {
  let bits = (16 * version + 128) * version + 64;
  if (version >= 2) {
    const marks = Math.floor(version / 7) + 2;
    bits -= (25 * marks - 10) * marks - 55;
    if (version >= 7) bits -= 36;
  }
  return Math.floor(bits / 8);
}

/** Multiplies in the field of 256 elements that the checks use. */
function times(a, b) {
  let out = 0;
  for (let i = 7; i >= 0; i--) {
    out = (out << 1) ^ ((out >> 7) * 0x11d);
    out ^= ((b >> i) & 1) * a;
  }
  return out;
}

function divisor(degree) {
  const out = new Array(degree).fill(0);
  out[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < degree; j++) out[j] = times(out[j], root) ^ (out[j + 1] ?? 0);
    root = times(root, 2);
  }
  return out;
}

function checks(data, by) {
  const out = by.map(() => 0);
  for (const byte of data) {
    const factor = byte ^ out.shift();
    out.push(0);
    by.forEach((d, i) => (out[i] ^= times(d, factor)));
  }
  return out;
}

/** The bytes in the order in which they are drawn: the first of each block, then the second, … */
function codewords(text, version) {
  const [each, blocks, all] = [CHECKS[version - 1], BLOCKS[version - 1], capacity(version)];
  const room = all - each * blocks;
  const long = version > 9;
  if (text.length + (long ? 3 : 2) > room) return null;
  const bits = [];
  const put = (value, count) => {
    for (let i = count - 1; i >= 0; i--) bits.push((value >> i) & 1);
  };
  put(4, 4);
  put(text.length, long ? 16 : 8);
  text.forEach((b) => put(b, 8));
  put(0, 4);
  const data = [];
  for (let i = 0; i < bits.length; i += 8) data.push(bits.slice(i, i + 8).reduce((a, b) => (a << 1) | b, 0));
  for (let fill = 0xec; data.length < room; fill ^= 0xec ^ 0x11) data.push(fill);

  const by = divisor(each);
  const short = Math.floor(room / blocks);
  const parts = [];
  for (let i = 0, at = 0; i < blocks; i++) {
    const size = short + (i >= blocks - (room % blocks) ? 1 : 0);
    parts.push(data.slice(at, at + size));
    at += size;
  }
  const out = [];
  for (let i = 0; i <= short; i++) parts.forEach((p) => i < p.length && out.push(p[i]));
  const ends = parts.map((p) => checks(p, by));
  for (let i = 0; i < each; i++) ends.forEach((e) => out.push(e[i]));
  return out;
}

/** Rows of true for dark, or null if the text is too long. */
export function matrix(text) {
  const bytes = [...new TextEncoder().encode(text)];
  let version = 1;
  let words = null;
  while (version <= 10 && !(words = codewords(bytes, version))) version++;
  if (!words) return null;

  const size = version * 4 + 17;
  const dark = Array.from({ length: size }, () => new Array(size).fill(false));
  const fixed = Array.from({ length: size }, () => new Array(size).fill(false));
  const set = (x, y, on) => {
    if (x < 0 || y < 0 || x >= size || y >= size) return;
    dark[y][x] = Boolean(on);
    fixed[y][x] = true;
  };
  for (let i = 0; i < size; i++) {
    set(6, i, i % 2 === 0);
    set(i, 6, i % 2 === 0);
  }
  // The small squares, which are not where the large ones go.
  const marks = version === 1 ? 0 : Math.floor(version / 7) + 2;
  const step = Math.floor((version * 8 + marks * 3 + 5) / (marks * 4 - 4)) * 2;
  const places = Array.from({ length: marks }, (_, i) => (i === 0 ? 6 : size - 7 - (marks - 1 - i) * step));
  for (const [i, x] of places.entries()) {
    for (const [j, y] of places.entries()) {
      if ((i === 0 && j === 0) || (i === 0 && j === marks - 1) || (i === marks - 1 && j === 0)) continue;
      for (let dx = -2; dx <= 2; dx++) for (let dy = -2; dy <= 2; dy++) set(x + dx, y + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
    }
  }
  // The large squares in three corners.
  for (const [x, y] of [[3, 3], [size - 4, 3], [3, size - 4]]) {
    for (let dx = -4; dx <= 4; dx++) {
      for (let dy = -4; dy <= 4; dy++) {
        const ring = Math.max(Math.abs(dx), Math.abs(dy));
        set(x + dx, y + dy, ring !== 2 && ring !== 4);
      }
    }
  }
  // Says “error correction M, mask 0”: always the same 15 bits.
  const format = (i) => (0x5412 >> i) & 1;
  for (let i = 0; i < 6; i++) set(8, i, format(i));
  set(8, 7, format(6));
  set(8, 8, format(7));
  set(7, 8, format(8));
  for (let i = 9; i < 15; i++) set(14 - i, 8, format(i));
  for (let i = 0; i < 8; i++) set(size - 1 - i, 8, format(i));
  for (let i = 8; i < 15; i++) set(8, size - 15 + i, format(i));
  set(8, size - 8, true);
  if (version >= 7) {
    let rest = version;
    for (let i = 0; i < 12; i++) rest = (rest << 1) ^ ((rest >> 11) * 0x1f25);
    const bits = (version << 12) | rest;
    for (let i = 0; i < 18; i++) {
      const [a, b] = [size - 11 + (i % 3), Math.floor(i / 3)];
      set(a, b, (bits >> i) & 1);
      set(b, a, (bits >> i) & 1);
    }
  }

  let at = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let row = 0; row < size; row++) {
      for (const x of [right, right - 1]) {
        const y = ((right + 1) & 2) === 0 ? size - 1 - row : row;
        if (fixed[y][x]) continue;
        const bit = at < words.length * 8 && (words[at >> 3] >> (7 - (at & 7))) & 1;
        at++;
        // Mask 0. Readers accept any, and choosing the best one only helps with bad prints.
        dark[y][x] = Boolean(bit) !== ((x + y) % 2 === 0);
      }
    }
  }
  return dark;
}

/** The picture, or nothing if the text is too long. `about` says what it is for those who cannot see it. */
export function picture(text, about) {
  const rows = matrix(text);
  if (!rows) return null;
  const scale = 5;
  const size = (rows.length + 2 * QUIET) * scale;
  const canvas = el("canvas", { width: size, height: size, role: "img", "aria-label": about });
  const pen = canvas.getContext("2d");
  // Dark on light in both colour schemes, because many cameras need it.
  pen.fillStyle = "#fff";
  pen.fillRect(0, 0, size, size);
  pen.fillStyle = "#000";
  rows.forEach((row, y) => row.forEach((on, x) => on && pen.fillRect((x + QUIET) * scale, (y + QUIET) * scale, scale, scale)));
  return canvas;
}
