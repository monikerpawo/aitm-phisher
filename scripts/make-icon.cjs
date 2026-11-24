'use strict';

// Renders a small PNG icon at build time if one is missing. Keeps the repo
// free of binary blobs and guarantees electron-builder always has a 256x256
// source icon.

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

function crc32(buf) {
  let c = ~0;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return ~c >>> 0;
}

function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const td = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(td), 0);
  return Buffer.concat([len, td, crc]);
}

function makeIcon(size) {
  const raw = Buffer.alloc((size * 3 + 1) * size);
  const cx = size / 2;
  const cy = size / 2;
  for (let y = 0; y < size; y++) {
    const row = y * (size * 3 + 1);
    raw[row] = 1; // filter: sub
    for (let x = 0; x < size; x++) {
      const p = row + 1 + x * 3;
      const dx = x - cx;
      const dy = y - cy;
      const r = Math.sqrt(dx * dx + dy * dy) / (size * 0.5);
      const inside = r < 0.92;
      const ring = r > 0.72 && r < 0.88;
      if (!inside) {
        raw[p] = 0; raw[p + 1] = 0; raw[p + 2] = 0;
      } else if (ring) {
        raw[p] = 0x4f; raw[p + 1] = 0x8c; raw[p + 2] = 0xff;
      } else if (r < 0.30) {
        raw[p] = 0xe6; raw[p + 1] = 0xe9; raw[p + 2] = 0xef;
      } else {
        raw[p] = 0x17; raw[p + 1] = 0x1a; raw[p + 2] = 0x21;
      }
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8;   // bit depth
  ihdr[9] = 2;   // colour type: truecolour
  ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  return Buffer.concat([
    sig,
    chunk('IHDR', ihdr),
    chunk('IDAT', zlib.deflateSync(raw, { level: 9 })),
    chunk('IEND', Buffer.alloc(0))
  ]);
}

function icoFromPng(png, size) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(1, 4);
  const entry = Buffer.alloc(16);
  entry[0] = size >= 256 ? 0 : size;
  entry[1] = size >= 256 ? 0 : size;
  entry[2] = 0; entry[3] = 0;
  entry.writeUInt16LE(1, 4);
  entry.writeUInt16LE(32, 6);
  entry.writeUInt32LE(png.length, 8);
  entry.writeUInt32LE(22, 12);
  return Buffer.concat([header, entry, png]);
}

function main() {
  const outDir = path.join(__dirname, '..', 'build');
  fs.mkdirSync(outDir, { recursive: true });
  const png256 = makeIcon(256);

  const pngPath = path.join(outDir, 'icon.png');
  fs.writeFileSync(pngPath, png256);

  const icoPath = path.join(outDir, 'icon.ico');
  fs.writeFileSync(icoPath, icoFromPng(png256, 256));

  const trayPath = path.join(outDir, 'tray.png');
  fs.writeFileSync(trayPath, makeIcon(32));

  process.stdout.write(`icon: ${pngPath}\nicon: ${icoPath}\nicon: ${trayPath}\n`);
}

main();
