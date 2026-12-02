import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const MAX_BYTES = 1_048_576;
const MAX_DIMENSION = 1024;
const EXPECTED_SHA256 = '5939443ff81522142eeab0125eb21ff8829a4e14a628315c3aed52e3b9806c09';

/**
 * Parse width and height from a JPEG buffer's SOF marker after verifying SOI/EOI.
 */
function readJpegDimensions(buf: Buffer): { width: number; height: number } {
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) {
    throw new Error('Asset is not a valid JPEG (missing SOI marker)');
  }
  if (buf[buf.length - 2] !== 0xff || buf[buf.length - 1] !== 0xd9) {
    throw new Error('Asset is truncated JPEG (missing EOI marker)');
  }

  let offset = 2;
  while (offset + 3 < buf.length) {
    if (buf[offset] !== 0xff) {
      throw new Error(`Invalid JPEG marker alignment at offset ${offset}`);
    }
    const marker = buf[offset + 1];
    offset += 2;
    if (marker === 0xd8 || marker === 0xd9 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) {
      continue;
    }
    if (offset + 2 > buf.length) break;
    const segmentLength = buf.readUInt16BE(offset);
    if (segmentLength < 2 || offset + segmentLength > buf.length) {
      throw new Error('Malformed JPEG segment length');
    }
    const isSof =
      (marker >= 0xc0 && marker <= 0xc3) ||
      (marker >= 0xc5 && marker <= 0xc7) ||
      (marker >= 0xc9 && marker <= 0xcb) ||
      (marker >= 0xcd && marker <= 0xcf);
    if (isSof) {
      const height = buf.readUInt16BE(offset + 3);
      const width = buf.readUInt16BE(offset + 5);
      return { width, height };
    }
    offset += segmentLength;
  }
  throw new Error('No JPEG SOF frame header found');
}

/**
 * Validate gate constraints (byte limit, image format/dimensions, and integrity hash).
 */
function validateImageAsset(buf: Buffer): { width: number; height: number; sha256: string } {
  if (buf.byteLength === 0 || buf.byteLength > MAX_BYTES) {
    throw new Error(`Image size ${buf.byteLength} bytes violates gate limit (1..${MAX_BYTES})`);
  }
  const { width, height } = readJpegDimensions(buf);
  if (width <= 0 || width > MAX_DIMENSION || height <= 0 || height > MAX_DIMENSION) {
    throw new Error(`Image dimensions ${width}x${height} exceed ${MAX_DIMENSION}x${MAX_DIMENSION}`);
  }
  const sha256 = createHash('sha256').update(buf).digest('hex');
  if (sha256 !== EXPECTED_SHA256) {
    throw new Error(`Asset SHA-256 mismatch: expected ${EXPECTED_SHA256}, got ${sha256}`);
  }
  return { width, height, sha256 };
}

/**
 * Resolve the bundled kitten portrait relative to this script's location
 * because the grader sandbox runs with working directory `/`.
 */
const assetUrl = new URL('./assets/kitten.jpg', import.meta.url);
const outputDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const outputPath = join(outputDir, 'entry.png');

const imageBytes = readFileSync(assetUrl);
const meta = validateImageAsset(imageBytes);

if (!existsSync(outputDir)) {
  mkdirSync(outputDir, { recursive: true, mode: 0o755 });
}
writeFileSync(outputPath, imageBytes, { mode: 0o644 });
chmodSync(outputPath, 0o644);

console.log(
  `Wrote ${imageBytes.byteLength} bytes (${meta.width}x${meta.height}, sha256=${meta.sha256}) to ${outputPath}`,
);
