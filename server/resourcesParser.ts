import { parseStringPool } from './axmlParser.ts';

const RES_STRING_POOL_TYPE = 0x0001;
const RES_TABLE_TYPE = 0x0002;
const RES_TABLE_PACKAGE_TYPE = 0x0200;
const RES_TABLE_TYPE_TYPE = 0x0201;

const TYPE_STRING = 0x03;
const FLAG_COMPLEX = 0x0001;

/**
 * Resolves specific @0x7fXXXXXX string resource IDs from resources.arsc.
 * Bounded strictly to prevent excessive memory use on huge resource tables.
 */
export function resolveResourceStrings(
  arscBuf: Buffer,
  targetIds: Set<number>,
): Map<number, string> {
  const resolved = new Map<number, string>();
  if (targetIds.size === 0 || arscBuf.length < 12) {
    return resolved;
  }

  const tableType = arscBuf.readUInt16LE(0);
  const tableHeaderSize = arscBuf.readUInt16LE(2);
  if (tableType !== RES_TABLE_TYPE || tableHeaderSize < 12) {
    return resolved;
  }

  let globalStrings: string[] = [];
  let offset = tableHeaderSize;
  let safetyCounter = 0;

  while (offset + 8 <= arscBuf.length && safetyCounter < 50_000) {
    safetyCounter++;
    const chunkType = arscBuf.readUInt16LE(offset);
    const chunkHeaderSize = arscBuf.readUInt16LE(offset + 2);
    const chunkSize = arscBuf.readUInt32LE(offset + 4);

    if (chunkSize < 8 || offset + chunkSize > arscBuf.length) {
      break;
    }

    if (chunkType === RES_STRING_POOL_TYPE && globalStrings.length === 0) {
      try {
        globalStrings = parseStringPool(arscBuf, offset, chunkSize);
      } catch {
        return resolved;
      }
    } else if (chunkType === RES_TABLE_PACKAGE_TYPE) {
      if (offset + chunkHeaderSize > arscBuf.length) break;
      const packageId = arscBuf.readUInt32LE(offset + 8) & 0xff;
      let pkgOffset = offset + chunkHeaderSize;
      const pkgEnd = offset + chunkSize;

      while (pkgOffset + 8 <= pkgEnd && safetyCounter < 100_000) {
        safetyCounter++;
        const subType = arscBuf.readUInt16LE(pkgOffset);
        const subHeaderSize = arscBuf.readUInt16LE(pkgOffset + 2);
        const subSize = arscBuf.readUInt32LE(pkgOffset + 4);

        if (subSize < 8 || pkgOffset + subSize > pkgEnd) break;

        if (subType === RES_TABLE_TYPE_TYPE && pkgOffset + 20 <= pkgEnd) {
          const typeId = arscBuf.readUInt8(pkgOffset + 8);
          const entryCount = arscBuf.readUInt32LE(pkgOffset + 12);
          const entriesStart = arscBuf.readUInt32LE(pkgOffset + 16);

          const offsetsBase = pkgOffset + subHeaderSize;
          const entriesBase = pkgOffset + entriesStart;

          if (
            entryCount <= 100_000 &&
            offsetsBase + entryCount * 4 <= pkgEnd &&
            entriesBase <= pkgEnd
          ) {
            for (let entryIdx = 0; entryIdx < entryCount; entryIdx++) {
              const resId = ((packageId << 24) | (typeId << 16) | entryIdx) >>> 0;
              if (!targetIds.has(resId)) continue;

              const entryOffset = arscBuf.readUInt32LE(offsetsBase + entryIdx * 4);
              if (entryOffset === 0xffffffff) continue;

              const entryPos = entriesBase + entryOffset;
              if (entryPos + 16 > pkgEnd) continue;

              const entryFlags = arscBuf.readUInt16LE(entryPos + 2);
              if ((entryFlags & FLAG_COMPLEX) !== 0) continue;

              const dataType = arscBuf.readUInt8(entryPos + 11);
              const data = arscBuf.readUInt32LE(entryPos + 12);

              if (dataType === TYPE_STRING && data < globalStrings.length) {
                if (!resolved.has(resId)) {
                  resolved.set(resId, globalStrings[data]);
                }
              }
            }
          }
        }

        pkgOffset += subSize;
      }
    }

    offset += chunkSize;
  }

  return resolved;
}
