const RES_STRING_POOL_TYPE = 0x0001;
const RES_XML_TYPE = 0x0003;
const RES_XML_RESOURCE_MAP_TYPE = 0x0180;
const RES_XML_START_ELEMENT_TYPE = 0x0102;
const RES_XML_END_ELEMENT_TYPE = 0x0103;

const TYPE_REFERENCE = 0x01;
const TYPE_STRING = 0x03;
const TYPE_FLOAT = 0x04;
const TYPE_INT_DEC = 0x10;
const TYPE_INT_HEX = 0x11;
const TYPE_INT_BOOLEAN = 0x12;

const FLAG_UTF8 = 1 << 8;

const ANDROID_ATTR_IDS: Record<number, string> = {
  0x01010001: 'label',
  0x01010003: 'name',
  0x01010006: 'permission',
  0x01010007: 'readPermission',
  0x01010008: 'writePermission',
  0x0101000e: 'enabled',
  0x0101000f: 'debuggable',
  0x01010010: 'exported',
  0x01010018: 'authorities',
  0x0101020c: 'minSdkVersion',
  0x0101021b: 'versionCode',
  0x0101021c: 'versionName',
  0x01010270: 'targetSdkVersion',
  0x01010271: 'maxSdkVersion',
  0x01010280: 'allowBackup',
  0x010104ea: 'networkSecurityConfig',
  0x0101053f: 'usesCleartextTraffic',
  0x01010574: 'compileSdkVersion',
  0x0101060b: 'preserveLegacyExternalStorage',
  0x0101064f: 'requestLegacyExternalStorage',
};

export interface AxmlAttribute {
  name: string;
  resourceId: number | null;
  type: number;
  value: string | number | boolean | null;
  rawInt: number;
}

export interface AxmlNode {
  tag: string;
  attributes: Record<string, AxmlAttribute>;
  children: AxmlNode[];
}

export class AxmlParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AxmlParseError';
  }
}

export function parseStringPool(buf: Buffer, offset: number, chunkSize: number): string[] {
  if (offset + 28 > buf.length || offset + chunkSize > buf.length) {
    throw new AxmlParseError('Truncated string pool header');
  }

  const headerSize = buf.readUInt16LE(offset + 2);
  const stringCount = buf.readUInt32LE(offset + 8);
  const flags = buf.readUInt32LE(offset + 16);
  const stringsStart = buf.readUInt32LE(offset + 20);
  const isUtf8 = (flags & FLAG_UTF8) !== 0;

  if (stringCount > 500_000) {
    throw new AxmlParseError('Excessive string pool count in binary XML');
  }

  const offsetsBase = offset + headerSize;
  const stringsBase = offset + stringsStart;
  const chunkEnd = offset + chunkSize;

  if (offsetsBase + stringCount * 4 > chunkEnd || stringsBase > chunkEnd) {
    throw new AxmlParseError('Invalid string pool offsets');
  }

  const result: string[] = new Array(stringCount);

  for (let i = 0; i < stringCount; i++) {
    const strOffset = buf.readUInt32LE(offsetsBase + i * 4);
    let pos = stringsBase + strOffset;

    if (pos < stringsBase || pos >= chunkEnd) {
      result[i] = '';
      continue;
    }

    if (isUtf8) {
      // UTF-16 character length (1 or 2 bytes)
      if (pos >= chunkEnd) {
        result[i] = '';
        continue;
      }
      const firstCharLen = buf.readUInt8(pos++);
      if ((firstCharLen & 0x80) !== 0 && pos < chunkEnd) {
        pos++;
      }

      // UTF-8 byte length (1 or 2 bytes)
      if (pos >= chunkEnd) {
        result[i] = '';
        continue;
      }
      let byteLen = buf.readUInt8(pos++);
      if ((byteLen & 0x80) !== 0) {
        if (pos >= chunkEnd) {
          result[i] = '';
          continue;
        }
        byteLen = ((byteLen & 0x7f) << 8) | buf.readUInt8(pos++);
      }

      const endPos = Math.min(pos + byteLen, chunkEnd);
      result[i] = buf.toString('utf8', pos, endPos);
    } else {
      if (pos + 2 > chunkEnd) {
        result[i] = '';
        continue;
      }
      let charLen = buf.readUInt16LE(pos);
      pos += 2;
      if ((charLen & 0x8000) !== 0) {
        if (pos + 2 > chunkEnd) {
          result[i] = '';
          continue;
        }
        charLen = ((charLen & 0x7fff) << 16) | buf.readUInt16LE(pos);
        pos += 2;
      }

      const endPos = Math.min(pos + charLen * 2, chunkEnd);
      result[i] = buf.toString('utf16le', pos, endPos);
    }
  }

  return result;
}

function decodeTypedValue(
  dataType: number,
  data: number,
  rawValueIdx: number,
  strings: string[],
  bufFloat: number,
): string | number | boolean | null {
  if (dataType === TYPE_STRING) {
    if (data >= 0 && data < strings.length) {
      return strings[data];
    }
    if (rawValueIdx >= 0 && rawValueIdx < strings.length) {
      return strings[rawValueIdx];
    }
    return '';
  }
  if (dataType === TYPE_INT_BOOLEAN) {
    return data !== 0;
  }
  if (dataType === TYPE_INT_DEC) {
    return data | 0;
  }
  if (dataType === TYPE_INT_HEX) {
    return `0x${(data >>> 0).toString(16)}`;
  }
  if (dataType === TYPE_REFERENCE) {
    return `@0x${(data >>> 0).toString(16).padStart(8, '0')}`;
  }
  if (dataType === TYPE_FLOAT) {
    return bufFloat;
  }
  if (rawValueIdx >= 0 && rawValueIdx < strings.length) {
    return strings[rawValueIdx];
  }
  return data;
}

export function parseAxml(buf: Buffer): AxmlNode {
  if (buf.length < 8) {
    throw new AxmlParseError('File is too small to be valid Android Binary XML');
  }

  const rootType = buf.readUInt16LE(0);
  const rootHeaderSize = buf.readUInt16LE(2);
  if (rootType !== RES_XML_TYPE || rootHeaderSize < 8) {
    throw new AxmlParseError('AndroidManifest.xml is not valid Android Binary XML (AXML)');
  }

  let strings: string[] = [];
  let resourceMap: number[] = [];
  const stack: AxmlNode[] = [];
  let rootNode: AxmlNode | null = null;

  let offset = rootHeaderSize;
  let chunkCount = 0;

  while (offset + 8 <= buf.length) {
    chunkCount++;
    if (chunkCount > 250_000) {
      throw new AxmlParseError('AXML chunk count exceeded safety limit');
    }

    const chunkType = buf.readUInt16LE(offset);
    const chunkHeaderSize = buf.readUInt16LE(offset + 2);
    const chunkSize = buf.readUInt32LE(offset + 4);

    if (chunkSize < 8 || offset + chunkSize > buf.length) {
      throw new AxmlParseError('Malformed chunk boundaries in binary XML');
    }

    if (chunkType === RES_STRING_POOL_TYPE) {
      strings = parseStringPool(buf, offset, chunkSize);
    } else if (chunkType === RES_XML_RESOURCE_MAP_TYPE) {
      const mapStart = offset + chunkHeaderSize;
      const mapEnd = offset + chunkSize;
      resourceMap = [];
      for (let p = mapStart; p + 4 <= mapEnd; p += 4) {
        resourceMap.push(buf.readUInt32LE(p));
      }
    } else if (chunkType === RES_XML_START_ELEMENT_TYPE) {
      const extOffset = offset + chunkHeaderSize;
      if (extOffset + 20 > offset + chunkSize) {
        throw new AxmlParseError('Truncated start element chunk');
      }

      const nameIdx = buf.readInt32LE(extOffset + 4);
      const attributeStart = buf.readUInt16LE(extOffset + 8);
      const attributeSize = buf.readUInt16LE(extOffset + 10);
      const attributeCount = buf.readUInt16LE(extOffset + 12);

      const tagName = nameIdx >= 0 && nameIdx < strings.length ? strings[nameIdx] : 'unknown';
      const attributes: Record<string, AxmlAttribute> = {};

      if (attributeSize >= 20 && attributeCount <= 200) {
        for (let i = 0; i < attributeCount; i++) {
          const attrPos = extOffset + attributeStart + i * attributeSize;
          if (attrPos + 20 > offset + chunkSize) break;

          const attrNameIdx = buf.readInt32LE(attrPos + 4);
          const rawValueIdx = buf.readInt32LE(attrPos + 8);
          const dataType = buf.readUInt8(attrPos + 15);
          const rawInt = buf.readInt32LE(attrPos + 16);
          const rawFloat = buf.readFloatLE(attrPos + 16);

          const resId =
            attrNameIdx >= 0 && attrNameIdx < resourceMap.length ? resourceMap[attrNameIdx] : null;
          let attrName =
            attrNameIdx >= 0 && attrNameIdx < strings.length ? strings[attrNameIdx] : '';

          if (!attrName && resId !== null && ANDROID_ATTR_IDS[resId]) {
            attrName = ANDROID_ATTR_IDS[resId];
          }
          if (!attrName) {
            attrName = resId !== null ? `attr_0x${resId.toString(16)}` : `attr_${i}`;
          }

          const decoded = decodeTypedValue(dataType, rawInt, rawValueIdx, strings, rawFloat);
          attributes[attrName] = {
            name: attrName,
            resourceId: resId,
            type: dataType,
            value: decoded,
            rawInt,
          };
        }
      }

      const node: AxmlNode = {
        tag: tagName,
        attributes,
        children: [],
      };

      if (stack.length > 0) {
        stack[stack.length - 1].children.push(node);
      } else if (!rootNode) {
        rootNode = node;
      }
      stack.push(node);
    } else if (chunkType === RES_XML_END_ELEMENT_TYPE) {
      if (stack.length > 0) {
        stack.pop();
      }
    }

    offset += chunkSize;
  }

  if (!rootNode) {
    throw new AxmlParseError('No root XML element found in AndroidManifest.xml');
  }

  return rootNode;
}
