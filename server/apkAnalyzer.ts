import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import yauzl from 'yauzl';
import { AxmlParseError, parseAxml } from './axmlParser.ts';
import type { AxmlNode } from './axmlParser.ts';
import { classifyPermission } from './permissionCatalog.ts';
import { resolveResourceStrings } from './resourcesParser.ts';
import type {
  ApkAnalysisReport,
  ComponentTotals,
  ExportedComponent,
  PermissionAnalysis,
  RiskLevel,
  ScoreBreakdownItem,
  SecurityFinding,
} from '../src/types/analysis.ts';

export class ApkValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ApkValidationError';
  }
}

const MAX_MANIFEST_BYTES = 8 * 1024 * 1024;
const MAX_ARSC_BYTES = 40 * 1024 * 1024;
const MAX_NETSEC_BYTES = 1 * 1024 * 1024;
const MAX_XAPK_MANIFEST_BYTES = 2 * 1024 * 1024;
const MAX_BASE_APK_BYTES = 150 * 1024 * 1024;
const MAX_ZIP_ENTRIES = 60_000;

const ANDROID_SDK_NAMES: Record<number, string> = {
  16: 'Android 4.1 (Jelly Bean)',
  17: 'Android 4.2 (Jelly Bean)',
  18: 'Android 4.3 (Jelly Bean)',
  19: 'Android 4.4 (KitKat)',
  21: 'Android 5.0 (Lollipop)',
  22: 'Android 5.1 (Lollipop)',
  23: 'Android 6.0 (Marshmallow)',
  24: 'Android 7.0 (Nougat)',
  25: 'Android 7.1 (Nougat)',
  26: 'Android 8.0 (Oreo)',
  27: 'Android 8.1 (Oreo)',
  28: 'Android 9 (Pie)',
  29: 'Android 10',
  30: 'Android 11',
  31: 'Android 12',
  32: 'Android 12L',
  33: 'Android 13',
  34: 'Android 14',
  35: 'Android 15',
  36: 'Android 16',
};

function formatSdkLabel(sdk: number | null): string {
  if (sdk === null || Number.isNaN(sdk)) return 'Not specified';
  const name = ANDROID_SDK_NAMES[sdk];
  return name ? `API ${sdk} (${name})` : `API ${sdk}`;
}

async function computeSha256(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', reject);
  });
}

async function verifyZipMagic(filePath: string): Promise<void> {
  const fd = await fs.promises.open(filePath, 'r');
  try {
    const buf = Buffer.alloc(4);
    const { bytesRead } = await fd.read(buf, 0, 4, 0);
    if (bytesRead < 4) {
      throw new ApkValidationError('The uploaded file is empty or truncated.');
    }
    const isZipLocal = buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04;
    const isZipEmpty = buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x05 && buf[3] === 0x06;
    if (!isZipLocal && !isZipEmpty) {
      throw new ApkValidationError(
        'Invalid APK file signature. An APK must be a valid ZIP-based Android package.',
      );
    }
  } finally {
    await fd.close();
  }
}

async function detectApkSigningBlockV2V3(filePath: string, fileSize: number): Promise<boolean> {
  // APK Signature Scheme v2/v3 places "APK Sig Block 42" near the Central Directory / EOCD.
  // Scan up to the last 2 MB tail in bounded 256 KB windows without loading huge APKs into RAM.
  const scanSize = Math.min(fileSize, 2 * 1024 * 1024);
  if (scanSize < 32) return false;
  const fd = await fs.promises.open(filePath, 'r');
  try {
    const buf = Buffer.alloc(scanSize);
    await fd.read(buf, 0, scanSize, fileSize - scanSize);
    return buf.includes(Buffer.from('APK Sig Block 42', 'ascii'));
  } finally {
    await fd.close();
  }
}

function readZipEntryBuffer(zipfile: yauzl.ZipFile, entry: yauzl.Entry, maxBytes: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    if (entry.uncompressedSize > maxBytes) {
      reject(new ApkValidationError(`Entry ${entry.fileName} exceeds safe analysis size limit.`));
      return;
    }
    zipfile.openReadStream(entry, (err, stream) => {
      if (err || !stream) {
        reject(err || new Error('Failed to open ZIP entry stream'));
        return;
      }
      const chunks: Buffer[] = [];
      let total = 0;
      stream.on('data', (chunk: Buffer) => {
        total += chunk.length;
        if (total > maxBytes) {
          stream.destroy();
          reject(new ApkValidationError(`Entry ${entry.fileName} exceeded decompressed size cap.`));
          return;
        }
        chunks.push(chunk);
      });
      stream.on('end', () => resolve(Buffer.concat(chunks)));
      stream.on('error', reject);
    });
  });
}

interface ExtractedApkBuffers {
  manifestBuf: Buffer | null;
  arscBuf: Buffer | null;
  netSecBuf: Buffer | null;
  netSecPath: string | null;
  dexCount: number;
  nativeAbis: string[];
  hasV1Signature: boolean;
  totalEntries: number;
  suspiciousEntries: string[];
}

async function extractApkMetadataBuffers(filePath: string): Promise<ExtractedApkBuffers> {
  return new Promise((resolve, reject) => {
    yauzl.open(filePath, { lazyEntries: true, validateEntrySizes: true }, (err, zipfile) => {
      if (err || !zipfile) {
        reject(
          new ApkValidationError(
            'Unable to parse APK archive. The file may be corrupted or not a valid APK.',
          ),
        );
        return;
      }

      let manifestBuf: Buffer | null = null;
      let arscBuf: Buffer | null = null;
      let netSecBuf: Buffer | null = null;
      let netSecPath: string | null = null;
      let dexCount = 0;
      const abiSet = new Set<string>();
      let hasV1Signature = false;
      let totalEntries = 0;
      const suspiciousEntries: string[] = [];
      let settled = false;

      const fail = (error: Error) => {
        if (settled) return;
        settled = true;
        try {
          zipfile.close();
        } catch {
          // ignore
        }
        reject(error);
      };

      zipfile.on('error', () => {
        fail(
          new ApkValidationError(
            'Malformed ZIP structure detected inside APK. Analysis safely aborted.',
          ),
        );
      });

      zipfile.on('entry', (entry: yauzl.Entry) => {
        totalEntries++;
        if (totalEntries > MAX_ZIP_ENTRIES) {
          fail(new ApkValidationError('APK entry count exceeds safety limit.'));
          return;
        }

        const name = entry.fileName;
        if (name.includes('..') || name.startsWith('/')) {
          suspiciousEntries.push(name);
        }

        if (/^classes\d*\.dex$/i.test(name)) {
          dexCount++;
        } else if (name.startsWith('lib/') && name.endsWith('.so')) {
          const parts = name.split('/');
          if (parts.length >= 3 && parts[1]) {
            abiSet.add(parts[1]);
          }
        } else if (/^META-INF\/[^/]+\.(RSA|DSA|EC)$/i.test(name)) {
          hasV1Signature = true;
        }

        const shouldReadManifest = name === 'AndroidManifest.xml' && !manifestBuf;
        const shouldReadArsc = name === 'resources.arsc' && !arscBuf;
        const shouldReadNetSec =
          (name === 'res/xml/network_security_config.xml' ||
            name === 'res/xml/network_config.xml') &&
          !netSecBuf;

        if (shouldReadManifest || shouldReadArsc || shouldReadNetSec) {
          const limit = shouldReadManifest
            ? MAX_MANIFEST_BYTES
            : shouldReadArsc
              ? MAX_ARSC_BYTES
              : MAX_NETSEC_BYTES;
          readZipEntryBuffer(zipfile, entry, limit)
            .then((buf) => {
              if (shouldReadManifest) manifestBuf = buf;
              if (shouldReadArsc) arscBuf = buf;
              if (shouldReadNetSec) {
                netSecBuf = buf;
                netSecPath = name;
              }
              zipfile.readEntry();
            })
            .catch((readErr) => {
              if (shouldReadArsc) {
                // Non-fatal if resources.arsc is oversized; continue with manifest
                zipfile.readEntry();
              } else {
                fail(readErr instanceof Error ? readErr : new Error(String(readErr)));
              }
            });
        } else {
          zipfile.readEntry();
        }
      });

      zipfile.on('end', () => {
        if (settled) return;
        settled = true;
        resolve({
          manifestBuf,
          arscBuf,
          netSecBuf,
          netSecPath,
          dexCount,
          nativeAbis: Array.from(abiSet).sort(),
          hasV1Signature,
          totalEntries,
          suspiciousEntries,
        });
      });

      zipfile.readEntry();
    });
  });
}

function getAttrStr(node: AxmlNode, name: string): string | null {
  const attr = node.attributes[name];
  if (!attr || attr.value === null || attr.value === undefined) return null;
  return String(attr.value);
}

function getAttrBool(node: AxmlNode, name: string): boolean | null {
  const attr = node.attributes[name];
  if (!attr || attr.value === null || attr.value === undefined) return null;
  if (typeof attr.value === 'boolean') return attr.value;
  if (typeof attr.value === 'number') return attr.value !== 0;
  if (typeof attr.value === 'string') {
    if (attr.value.toLowerCase() === 'true') return true;
    if (attr.value.toLowerCase() === 'false') return false;
  }
  return null;
}

function getAttrInt(node: AxmlNode, name: string): number | null {
  const attr = node.attributes[name];
  if (!attr || attr.value === null || attr.value === undefined) return null;
  if (typeof attr.value === 'number' && Number.isFinite(attr.value)) return attr.value;
  const parsed = Number.parseInt(String(attr.value), 10);
  return Number.isNaN(parsed) ? null : parsed;
}

function extractIntentActions(componentNode: AxmlNode): {
  hasIntentFilter: boolean;
  actions: string[];
  isLauncher: boolean;
} {
  let hasIntentFilter = false;
  const actions: string[] = [];
  const categories: string[] = [];

  for (const child of componentNode.children) {
    if (child.tag === 'intent-filter') {
      hasIntentFilter = true;
      for (const sub of child.children) {
        if (sub.tag === 'action') {
          const actionName = getAttrStr(sub, 'name');
          if (actionName) actions.push(actionName);
        } else if (sub.tag === 'category') {
          const catName = getAttrStr(sub, 'name');
          if (catName) categories.push(catName);
        }
      }
    }
  }

  const isLauncher =
    actions.includes('android.intent.action.MAIN') &&
    categories.includes('android.intent.category.LAUNCHER');

  return { hasIntentFilter, actions, isLauncher };
}

function resolveComponentName(rawName: string | null, packageName: string): string {
  if (!rawName) return '(unnamed component)';
  if (rawName.startsWith('.')) return `${packageName}${rawName}`;
  if (!rawName.includes('.') && packageName && packageName !== 'unknown') {
    return `${packageName}.${rawName}`;
  }
  return rawName;
}

function inspectNetworkSecurityConfig(netSecBuf: Buffer): {
  cleartextPermitted: boolean;
  trustsUserCerts: boolean;
  findings: string[];
} {
  const findings: string[] = [];
  let cleartextPermitted = false;
  let trustsUserCerts = false;

  try {
    const root = parseAxml(netSecBuf);
    const walk = (node: AxmlNode) => {
      const cleartext = getAttrBool(node, 'cleartextTrafficPermitted');
      if (cleartext === true) {
        cleartextPermitted = true;
        findings.push(
          `<${node.tag}> sets cleartextTrafficPermitted="true", allowing unencrypted HTTP traffic.`,
        );
      }
      if (node.tag === 'certificates') {
        const src = getAttrStr(node, 'src');
        if (src === 'user') {
          trustsUserCerts = true;
          findings.push(
            'Trust-anchors include user-installed CA certificates (src="user"), enabling easier TLS interception on devices with custom CAs.',
          );
        }
      }
      for (const child of node.children) {
        walk(child);
      }
    };
    walk(root);
  } catch {
    findings.push('Network security config XML is present but could not be parsed as binary XML.');
  }

  return { cleartextPermitted, trustsUserCerts, findings };
}

export async function analyzeApkFile(
  filePath: string,
  originalFilename: string,
  fileSize: number,
): Promise<ApkAnalysisReport> {
  await verifyZipMagic(filePath);

  const [sha256, hasV2OrV3Sig, extracted] = await Promise.all([
    computeSha256(filePath),
    detectApkSigningBlockV2V3(filePath, fileSize),
    extractApkMetadataBuffers(filePath),
  ]);

  if (!extracted.manifestBuf) {
    throw new ApkValidationError(
      'Missing AndroidManifest.xml. The uploaded archive does not appear to be a valid Android APK.',
    );
  }

  let manifestRoot: AxmlNode;
  try {
    manifestRoot = parseAxml(extracted.manifestBuf);
  } catch (err) {
    if (err instanceof AxmlParseError) {
      throw new ApkValidationError(`Failed to parse AndroidManifest.xml: ${err.message}`);
    }
    throw new ApkValidationError('AndroidManifest.xml is malformed or corrupted.');
  }

  if (manifestRoot.tag !== 'manifest') {
    throw new ApkValidationError(
      `Expected <manifest> root tag in AndroidManifest.xml, found <${manifestRoot.tag}>.`,
    );
  }

  const packageName = getAttrStr(manifestRoot, 'package') || 'unknown.package';
  const versionCode = getAttrInt(manifestRoot, 'versionCode');
  const versionName = getAttrStr(manifestRoot, 'versionName');

  let minSdkVersion: number | null = null;
  let targetSdkVersion: number | null = null;
  const rawPermissions = new Set<string>();
  let applicationNode: AxmlNode | null = null;

  for (const child of manifestRoot.children) {
    if (child.tag === 'uses-sdk') {
      minSdkVersion = getAttrInt(child, 'minSdkVersion');
      targetSdkVersion = getAttrInt(child, 'targetSdkVersion');
    } else if (child.tag === 'uses-permission' || child.tag === 'uses-permission-sdk-23') {
      const permName = getAttrStr(child, 'name');
      if (permName) rawPermissions.add(permName);
    } else if (child.tag === 'application') {
      applicationNode = child;
    }
  }

  let appName = packageName;
  const rawAppLabel = applicationNode ? getAttrStr(applicationNode, 'label') : null;
  if (rawAppLabel) {
    if (rawAppLabel.startsWith('@0x')) {
      const targetId = Number.parseInt(rawAppLabel.slice(1), 16) >>> 0;
      if (extracted.arscBuf && !Number.isNaN(targetId)) {
        const resolved = resolveResourceStrings(extracted.arscBuf, new Set([targetId]));
        const labelText = resolved.get(targetId);
        if (labelText && labelText.trim().length > 0) {
          appName = labelText.trim();
        }
      }
    } else if (rawAppLabel.trim().length > 0) {
      appName = rawAppLabel.trim();
    }
  }

  const debuggable = applicationNode ? getAttrBool(applicationNode, 'debuggable') === true : false;
  const allowBackup = applicationNode ? getAttrBool(applicationNode, 'allowBackup') : null;
  const usesCleartextTraffic = applicationNode
    ? getAttrBool(applicationNode, 'usesCleartextTraffic')
    : null;
  const netSecAttr = applicationNode ? getAttrStr(applicationNode, 'networkSecurityConfig') : null;

  const signingSchemes: string[] = [];
  if (extracted.hasV1Signature) signingSchemes.push('v1 (JAR Signing)');
  if (hasV2OrV3Sig) signingSchemes.push('v2/v3 (APK Signature Block)');

  // Permissions Analysis
  const permissions: PermissionAnalysis[] = Array.from(rawPermissions)
    .map((p) => classifyPermission(p))
    .sort((a, b) => {
      const tierOrder = { High: 0, Medium: 1, Standard: 2 };
      if (tierOrder[a.tier] !== tierOrder[b.tier]) return tierOrder[a.tier] - tierOrder[b.tier];
      return a.shortName.localeCompare(b.shortName);
    });

  // Exported Components Analysis
  const componentTotals: ComponentTotals = {
    activities: 0,
    services: 0,
    receivers: 0,
    providers: 0,
  };
  const exportedComponents: ExportedComponent[] = [];

  if (applicationNode) {
    for (const comp of applicationNode.children) {
      let compType: ExportedComponent['type'] | null = null;
      if (comp.tag === 'activity' || comp.tag === 'activity-alias') {
        compType = 'activity';
        componentTotals.activities++;
      } else if (comp.tag === 'service') {
        compType = 'service';
        componentTotals.services++;
      } else if (comp.tag === 'receiver') {
        compType = 'receiver';
        componentTotals.receivers++;
      } else if (comp.tag === 'provider') {
        compType = 'provider';
        componentTotals.providers++;
      }

      if (!compType) continue;

      const enabled = getAttrBool(comp, 'enabled');
      if (enabled === false) continue;

      const explicitExported = getAttrBool(comp, 'exported');
      const { hasIntentFilter, actions, isLauncher } = extractIntentActions(comp);
      const compName = resolveComponentName(getAttrStr(comp, 'name'), packageName);
      const permissionGuard =
        getAttrStr(comp, 'permission') ||
        getAttrStr(comp, 'readPermission') ||
        getAttrStr(comp, 'writePermission');

      let isExported = false;
      let exportedReason: ExportedComponent['exportedReason'] = 'explicit';

      if (explicitExported === true) {
        isExported = true;
        exportedReason = 'explicit';
      } else if (explicitExported === null) {
        if (compType === 'provider') {
          const effTarget = targetSdkVersion ?? minSdkVersion ?? 16;
          if (effTarget < 17) {
            isExported = true;
            exportedReason = 'legacy-provider';
          }
        } else if (hasIntentFilter) {
          isExported = true;
          exportedReason = 'intent-filter';
        }
      }

      if (!isExported) continue;

      let riskLevel: ExportedComponent['riskLevel'] = 'Low';
      let note = '';

      if (compType === 'activity' && isLauncher) {
        riskLevel = 'Expected';
        note = 'Main launcher activity required for Android home screen entry.';
      } else if (permissionGuard) {
        riskLevel = 'Low';
        note = `Protected by permission guard (${permissionGuard}). Verify permission protectionLevel is signature or dangerous.`;
      } else if (compType === 'provider') {
        riskLevel = 'High';
        note =
          'Exported ContentProvider without read/write permission guard. May expose app data or SQLite/file endpoints to other installed apps.';
      } else if (compType === 'service' || compType === 'receiver') {
        riskLevel = 'High';
        note = `Exported ${compType} without an android:permission attribute. Any installed app can invoke or send intents to this component.`;
      } else {
        riskLevel = 'Medium';
        note =
          'Additional exported Activity without permission guard. Review intent extras and deep-link URI handling to prevent intent redirection.';
      }

      exportedComponents.push({
        type: compType,
        name: compName,
        exportedReason,
        permission: permissionGuard,
        hasIntentFilter,
        intentActions: actions,
        isLauncher,
        riskLevel,
        note,
      });
    }
  }

  // Network security config check
  let netSecResult = {
    cleartextPermitted: false,
    trustsUserCerts: false,
    findings: [] as string[],
  };
  if (extracted.netSecBuf) {
    netSecResult = inspectNetworkSecurityConfig(extracted.netSecBuf);
  }

  // Security Findings & Deterministic Score Calculation
  const findings: SecurityFinding[] = [];
  let configScore = 0;
  let componentScore = 0;
  let permissionScoreRaw = 0;

  if (extracted.suspiciousEntries.length > 0) {
    configScore += 15;
    findings.push({
      id: 'zip-path-traversal',
      title: 'Suspicious Archive Entry Paths Detected',
      severity: 'High',
      category: 'Archive Integrity',
      evidence: `${extracted.suspiciousEntries.length} entry path(s) containing ".." or leading "/"`,
      explanation:
        'The APK ZIP directory contains relative parent traversal or absolute path characters in entry names.',
      whyItMatters:
        'Malformed ZIP paths can indicate tampering or Zip Slip payloads targeting unsafe archive extractors.',
      recommendation:
        'Inspect the build pipeline and reject APKs whose archive entries do not resolve strictly within the package root.',
      scoreImpact: 15,
    });
  }

  if (debuggable) {
    configScore += 25;
    findings.push({
      id: 'manifest-debuggable',
      title: 'Application Is Debuggable (android:debuggable="true")',
      severity: 'High',
      category: 'Manifest Configuration',
      evidence: '<application android:debuggable="true">',
      explanation:
        'The AndroidManifest.xml enables debugging on the compiled application package.',
      whyItMatters:
        'An attacker with USB/ADB access or local tooling can attach a debugger (JDWP), inspect memory, bypass authentication checks, and extract app secrets.',
      recommendation:
        'Ensure release builds explicitly set android:debuggable="false" or omit it so Gradle release variants disable debugging automatically.',
      scoreImpact: 25,
    });
  }

  const implicitCleartext =
    usesCleartextTraffic === null && targetSdkVersion !== null && targetSdkVersion <= 27 && !netSecAttr;
  if (usesCleartextTraffic === true || netSecResult.cleartextPermitted || implicitCleartext) {
    const pts = usesCleartextTraffic === true || netSecResult.cleartextPermitted ? 18 : 12;
    configScore += pts;
    findings.push({
      id: 'cleartext-traffic',
      title: 'Cleartext HTTP Network Traffic Permitted',
      severity: 'High',
      category: 'Network Security',
      evidence:
        usesCleartextTraffic === true
          ? 'android:usesCleartextTraffic="true"'
          : netSecResult.cleartextPermitted
            ? `${extracted.netSecPath || 'network_security_config'} allows cleartextTrafficPermitted="true"`
            : `targetSdkVersion=${targetSdkVersion} (Android <= 8.1 defaults cleartext traffic to true)`,
      explanation:
        'The application configuration permits unencrypted HTTP network connections instead of strictly enforcing HTTPS/TLS.',
      whyItMatters:
        'Unencrypted traffic on shared Wi-Fi or cellular networks can be eavesdropped or altered via Man-in-the-Middle (MitM) attacks.',
      recommendation:
        'Set android:usesCleartextTraffic="false" and configure a strict res/xml/network_security_config.xml enforcing HTTPS for all production domains.',
      scoreImpact: pts,
    });
  }

  if (netSecResult.trustsUserCerts) {
    configScore += 14;
    findings.push({
      id: 'user-ca-trust',
      title: 'Network Security Config Trusts User-Installed CAs',
      severity: 'Medium',
      category: 'Network Security',
      evidence: `${extracted.netSecPath || 'network_security_config.xml'} (<certificates src="user" />)`,
      explanation:
        'The network security configuration explicitly trusts user-installed Certificate Authorities in release configuration.',
      whyItMatters:
        'Trusting user CAs makes TLS interception easier on compromised devices or when debugging flags leak into production.',
      recommendation:
        'Restrict user CA trust strictly to <debug-overrides> blocks and trust only system CAs or pinned certificates in production.',
      scoreImpact: 14,
    });
  }

  const effectiveBackupAllowed =
    allowBackup === true || (allowBackup === null && (targetSdkVersion === null || targetSdkVersion < 31));
  if (effectiveBackupAllowed) {
    const pts = allowBackup === true ? 10 : 6;
    configScore += pts;
    findings.push({
      id: 'allow-backup',
      title: 'Application Data Backup Enabled (android:allowBackup)',
      severity: 'Medium',
      category: 'Data Storage & Backup',
      evidence:
        allowBackup === true
          ? '<application android:allowBackup="true">'
          : 'android:allowBackup not set (defaults to true for legacy compatibility)',
      explanation:
        'Android Auto Backup or ADB backup may back up SharedPreferences, local SQLite databases, and private app files.',
      whyItMatters:
        'If sensitive tokens or session data are stored unencrypted in app storage, local backups could expose them.',
      recommendation:
        'Set android:allowBackup="false" for security-sensitive apps, or configure android:fullBackupContent / dataExtractionRules to exclude sensitive files.',
      scoreImpact: pts,
    });
  }

  if (signingSchemes.length === 0) {
    configScore += 20;
    findings.push({
      id: 'unsigned-apk',
      title: 'No Standard APK Signature Detected',
      severity: 'High',
      category: 'Code Signing',
      evidence: 'No META-INF/*.RSA|DSA|EC certificate or APK Sig Block 42 found',
      explanation:
        'The package lacks recognizable v1 JAR or v2/v3 APK signing blocks.',
      whyItMatters:
        'Unsigned APKs cannot be installed on standard Android devices and cannot prove publisher integrity.',
      recommendation:
        'Sign all release APKs using apksigner with APK Signature Scheme v2 and v3 enabled.',
      scoreImpact: 20,
    });
  } else if (!hasV2OrV3Sig) {
    configScore += 8;
    findings.push({
      id: 'v1-only-signature',
      title: 'Legacy v1-Only APK Signature',
      severity: 'Medium',
      category: 'Code Signing',
      evidence: 'META-INF v1 signature present without APK Signature Scheme v2/v3 block',
      explanation:
        'The APK appears signed only with legacy JAR v1 signing without whole-file APK Signature Scheme v2/v3 protection.',
      whyItMatters:
        'v1-only signatures do not protect all ZIP metadata headers against certain archive tampering techniques (such as Janus-style flaws on older Android versions).',
      recommendation:
        'Enable APK Signature Scheme v2 and v3 in Android Studio / apksigner release configuration.',
      scoreImpact: 8,
    });
  }

  if (targetSdkVersion !== null && targetSdkVersion < 30) {
    const pts = targetSdkVersion < 26 ? 10 : 6;
    configScore += pts;
    findings.push({
      id: 'outdated-target-sdk',
      title: `Outdated Target SDK Version (API ${targetSdkVersion})`,
      severity: targetSdkVersion < 26 ? 'Medium' : 'Low',
      category: 'Platform Hardening',
      evidence: `<uses-sdk android:targetSdkVersion="${targetSdkVersion}">`,
      explanation: `The app targets ${formatSdkLabel(targetSdkVersion)}, missing modern Android runtime security defaults.`,
      whyItMatters:
        'Modern targetSdk levels enforce scoped storage, stricter background location limits, mandatory android:exported declarations, and safer intent restrictions.',
      recommendation:
        'Update targetSdkVersion to API 34+ (Android 14/15) and verify runtime behavior against current platform security policies.',
      scoreImpact: pts,
    });
  }

  // Exported component findings
  const unguardedHighExported = exportedComponents.filter((c) => c.riskLevel === 'High');
  const unguardedMedExported = exportedComponents.filter((c) => c.riskLevel === 'Medium');

  if (unguardedHighExported.length > 0) {
    const pts = Math.min(25, unguardedHighExported.length * 8);
    componentScore += pts;
    findings.push({
      id: 'unguarded-exported-components',
      title: `${unguardedHighExported.length} Unguarded Exported Service/Receiver/Provider Component(s)`,
      severity: 'High',
      category: 'Attack Surface',
      evidence: unguardedHighExported
        .slice(0, 4)
        .map((c) => `${c.type}: ${c.name}`)
        .join(', '),
      explanation:
        'One or more background components (Service, BroadcastReceiver, or ContentProvider) are exported without an android:permission guard.',
      whyItMatters:
        'Any third-party app on the device can bind to, broadcast intents to, or query unguarded exported components, risking unauthorized actions or data leakage.',
      recommendation:
        'Set android:exported="false" for internal-only components, or require a signature-level android:permission on components intended for cross-app use.',
      scoreImpact: pts,
    });
  }

  if (unguardedMedExported.length > 0) {
    const pts = Math.min(10, unguardedMedExported.length * 3);
    componentScore += pts;
    findings.push({
      id: 'exported-activities',
      title: `${unguardedMedExported.length} Additional Exported Activity Component(s)`,
      severity: 'Medium',
      category: 'Attack Surface',
      evidence: unguardedMedExported
        .slice(0, 4)
        .map((c) => c.name)
        .join(', '),
      explanation:
        'Non-launcher activities are exported to external apps via explicit android:exported="true" or intent filters.',
      whyItMatters:
        'Exported activities (especially deep-link handlers) can expose internal screens or process untrusted intent extras if inputs are not validated.',
      recommendation:
        'Verify each exported activity genuinely needs external invocation and validate all incoming Intent extras and URI parameters.',
      scoreImpact: pts,
    });
  }

  // Contextual Permissions Finding
  const highPermList = permissions.filter((p) => p.tier === 'High');
  const medPermList = permissions.filter((p) => p.tier === 'Medium');
  for (const p of permissions) {
    permissionScoreRaw += p.scoreImpact;
  }
  const permissionScore = Math.min(28, permissionScoreRaw);

  if (highPermList.length > 0 || medPermList.length > 0) {
    const severity = highPermList.length >= 2 ? 'High' : highPermList.length === 1 || medPermList.length >= 3 ? 'Medium' : 'Low';
    findings.push({
      id: 'sensitive-permissions-review',
      title: `Sensitive Permissions Require Contextual Review (${highPermList.length} High-Impact, ${medPermList.length} Medium-Impact)`,
      severity,
      category: 'Permissions & Privacy',
      evidence: [...highPermList, ...medPermList]
        .slice(0, 6)
        .map((p) => p.shortName)
        .join(', '),
      explanation:
        'The manifest requests dangerous or special Android permissions that grant access to sensitive user data or system capabilities.',
      whyItMatters:
        'Requesting sensitive permissions is not automatically a vulnerability if justified by core functionality, but unnecessary or unguarded permissions expand privacy impact and abuse surface.',
      recommendation:
        'Audit each sensitive permission against core product features, migrate to least-privilege APIs (such as Photo Picker or SMS Retriever), and verify runtime permission disclosures.',
      scoreImpact: permissionScore,
    });
  }

  // Informational positive/baseline finding if clean
  if (findings.length === 0) {
    findings.push({
      id: 'baseline-clean',
      title: 'No High-Risk Manifest Misconfigurations Detected',
      severity: 'Info',
      category: 'Baseline Check',
      evidence: `Package ${packageName} (${formatSdkLabel(targetSdkVersion)})`,
      explanation:
        'Static manifest inspection found debuggable disabled, no explicit cleartext traffic flag, and no unguarded exported background components.',
      whyItMatters:
        'A clean manifest reduces local attack surface, though static manifest checks do not inspect runtime logic inside DEX bytecode or native libraries.',
      recommendation:
        'Complement manifest review with DEX/source code review and dynamic testing on a test device.',
      scoreImpact: 0,
    });
  }

  // Sort findings by severity
  const sevRank: Record<SecurityFinding['severity'], number> = {
    High: 0,
    Medium: 1,
    Low: 2,
    Info: 3,
  };
  findings.sort((a, b) => sevRank[a.severity] - sevRank[b.severity]);

  const cappedConfigScore = Math.min(50, configScore);
  const cappedComponentScore = Math.min(25, componentScore);
  const riskScore = Math.min(100, Math.max(0, cappedConfigScore + cappedComponentScore + permissionScore));

  let riskLevel: RiskLevel = 'Low Risk';
  if (riskScore >= 60) {
    riskLevel = 'High Risk';
  } else if (riskScore >= 30) {
    riskLevel = 'Medium Risk';
  }

  const scoreBreakdown: ScoreBreakdownItem[] = [
    {
      category: 'Manifest & Transport Security',
      points: cappedConfigScore,
      maxPoints: 50,
      summary: 'Debuggable flag, cleartext traffic, backup rules, signing scheme, and SDK targets.',
    },
    {
      category: 'Exported Attack Surface',
      points: cappedComponentScore,
      maxPoints: 25,
      summary: 'Unguarded exported activities, services, broadcast receivers, and content providers.',
    },
    {
      category: 'Sensitive Permissions Context',
      points: permissionScore,
      maxPoints: 28,
      summary: 'Weighted review of dangerous and special permissions declared in manifest.',
    },
  ];

  const recommendations = Array.from(
    new Set(findings.filter((f) => f.severity !== 'Info').map((f) => f.recommendation)),
  );
  if (recommendations.length === 0) {
    recommendations.push(
      'Maintain current manifest hardening (debuggable=false, HTTPS-only transport, minimal exported surface) and perform periodic source/DEX audits.',
    );
  }

  return {
    id: crypto.randomUUID(),
    analyzedAt: new Date().toISOString(),
    metadata: {
      filename: originalFilename,
      fileSize,
      sha256,
      appName,
      packageName,
      versionName,
      versionCode,
      minSdkVersion,
      targetSdkVersion,
      minSdkLabel: formatSdkLabel(minSdkVersion),
      targetSdkLabel: formatSdkLabel(targetSdkVersion),
      debuggable,
      allowBackup,
      usesCleartextTraffic,
      networkSecurityConfig: extracted.netSecPath || netSecAttr,
      networkSecurityFindings: netSecResult.findings,
      signingSchemes,
      dexCount: extracted.dexCount,
      nativeAbis: extracted.nativeAbis,
      totalEntries: extracted.totalEntries,
      packageFormat: 'APK',
    },
    riskScore,
    riskLevel,
    scoreBreakdown,
    permissions,
    exportedComponents,
    componentTotals,
    findings,
    recommendations,
  };
}

interface XapkManifestJson {
  package_name?: string;
  name?: string;
  split_apks?: Array<{ file?: string; id?: string }>;
}

const KNOWN_SPLIT_ABIS: Record<string, string> = {
  arm64_v8a: 'arm64-v8a',
  armeabi_v7a: 'armeabi-v7a',
  armeabi: 'armeabi',
  x86_64: 'x86_64',
  x86: 'x86',
};

function inferAbisFromSplitNames(apkNames: string[]): string[] {
  const abis = new Set<string>();
  for (const name of apkNames) {
    const base = path.basename(name).toLowerCase();
    for (const [token, abi] of Object.entries(KNOWN_SPLIT_ABIS)) {
      if (base.includes(token)) {
        abis.add(abi);
      }
    }
  }
  return Array.from(abis).sort();
}

function streamZipEntryToTempFile(
  zipfile: yauzl.ZipFile,
  entry: yauzl.Entry,
  destPath: string,
  maxBytes: number,
): Promise<number> {
  return new Promise((resolve, reject) => {
    if (entry.uncompressedSize > maxBytes) {
      reject(
        new ApkValidationError(
          `Embedded base APK (${entry.fileName}) exceeds safe extraction limit.`,
        ),
      );
      return;
    }

    zipfile.openReadStream(entry, (err, readStream) => {
      if (err || !readStream) {
        reject(err || new Error('Failed to stream embedded APK from XAPK bundle.'));
        return;
      }

      const writeStream = fs.createWriteStream(destPath, { flags: 'wx' });
      let total = 0;
      let aborted = false;

      const fail = (error: Error) => {
        if (aborted) return;
        aborted = true;
        readStream.destroy();
        writeStream.destroy();
        reject(error);
      };

      readStream.on('data', (chunk: Buffer) => {
        total += chunk.length;
        if (total > maxBytes) {
          fail(
            new ApkValidationError(
              'Embedded APK exceeded the 150 MB maximum decompressed size cap.',
            ),
          );
        }
      });

      readStream.on('error', (e) => fail(e));
      writeStream.on('error', (e) => fail(e));
      writeStream.on('finish', () => {
        if (!aborted) resolve(total);
      });

      readStream.pipe(writeStream);
    });
  });
}

async function extractPrimaryApkFromXapk(
  xapkPath: string,
  tempDir: string,
): Promise<{
  baseApkTempPath: string;
  baseApkSize: number;
  splitApkNames: string[];
  xapkManifest: XapkManifestJson | null;
  suspiciousEntries: string[];
  totalEntries: number;
}> {
  const scan = await new Promise<{
    apkEntries: Array<{ fileName: string; size: number }>;
    xapkManifest: XapkManifestJson | null;
    suspiciousEntries: string[];
    totalEntries: number;
  }>((resolve, reject) => {
    yauzl.open(xapkPath, { lazyEntries: true, validateEntrySizes: true }, (err, zipfile) => {
      if (err || !zipfile) {
        reject(
          new ApkValidationError(
            'Unable to parse XAPK archive. The file may be corrupted or not a valid ZIP bundle.',
          ),
        );
        return;
      }

      const apkEntries: Array<{ fileName: string; size: number }> = [];
      let xapkManifest: XapkManifestJson | null = null;
      const suspiciousEntries: string[] = [];
      let totalEntries = 0;
      let settled = false;

      const fail = (error: Error) => {
        if (settled) return;
        settled = true;
        try {
          zipfile.close();
        } catch {
          // ignore
        }
        reject(error);
      };

      zipfile.on('error', () => {
        fail(
          new ApkValidationError(
            'Malformed ZIP structure detected inside XAPK bundle. Analysis safely aborted.',
          ),
        );
      });

      zipfile.on('entry', (entry: yauzl.Entry) => {
        totalEntries++;
        if (totalEntries > MAX_ZIP_ENTRIES) {
          fail(new ApkValidationError('XAPK entry count exceeds safety limit.'));
          return;
        }

        const name = entry.fileName;
        if (name.includes('..') || name.startsWith('/')) {
          suspiciousEntries.push(name);
        }

        if (name.toLowerCase().endsWith('.apk') && !name.endsWith('/')) {
          apkEntries.push({ fileName: name, size: entry.uncompressedSize });
          zipfile.readEntry();
          return;
        }

        if (name === 'manifest.json' && !xapkManifest) {
          readZipEntryBuffer(zipfile, entry, MAX_XAPK_MANIFEST_BYTES)
            .then((buf) => {
              try {
                xapkManifest = JSON.parse(buf.toString('utf8')) as XapkManifestJson;
              } catch {
                // Non-fatal if XAPK manifest.json is malformed
              }
              zipfile.readEntry();
            })
            .catch(() => {
              zipfile.readEntry();
            });
          return;
        }

        zipfile.readEntry();
      });

      zipfile.on('end', () => {
        if (settled) return;
        settled = true;
        resolve({ apkEntries, xapkManifest, suspiciousEntries, totalEntries });
      });

      zipfile.readEntry();
    });
  });

  if (scan.apkEntries.length === 0) {
    throw new ApkValidationError(
      'No Android .apk package was found inside the uploaded .xapk bundle.',
    );
  }

  // Pick the base/primary APK inside the XAPK
  const manifestBaseFile = scan.xapkManifest?.split_apks?.find(
    (s) => s.id === 'base' && typeof s.file === 'string',
  )?.file;
  const manifestPkgApk = scan.xapkManifest?.package_name
    ? `${scan.xapkManifest.package_name}.apk`.toLowerCase()
    : null;

  let chosenName = scan.apkEntries[0].fileName;
  const byManifestBase = manifestBaseFile
    ? scan.apkEntries.find((e) => e.fileName === manifestBaseFile)
    : undefined;
  const byBaseName = scan.apkEntries.find(
    (e) => path.basename(e.fileName).toLowerCase() === 'base.apk',
  );
  const byPkgName = manifestPkgApk
    ? scan.apkEntries.find((e) => path.basename(e.fileName).toLowerCase() === manifestPkgApk)
    : undefined;
  const nonConfigApk = scan.apkEntries.find(
    (e) => !path.basename(e.fileName).toLowerCase().startsWith('config.'),
  );

  if (byManifestBase) {
    chosenName = byManifestBase.fileName;
  } else if (byBaseName) {
    chosenName = byBaseName.fileName;
  } else if (byPkgName) {
    chosenName = byPkgName.fileName;
  } else if (nonConfigApk) {
    chosenName = nonConfigApk.fileName;
  }

  const baseApkTempPath = path.join(tempDir, `${crypto.randomUUID()}.xapk-base.apk.tmp`);

  const baseApkSize = await new Promise<number>((resolve, reject) => {
    yauzl.open(xapkPath, { lazyEntries: true, validateEntrySizes: true }, (err, zipfile) => {
      if (err || !zipfile) {
        reject(new ApkValidationError('Unable to reopen XAPK archive for base APK inspection.'));
        return;
      }

      let found = false;
      zipfile.on('error', () => {
        reject(new ApkValidationError('Failed while reading embedded APK from XAPK bundle.'));
      });

      zipfile.on('entry', (entry: yauzl.Entry) => {
        if (!found && entry.fileName === chosenName) {
          found = true;
          streamZipEntryToTempFile(zipfile, entry, baseApkTempPath, MAX_BASE_APK_BYTES)
            .then((bytes) => {
              zipfile.close();
              resolve(bytes);
            })
            .catch((streamErr) => {
              zipfile.close();
              reject(streamErr);
            });
          return;
        }
        zipfile.readEntry();
      });

      zipfile.on('end', () => {
        if (!found) {
          reject(new ApkValidationError('Could not locate base APK inside XAPK archive.'));
        }
      });

      zipfile.readEntry();
    });
  });

  return {
    baseApkTempPath,
    baseApkSize,
    splitApkNames: scan.apkEntries.map((e) => path.basename(e.fileName)),
    xapkManifest: scan.xapkManifest,
    suspiciousEntries: scan.suspiciousEntries,
    totalEntries: scan.totalEntries,
  };
}

export async function analyzePackageFile(
  filePath: string,
  originalFilename: string,
  fileSize: number,
  tempDir: string,
): Promise<ApkAnalysisReport> {
  const lower = originalFilename.toLowerCase();
  if (!lower.endsWith('.xapk')) {
    return analyzeApkFile(filePath, originalFilename, fileSize);
  }

  await verifyZipMagic(filePath);
  const outerSha256 = await computeSha256(filePath);
  const xapkInfo = await extractPrimaryApkFromXapk(filePath, tempDir);

  try {
    const report = await analyzeApkFile(
      xapkInfo.baseApkTempPath,
      originalFilename,
      xapkInfo.baseApkSize,
    );

    const inferredAbis = inferAbisFromSplitNames(xapkInfo.splitApkNames);
    const mergedAbis = Array.from(new Set([...report.metadata.nativeAbis, ...inferredAbis])).sort();

    if (
      xapkInfo.xapkManifest?.name &&
      report.metadata.appName === report.metadata.packageName
    ) {
      report.metadata.appName = xapkInfo.xapkManifest.name;
    }

    report.metadata.filename = originalFilename;
    report.metadata.fileSize = fileSize;
    report.metadata.sha256 = outerSha256;
    report.metadata.nativeAbis = mergedAbis;
    report.metadata.packageFormat = 'XAPK';
    report.metadata.xapkSplitCount = xapkInfo.splitApkNames.length;
    report.metadata.xapkSplits = xapkInfo.splitApkNames;

    if (xapkInfo.suspiciousEntries.length > 0 && !report.findings.some((f) => f.id === 'zip-path-traversal')) {
      report.findings.unshift({
        id: 'zip-path-traversal',
        title: 'Suspicious Archive Entry Paths Detected in XAPK Bundle',
        severity: 'High',
        category: 'Archive Integrity',
        evidence: `${xapkInfo.suspiciousEntries.length} entry path(s) containing ".." or leading "/"`,
        explanation:
          'The XAPK ZIP directory contains relative parent traversal or absolute path characters.',
        whyItMatters:
          'Malformed ZIP paths can indicate tampering or Zip Slip payloads targeting unsafe bundle installers.',
        recommendation:
          'Verify bundle provenance and reject archives whose entry paths escape the bundle root.',
        scoreImpact: 15,
      });
      report.riskScore = Math.min(100, report.riskScore + 15);
      report.riskLevel =
        report.riskScore >= 60 ? 'High Risk' : report.riskScore >= 30 ? 'Medium Risk' : 'Low Risk';
    }

    return report;
  } finally {
    const resolvedTemp = path.resolve(xapkInfo.baseApkTempPath);
    if (resolvedTemp.startsWith(path.resolve(tempDir) + path.sep)) {
      await fs.promises.unlink(resolvedTemp).catch(() => {});
    }
  }
}
