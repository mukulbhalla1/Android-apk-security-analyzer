import type { PermissionAnalysis, PermissionTier } from '../src/types/analysis.ts';

interface PermissionCatalogEntry {
  tier: PermissionTier;
  category: string;
  description: string;
  contextualNote: string;
  scoreImpact: number;
}

const CATALOG: Record<string, PermissionCatalogEntry> = {
  READ_SMS: {
    tier: 'High',
    category: 'SMS & Messaging',
    description: 'Allows the application to read SMS messages stored on the device.',
    contextualNote:
      'Legitimate for SMS clients or OTP auto-fill helpers (though SMS Retriever API is preferred); risky if requested by unrelated utilities because it exposes two-factor codes and private texts.',
    scoreImpact: 6,
  },
  RECEIVE_SMS: {
    tier: 'High',
    category: 'SMS & Messaging',
    description: 'Allows the application to monitor and process incoming SMS messages.',
    contextualNote:
      'Requires justification against core app features. Apps using SMS OTP verification should migrate to Google Play SMS Retriever API to avoid broad SMS access.',
    scoreImpact: 5,
  },
  SEND_SMS: {
    tier: 'High',
    category: 'SMS & Messaging',
    description: 'Allows the application to send SMS messages without user intervention.',
    contextualNote:
      'High abuse potential for toll fraud or phishing if misused. Verify that sending SMS is an explicit user-initiated workflow.',
    scoreImpact: 6,
  },
  READ_CALL_LOG: {
    tier: 'High',
    category: 'Call & Telephony',
    description: 'Allows reading incoming and outgoing call history.',
    contextualNote:
      'Restricted by Google Play policy to default dialers and caller-ID apps. Any other app requesting call log access warrants careful review.',
    scoreImpact: 5,
  },
  WRITE_CALL_LOG: {
    tier: 'High',
    category: 'Call & Telephony',
    description: 'Allows modifying or deleting entries in the device call log.',
    contextualNote:
      'Rarely needed outside system dialer replacements; verify whether call log modification is genuinely required.',
    scoreImpact: 5,
  },
  REQUEST_INSTALL_PACKAGES: {
    tier: 'High',
    category: 'App Installation',
    description: 'Allows the application to prompt installation of external APK packages.',
    contextualNote:
      'Expected for app stores or enterprise MDM clients, but a major risk indicator in regular consumer apps because it enables secondary payload delivery.',
    scoreImpact: 6,
  },
  SYSTEM_ALERT_WINDOW: {
    tier: 'High',
    category: 'UI Overlay',
    description: 'Allows drawing overlay windows on top of other running applications.',
    contextualNote:
      'Used legitimately by screen recorders, chat heads, or accessibility tools, but can enable tapjacking or credential overlay phishing if abused.',
    scoreImpact: 5,
  },
  BIND_ACCESSIBILITY_SERVICE: {
    tier: 'High',
    category: 'Accessibility',
    description: 'Allows binding to Android accessibility services capable of reading screen content.',
    contextualNote:
      'Powerful capability intended strictly for assistive technologies. Verify strong user disclosure and minimal data collection.',
    scoreImpact: 6,
  },
  MANAGE_EXTERNAL_STORAGE: {
    tier: 'High',
    category: 'Device Storage',
    description: 'Grants broad read and write access across all shared storage directories.',
    contextualNote:
      'Appropriate for file managers or backup utilities; most apps should use scoped storage or the MediaStore/SAF picker instead.',
    scoreImpact: 5,
  },
  ACCESS_BACKGROUND_LOCATION: {
    tier: 'High',
    category: 'Location',
    description: 'Allows continuous location access even when the app is closed or backgrounded.',
    contextualNote:
      'Justified for navigation, fitness tracking, or geofencing; otherwise violates least-privilege privacy expectations.',
    scoreImpact: 5,
  },
  READ_CONTACTS: {
    tier: 'Medium',
    category: 'Contacts & Identity',
    description: 'Allows reading the user address book and contact metadata.',
    contextualNote:
      'Normal for messaging or social apps that match contacts; confirm whether contacts are uploaded off-device and if a contact picker could be used instead.',
    scoreImpact: 3,
  },
  WRITE_CONTACTS: {
    tier: 'Medium',
    category: 'Contacts & Identity',
    description: 'Allows creating, modifying, or deleting device contacts.',
    contextualNote:
      'Verify that contact modification is an explicit, user-triggered action.',
    scoreImpact: 3,
  },
  RECORD_AUDIO: {
    tier: 'Medium',
    category: 'Camera & Microphone',
    description: 'Allows capturing audio from the device microphone.',
    contextualNote:
      'Expected in voice notes, calls, or media apps. Confirm runtime permission prompts and foreground service indicators on Android 14+.',
    scoreImpact: 3,
  },
  CAMERA: {
    tier: 'Medium',
    category: 'Camera & Microphone',
    description: 'Allows capturing photos and video via device cameras.',
    contextualNote:
      'Common for QR scanners, profile photos, and video calls. Review whether system camera intents could replace direct CAMERA permission.',
    scoreImpact: 3,
  },
  ACCESS_FINE_LOCATION: {
    tier: 'Medium',
    category: 'Location',
    description: 'Allows access to precise GPS and Wi-Fi location coordinates.',
    contextualNote:
      'Appropriate for maps, delivery, or local search; consider ACCESS_COARSE_LOCATION if city-level accuracy is sufficient.',
    scoreImpact: 3,
  },
  ACCESS_COARSE_LOCATION: {
    tier: 'Medium',
    category: 'Location',
    description: 'Allows approximate location derived from network sources.',
    contextualNote:
      'Lower privacy impact than precise GPS, though still requires clear runtime user consent.',
    scoreImpact: 2,
  },
  READ_PHONE_STATE: {
    tier: 'Medium',
    category: 'Call & Telephony',
    description: 'Allows reading phone state, carrier info, and device identifiers on older SDKs.',
    contextualNote:
      'Often requested by legacy analytics SDKs. Ensure non-resettable hardware IDs are not used for tracking.',
    scoreImpact: 2,
  },
  CALL_PHONE: {
    tier: 'Medium',
    category: 'Call & Telephony',
    description: 'Allows initiating phone calls directly without opening the dialer confirmation.',
    contextualNote:
      'Prefer ACTION_DIAL intent when possible so the user confirms every call.',
    scoreImpact: 3,
  },
  QUERY_ALL_PACKAGES: {
    tier: 'Medium',
    category: 'App Inventory',
    description: 'Allows querying the full list of applications installed on the device.',
    contextualNote:
      'Broad visibility into installed apps can be used for profiling; prefer targeted <queries> declarations in AndroidManifest.xml.',
    scoreImpact: 3,
  },
  READ_EXTERNAL_STORAGE: {
    tier: 'Medium',
    category: 'Device Storage',
    description: 'Allows reading shared external storage files (deprecated on Android 13+).',
    contextualNote:
      'Review whether granular media permissions (READ_MEDIA_IMAGES) or Storage Access Framework can replace broad storage access.',
    scoreImpact: 2,
  },
  WRITE_EXTERNAL_STORAGE: {
    tier: 'Medium',
    category: 'Device Storage',
    description: 'Allows writing to shared external storage (legacy scoped-storage bypass on older APIs).',
    contextualNote:
      'Set android:maxSdkVersion="28" or "29" if only needed for legacy Android versions.',
    scoreImpact: 2,
  },
  WRITE_SETTINGS: {
    tier: 'Medium',
    category: 'System Configuration',
    description: 'Allows modifying global system settings such as brightness or ringtone.',
    contextualNote:
      'Requires special user approval in Settings; confirm necessity for core functionality.',
    scoreImpact: 3,
  },
  RECEIVE_BOOT_COMPLETED: {
    tier: 'Standard',
    category: 'Background Lifecycle',
    description: 'Allows the app to run background initialization after device reboot.',
    contextualNote:
      'Common for alarms, messaging sync, and reminders; verify it is not abused for persistent background tracking.',
    scoreImpact: 1,
  },
  INTERNET: {
    tier: 'Standard',
    category: 'Network',
    description: 'Allows opening network sockets and communicating over the internet.',
    contextualNote:
      'Standard for connected apps. Security depends on enforcing HTTPS/TLS rather than cleartext traffic.',
    scoreImpact: 0,
  },
  ACCESS_NETWORK_STATE: {
    tier: 'Standard',
    category: 'Network',
    description: 'Allows checking whether Wi-Fi or cellular connectivity is available.',
    contextualNote: 'Benign diagnostic capability used for offline-aware networking.',
    scoreImpact: 0,
  },
};

export function classifyPermission(fullPermission: string): PermissionAnalysis {
  const trimmed = fullPermission.trim();
  const shortName = trimmed.includes('.') ? trimmed.split('.').pop() || trimmed : trimmed;
  const entry = CATALOG[shortName];

  if (entry) {
    return {
      name: trimmed,
      shortName,
      tier: entry.tier,
      category: entry.category,
      description: entry.description,
      contextualNote: entry.contextualNote,
      scoreImpact: entry.scoreImpact,
    };
  }

  return {
    name: trimmed,
    shortName,
    tier: 'Standard',
    category: trimmed.startsWith('android.permission.') ? 'Platform Permission' : 'Custom / Third-Party',
    description: trimmed.startsWith('android.permission.')
      ? 'Standard Android platform permission.'
      : 'Application-defined or third-party SDK permission.',
    contextualNote:
      'Review against the principle of least privilege to ensure only required capabilities are declared.',
    scoreImpact: 0,
  };
}
