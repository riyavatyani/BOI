/**
 * CyberShield Rule-Based Risk Scoring Engine
 *
 * Evaluates a raw report object and returns a score 0-100.
 * This score is computed BEFORE (and independent of) the AI assessment.
 */

const SCORING_CONFIG = {
  permissions: {
    // Dangerous permissions and their point values
    ACCESS_FINE_LOCATION: 5,
    ACCESS_COARSE_LOCATION: 3,
    READ_SMS: 10,
    SEND_SMS: 10,
    RECEIVE_SMS: 8,
    READ_CONTACTS: 8,
    WRITE_CONTACTS: 5,
    READ_CALL_LOG: 8,
    WRITE_CALL_LOG: 5,
    RECORD_AUDIO: 10,
    CAMERA: 5,
    READ_PHONE_STATE: 7,
    CALL_PHONE: 8,
    PROCESS_OUTGOING_CALLS: 7,
    READ_EXTERNAL_STORAGE: 4,
    WRITE_EXTERNAL_STORAGE: 4,
    GET_ACCOUNTS: 6,
    USE_BIOMETRIC: 3,
    RECEIVE_BOOT_COMPLETED: 4,
    SYSTEM_ALERT_WINDOW: 8,
    REQUEST_INSTALL_PACKAGES: 10,
    BIND_DEVICE_ADMIN: 15,
    BIND_ACCESSIBILITY_SERVICE: 12,
    READ_LOGS: 8,
    CHANGE_NETWORK_STATE: 3,
    INTERNET: 1,
    DISABLE_KEYGUARD: 8,
    MOUNT_UNMOUNT_FILESYSTEMS: 5,
  },
  behaviors: {
    // Behavior pattern keywords → points
    'root detection bypass': 20,
    'anti-debug': 15,
    'anti-emulator': 12,
    'dynamic code loading': 15,
    'reflection': 8,
    'native code execution': 12,
    'c2 communication': 20,
    'data exfiltration': 18,
    'sms interception': 15,
    'keylogging': 20,
    'screen capture': 12,
    'clipboard access': 8,
    'contact harvesting': 12,
    'location tracking': 10,
    'device fingerprinting': 8,
    'encryption': 5,
    'obfuscation': 10,
    'packed': 10,
    'dropper': 20,
    'ransomware': 25,
    'banking trojan': 25,
    'spyware': 20,
    'adware': 8,
  },
  secrets: {
    perSecret: 5,
    maxFromSecrets: 20,
  },
  certificateIssues: {
    perIssue: 5,
    maxFromCert: 15,
  },
  networkCalls: {
    perSuspicious: 4,
    maxFromNetwork: 20,
  },
};

/**
 * Compute rule-based score from a raw report object.
 * @param {Object} raw - deserialized pkl data
 * @returns {number} score 0-100
 */
function calculateRuleBasedScore(raw) {
  let score = 0;

  // 1. Permission scoring
  const permissions = raw.permissions || [];
  for (const perm of permissions) {
    const name = typeof perm === 'string' ? perm : perm.name || '';
    for (const [key, pts] of Object.entries(SCORING_CONFIG.permissions)) {
      if (name.toUpperCase().includes(key)) {
        score += pts;
        break;
      }
    }
  }

  // 2. Behavior scoring
  const behaviors = raw.suspicious_behaviors || raw.behaviors || [];
  for (const behavior of behaviors) {
    const text = (typeof behavior === 'string' ? behavior : behavior.description || '').toLowerCase();
    for (const [keyword, pts] of Object.entries(SCORING_CONFIG.behaviors)) {
      if (text.includes(keyword)) {
        score += pts;
        break;
      }
    }
  }

  // 3. Hardcoded secrets
  const secrets = raw.hardcoded_secrets || raw.secrets || [];
  const secretPoints = Math.min(
    secrets.length * SCORING_CONFIG.secrets.perSecret,
    SCORING_CONFIG.secrets.maxFromSecrets
  );
  score += secretPoints;

  // 4. Certificate issues
  const certInfo = raw.certificate_info || raw.certificate || {};
  const certIssues = certInfo.issues || [];
  const certPoints = Math.min(
    certIssues.length * SCORING_CONFIG.certificateIssues.perIssue,
    SCORING_CONFIG.certificateIssues.maxFromCert
  );
  score += certPoints;

  // 5. Suspicious network calls
  const networkCalls = raw.network_calls || raw.networkCalls || [];
  const suspiciousNet = networkCalls.filter(n => n.suspicious).length;
  const netPoints = Math.min(
    suspiciousNet * SCORING_CONFIG.networkCalls.perSuspicious,
    SCORING_CONFIG.networkCalls.maxFromNetwork
  );
  score += netPoints;

  // Cap at 100
  return Math.min(Math.round(score), 100);
}

/**
 * Return a detailed breakdown of score contributions.
 */
function getScoreBreakdown(raw) {
  const breakdown = {
    permissions: 0,
    behaviors: 0,
    secrets: 0,
    certificate: 0,
    network: 0,
    total: 0,
    matchedPermissions: [],
    matchedBehaviors: [],
  };

  const permissions = raw.permissions || [];
  for (const perm of permissions) {
    const name = typeof perm === 'string' ? perm : perm.name || '';
    for (const [key, pts] of Object.entries(SCORING_CONFIG.permissions)) {
      if (name.toUpperCase().includes(key)) {
        breakdown.permissions += pts;
        breakdown.matchedPermissions.push({ name, points: pts });
        break;
      }
    }
  }

  const behaviors = raw.suspicious_behaviors || raw.behaviors || [];
  for (const behavior of behaviors) {
    const text = (typeof behavior === 'string' ? behavior : behavior.description || '').toLowerCase();
    for (const [keyword, pts] of Object.entries(SCORING_CONFIG.behaviors)) {
      if (text.includes(keyword)) {
        breakdown.behaviors += pts;
        breakdown.matchedBehaviors.push({ keyword, points: pts });
        break;
      }
    }
  }

  const secrets = raw.hardcoded_secrets || raw.secrets || [];
  breakdown.secrets = Math.min(secrets.length * SCORING_CONFIG.secrets.perSecret, SCORING_CONFIG.secrets.maxFromSecrets);

  const certInfo = raw.certificate_info || raw.certificate || {};
  breakdown.certificate = Math.min(
    (certInfo.issues || []).length * SCORING_CONFIG.certificateIssues.perIssue,
    SCORING_CONFIG.certificateIssues.maxFromCert
  );

  const networkCalls = raw.network_calls || raw.networkCalls || [];
  breakdown.network = Math.min(
    networkCalls.filter(n => n.suspicious).length * SCORING_CONFIG.networkCalls.perSuspicious,
    SCORING_CONFIG.networkCalls.maxFromNetwork
  );

  breakdown.total = Math.min(
    Math.round(breakdown.permissions + breakdown.behaviors + breakdown.secrets + breakdown.certificate + breakdown.network),
    100
  );

  return breakdown;
}

module.exports = { calculateRuleBasedScore, getScoreBreakdown, SCORING_CONFIG };