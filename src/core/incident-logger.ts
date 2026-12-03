/**
 * incident-logger.ts
 *
 * Implements 72-Hour Security Incident Logging for DPBI notification compliance
 * under Section 8(6) of the DPDP Act 2023 & Rule 7 of the DPDP Rules 2025.
 */

export interface SecurityIncidentPayload {
  incidentType: 'UNAUTHORIZED_ACCESS' | 'DATA_LEAK' | 'CREDENTIAL_STUFFING' | 'AI_KERNEL_ANOMALY';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  affectedPrincipalsEstimate: number;
  description: string;
  remedialActions: string[];
  systemSource?: string;
}

export interface DPBIIncidentReport {
  reportId: string;
  incidentTimestamp: string;
  reportingWindowHours: 72;
  statutoryMandate: 'DPDPA_2023_SECTION_8_6_RULE_7';
  status: 'NOTIFICATION_PENDING_BOARD_DISPATCH' | 'LOGGED';
  incidentDetails: {
    type: string;
    severity: string;
    affectedPrincipalsEstimate: number;
    description: string;
    remedialActions: string[];
    source: string;
  };
}

/**
 * Creates a structured incident notification record conforming to Rule 7 reporting formats.
 */
export function createSecurityIncidentReport(payload: SecurityIncidentPayload): DPBIIncidentReport {
  const reportId = `DPBI-${Date.now().toString(36).toUpperCase()}-${Math.random().toString(36).substring(2, 7).toUpperCase()}`;

  return {
    reportId,
    incidentTimestamp: new Date().toISOString(),
    reportingWindowHours: 72,
    statutoryMandate: 'DPDPA_2023_SECTION_8_6_RULE_7',
    status: 'NOTIFICATION_PENDING_BOARD_DISPATCH',
    incidentDetails: {
      type: payload.incidentType,
      severity: payload.severity,
      affectedPrincipalsEstimate: payload.affectedPrincipalsEstimate,
      description: payload.description,
      remedialActions: payload.remedialActions,
      source: payload.systemSource || 'webkernelai-edge-runtime',
    },
  };
}
