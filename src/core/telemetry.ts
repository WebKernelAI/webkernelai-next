import { Signer } from './signer';

export interface TelemetryRequestEvent {
  request_id: string;
  timestamp: string;
  method: string;
  host?: string;
  path: string;
  query_param_names?: string[];
  client_ip?: string;
  user_agent?: string;
  response_status?: number;
  duration_ms?: number;
  outcome: 'ALLOWED' | 'BLOCKED' | 'RATE_LIMITED' | 'CHALLENGED' | 'FLAGGED' | 'ERROR';
  matched_rule_ids?: string[];
  threat_category?: string;
  severity?: 'critical' | 'high' | 'medium' | 'low' | 'info';
  mitigation_action?: string;
  block_reason?: string;
  sdk_version?: string;
}

export interface TelemetrySecurityEvent {
  event_id: string;
  request_id?: string;
  threat_category: string;
  rule_id?: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  confidence?: number;
  source_ip?: string;
  target_endpoint?: string;
  detected_at: string;
  mitigation_action: string;
  description?: string;
}

export class TelemetryCollector {
  private requestBuffer: TelemetryRequestEvent[] = [];
  private eventBuffer: TelemetrySecurityEvent[] = [];
  private flushing = false;
  private readonly maxBuffer = 200;
  private readonly flushThreshold = 25;
  private readonly apiUrl: string;
  private readonly siteId: string;
  private readonly secretKey: string;

  constructor(apiUrl: string, siteId: string, secretKey: string) {
    this.apiUrl = apiUrl.replace(/\/+$/, '');
    this.siteId = siteId;
    this.secretKey = secretKey;
  }

  recordRequest(req: TelemetryRequestEvent): void {
    if (!this.apiUrl || !this.siteId || !this.secretKey) return;
    if (this.requestBuffer.length >= this.maxBuffer) {
      this.requestBuffer.shift();
    }
    this.requestBuffer.push(req);
    // Blocked and rate-limited requests go out at once, like the PHP SDK: serverless and edge
    // instances are short-lived, so waiting for a full buffer could lose them.
    if (req.outcome !== 'ALLOWED' || this.requestBuffer.length >= this.flushThreshold) {
      void this.flush();
    }
  }

  recordSecurityEvent(evt: TelemetrySecurityEvent): void {
    if (!this.apiUrl || !this.siteId || !this.secretKey) return;
    if (this.eventBuffer.length >= this.maxBuffer) {
      this.eventBuffer.shift();
    }
    this.eventBuffer.push(evt);
    // Priority flush for security events
    void this.flush();
  }

  async flush(): Promise<void> {
    if (this.flushing || (this.requestBuffer.length === 0 && this.eventBuffer.length === 0)) {
      return;
    }
    this.flushing = true;
    const requests = this.requestBuffer.splice(0, 100);
    const security_events = this.eventBuffer.splice(0, 100);

    try {
      const bodyStr = JSON.stringify({ requests, security_events });
      const timestamp = Math.floor(Date.now() / 1000).toString();
      const nonce = Signer.generateNonce(32);
      const path = '/api/v1/security/telemetry/ingest';
      // The ingest endpoint verifies METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256(body), the same
      // string the PHP SDK and WordPress plugin sign.
      const bodyHash = await Signer.sha256(bodyStr);
      const signature = await Signer.hmacHex(
        `POST\n${path}\n${timestamp}\n${nonce}\n${bodyHash}`,
        this.secretKey
      );

      await fetch(`${this.apiUrl}${path}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-WebKernelAI-Site-ID': this.siteId,
          'X-WebKernelAI-Timestamp': timestamp,
          'X-WebKernelAI-Nonce': nonce,
          'X-WebKernelAI-Signature': signature,
          'X-WebKernelAI-Integration': 'nextjs_sdk',
        },
        body: bodyStr,
      });
    } catch {
      // Never block or crash the protected Next.js app if telemetry fails
    } finally {
      this.flushing = false;
    }
  }
}
