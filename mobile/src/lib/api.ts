// Typed client for the Privacy Trace Scanner server API.

export type AuthConfig = {
  name: string;
  version: string;
  mode: 'server' | 'local';
  password_login: boolean;
  sso: boolean;
  sso_name: string;
};

export type User = { id: string; email: string; name: string; role: 'admin' | 'user' };

export type TokenResponse = { token: string; expires_at: string; user: User };

export type Scanner = {
  name: string;
  title: string;
  description: string;
  target_kind: 'username' | 'domain' | 'email' | 'file';
};

export type Severity = 'info' | 'low' | 'medium' | 'high';

export type Finding = {
  category: string;
  title: string;
  value: string;
  severity: Severity;
  source_url?: string | null;
  raw?: Record<string, unknown>;
};

export type ScanStatus = 'queued' | 'running' | 'succeeded' | 'failed';

export type ScanJob = {
  id: string;
  scanner: string;
  target: string;
  label: string;
  purpose: string;
  status: ScanStatus;
  error: string | null;
  result: { findings: Finding[]; errors: string[] } | null;
  created_at: string;
  finished_at: string | null;
};

export type RemovalStatus = {
  dry_run: boolean;
  smtp_configured: boolean;
  imap_configured: boolean;
  profile_encryption: boolean;
};

export type RemovalRequest = {
  id: string;
  broker_id: string;
  broker_name: string;
  ref: string;
  status: string;
  status_reason: string | null;
  method_type: string | null;
  law: string | null;
  sent_at: string | null;
  deadline_at: string | null;
  followup_count: number;
  open_tasks: number;
};

export type Campaign = {
  id: string;
  name: string;
  created_at: string;
  counts: Record<string, number>;
  requests?: RemovalRequest[] | null;
};

export type ManualTask = {
  id: string;
  request_id: string;
  broker_id: string;
  kind: string;
  status: string;
  title: string;
  instructions: string;
  url: string | null;
  values: Record<string, string>;
  created_at: string;
};

export type Address = {
  street?: string;
  city?: string;
  state?: string;
  postal_code?: string;
  country: string;
};

export type SubjectProfile = {
  first_name: string;
  last_name: string;
  emails: string[];
  phones: string[];
  addresses: Address[];
};

export type UploadFile = { uri: string; name: string; mimeType?: string | null };

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

function errorMessage(status: number, body: unknown): string {
  const detail = (body as { detail?: unknown } | null)?.detail;
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail) && detail.length) {
    // FastAPI validation errors
    return detail
      .map((d: { loc?: unknown[]; msg?: string }) => {
        const field = d.loc?.filter((p) => p !== 'body').join('.');
        return field ? `${field}: ${d.msg}` : d.msg;
      })
      .join('\n');
  }
  if (status === 401) return 'Your session has ended. Please sign in again.';
  if (status === 403) return 'You do not have access to this.';
  if (status === 404) return 'Not found.';
  return `The server answered with an error (${status}).`;
}

export class Api {
  constructor(
    public baseUrl: string,
    public token: string | null = null,
    private onUnauthorized?: () => void,
  ) {}

  async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers = new Headers(init.headers);
    headers.set('Accept', 'application/json');
    if (this.token) headers.set('Authorization', `Bearer ${this.token}`);
    if (init.body && typeof init.body === 'string') headers.set('Content-Type', 'application/json');

    let res: Response;
    try {
      res = await fetch(this.baseUrl + path, { ...init, headers, credentials: 'omit' });
    } catch {
      throw new ApiError(0, 'Could not reach the server. Check the address and your connection.');
    }
    const text = await res.text();
    let body: unknown = null;
    if (text) {
      try {
        body = JSON.parse(text);
      } catch {
        body = null;
      }
    }
    if (!res.ok) {
      if (res.status === 401 && this.token) this.onUnauthorized?.();
      throw new ApiError(res.status, errorMessage(res.status, body));
    }
    return body as T;
  }

  private post<T>(path: string, data?: unknown): Promise<T> {
    return this.request<T>(path, {
      method: 'POST',
      body: data === undefined ? undefined : JSON.stringify(data),
    });
  }

  // ---- auth
  config() {
    return this.request<AuthConfig>('/api/auth/config');
  }
  passwordLogin(email: string, password: string, device_name: string) {
    return this.post<TokenResponse>('/api/auth/token', { email, password, device_name });
  }
  exchangeCode(code: string, code_verifier: string, device_name: string) {
    return this.post<TokenResponse>('/api/auth/mobile/exchange', {
      code,
      code_verifier,
      device_name,
    });
  }
  logout() {
    return this.post<void>('/api/auth/logout');
  }
  me() {
    return this.request<User>('/api/me');
  }

  // ---- scans
  scanners() {
    return this.request<Scanner[]>('/api/scanners');
  }
  scans() {
    return this.request<ScanJob[]>('/api/scans');
  }
  scan(id: string) {
    return this.request<ScanJob>(`/api/scans/${encodeURIComponent(id)}`);
  }
  startScan(scanner: string, target: string, purpose: string) {
    return this.post<ScanJob>('/api/scans', { scanner, target, purpose });
  }
  uploadScan(file: UploadFile, purpose: string, scanner = 'metadata') {
    const form = new FormData();
    // React Native's FormData takes {uri, name, type} for files.
    form.append('file', {
      uri: file.uri,
      name: file.name,
      type: file.mimeType || 'application/octet-stream',
    } as unknown as Blob);
    form.append('purpose', purpose);
    form.append('scanner', scanner);
    return this.request<ScanJob>('/api/scans/upload', { method: 'POST', body: form });
  }

  // ---- data removal
  removalStatus() {
    return this.request<RemovalStatus>('/removal/api/status');
  }
  campaigns() {
    return this.request<Campaign[]>('/removal/api/campaigns');
  }
  campaign(id: string) {
    return this.request<Campaign>(`/removal/api/campaigns/${encodeURIComponent(id)}`);
  }
  createCampaign(name: string, profile: SubjectProfile) {
    return this.post<Campaign>('/removal/api/campaigns', { name, profile, start: true });
  }
  runCampaign(id: string) {
    return this.post<{ queued: boolean }>(`/removal/api/campaigns/${encodeURIComponent(id)}/run`);
  }
  retryRequest(id: string) {
    return this.post<{ queued: boolean }>(`/removal/api/requests/${encodeURIComponent(id)}/retry`);
  }
  tasks() {
    return this.request<ManualTask[]>('/removal/api/tasks');
  }
  finishTask(id: string, outcome: 'submitted' | 'completed' | 'dismissed') {
    return this.post<void>(`/removal/api/tasks/${encodeURIComponent(id)}`, { outcome });
  }
}
