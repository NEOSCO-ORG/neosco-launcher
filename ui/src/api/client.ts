import type {
  ActivityEntry,
  ApiErrorBody,
  AppMaintenance,
  AppRecord,
  AppStatusResponse,
  BackupPolicy,
  BackupRecord,
  BanEntry,
  DoctorReport,
  EnvironmentRecord,
  ErrorPageRecord,
  FleetNodeOverview,
  FleetNodeSummary,
  FleetOverviewSnapshot,
  InstalledArtifact,
  LauncherUpdateCheck,
  MaintenanceWindow,
  ObservabilityLiveResponse,
  PortCheckResult,
  PortMapResponse,
  ErrorPageDefaults,
  OracleDriverStatus,
  QueryResult,
  RelayConfig,
  RelayTokenMeta,
  ReleaseSourceSummary,
  SchemaTree,
  ScopedSecurityResponse,
  SecretMetadata,
  SecurityEventRecord,
  SecurityRuleRecord,
  SessionInfo,
  TwoFactorEnrollment,
  TwoFactorStatus,
  WebhookSummary,
} from './types';

export const API_BASE = '/neosco-launcher/api/v1';

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;

  constructor(status: number, body: ApiErrorBody) {
    super(body.message || `HTTP ${status}`);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = body.code || `HTTP_${status}`;
    this.details = body.details;
  }
}

export function buildApiPath(activeNodeId: string, apiSubPath: string): string {
  const clean = apiSubPath.startsWith('/') ? apiSubPath : `/${apiSubPath}`;
  if (!activeNodeId || activeNodeId === 'local') {
    return `${API_BASE}${clean}`;
  }
  return `${API_BASE}/fleet/nodes/${encodeURIComponent(activeNodeId)}/proxy${clean}`;
}

export class LauncherApiClient {
  readonly activeNodeId: string;

  constructor(activeNodeId = 'local') {
    this.activeNodeId = activeNodeId;
  }

  url(path: string, nodeOverride?: string): string {
    return buildApiPath(nodeOverride ?? this.activeNodeId, path);
  }

  private async request<T>(
    path: string,
    init?: RequestInit & { rawText?: boolean; forceLocal?: boolean },
  ): Promise<T> {
    const targetUrl = init?.forceLocal
      ? buildApiPath('local', path)
      : this.url(path);
    const headers = new Headers(init?.headers ?? {});
    if (
      init?.body &&
      typeof init.body === 'string' &&
      !headers.has('Content-Type')
    ) {
      headers.set('Content-Type', 'application/json');
    }

    const response = await fetch(targetUrl, {
      ...init,
      credentials: 'same-origin',
      headers,
    });

    if (!response.ok) {
      let body: ApiErrorBody = {
        code: `HTTP_${response.status}`,
        message: response.statusText || `Request failed (${response.status})`,
      };
      try {
        const parsed = (await response.json()) as Partial<ApiErrorBody>;
        if (parsed && typeof parsed === 'object') {
          body = {
            code: parsed.code ?? body.code,
            message: parsed.message ?? body.message,
            details: parsed.details,
          };
        }
      } catch {
        // Ignore non-JSON error body
      }
      throw new ApiClientError(response.status, body);
    }

    if (init?.rawText) {
      return (await response.text()) as unknown as T;
    }

    if (response.status === 204) {
      return undefined as unknown as T;
    }

    return (await response.json()) as T;
  }

  /**
   * Downloads a binary API response and saves it via a temporary object URL.
   * Errors surface as `ApiClientError` (a plain `<a href>` silently fails on 4xx/5xx, cannot send
   * a body, and does nothing for `target=_blank` inside the desktop webview).
   */
  async download(path: string, fallbackName: string, init?: RequestInit): Promise<string> {
    const headers = new Headers(init?.headers ?? {});
    if (init?.body && typeof init.body === 'string' && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    const response = await fetch(this.url(path), {
      ...init,
      credentials: 'same-origin',
      headers,
    });
    if (!response.ok) {
      let body: ApiErrorBody = {
        code: `HTTP_${response.status}`,
        message: response.statusText || `Download failed (${response.status})`,
      };
      try {
        const parsed = (await response.json()) as Partial<ApiErrorBody>;
        body = { ...body, ...parsed } as ApiErrorBody;
      } catch {
        // non-JSON error body
      }
      throw new ApiClientError(response.status, body);
    }
    const disposition = response.headers.get('Content-Disposition') ?? '';
    const match = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(disposition);
    const filename = match?.[1] ? decodeURIComponent(match[1]) : fallbackName;
    const blob = await response.blob();
    const objectUrl = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = objectUrl;
    anchor.download = filename;
    anchor.rel = 'noopener';
    anchor.style.display = 'none';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    // Revoking synchronously can cancel the download in some engines.
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 60_000);
    return filename;
  }

  openEventSource(path: string): EventSource {
    return new EventSource(this.url(path), { withCredentials: true });
  }

  // ---- Auth (always routed to hub/local session unless explicitly inspected) ----
  getSession(): Promise<SessionInfo> {
    return this.request<SessionInfo>('/auth/session', { forceLocal: true });
  }

  setupPassword(password: string): Promise<Record<string, unknown>> {
    return this.request('/auth/setup', {
      method: 'POST',
      body: JSON.stringify({ password }),
      forceLocal: true,
    });
  }

  login(payload: {
    password: string;
    totpCode?: string;
    recoveryCode?: string;
  }): Promise<{ authenticated?: boolean; totpRequired?: boolean }> {
    return this.request('/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
      forceLocal: true,
    });
  }

  logout(): Promise<void> {
    return this.request('/auth/logout', {
      method: 'POST',
      body: '{}',
      forceLocal: true,
    });
  }

  exchangeOneTimeToken(token: string): Promise<{ authenticated: boolean }> {
    return this.request('/auth/one-time-exchange', {
      method: 'POST',
      body: JSON.stringify({ token }),
      forceLocal: true,
    });
  }

  get2faStatus(): Promise<TwoFactorStatus> {
    return this.request('/auth/2fa', { forceLocal: true });
  }

  /** Starts a new (pending) TOTP enrollment; 2FA stays disabled until confirmed. */
  start2faEnrollment(): Promise<TwoFactorEnrollment> {
    return this.request('/auth/2fa', {
      method: 'POST',
      body: '{}',
      forceLocal: true,
    });
  }

  /** Confirms a pending enrollment (or verifies a code when 2FA is already enabled). */
  confirm2fa(code: string): Promise<TwoFactorStatus & { verified: boolean }> {
    return this.request('/auth/2fa', {
      method: 'POST',
      body: JSON.stringify({ code }),
      forceLocal: true,
    });
  }

  enroll2fa(payload: {
    action?: 'enroll' | 'confirm';
    code?: string;
  }): Promise<TwoFactorEnrollment | TwoFactorStatus> {
    return this.request('/auth/2fa', {
      method: 'POST',
      body: JSON.stringify(payload),
      forceLocal: true,
    });
  }

  /** Disables 2FA (requires a current or recovery code) or cancels a pending enrollment. */
  disable2fa(code?: string): Promise<TwoFactorStatus> {
    return this.request('/auth/2fa', {
      method: 'DELETE',
      body: JSON.stringify(code ? { code } : {}),
      forceLocal: true,
    });
  }

  // ---- Environments ----
  listEnvironments(): Promise<EnvironmentRecord[]> {
    return this.request('/environments');
  }

  createEnvironment(payload: {
    slug: string;
    alias?: string;
    displayName?: string;
    group?: string;
    domains?: string[];
    defaultApp?: string;
    channel?: string;
    canonicalDomainOnly?: boolean;
    publicStatusVisible?: boolean;
    desiredState?: string;
  }): Promise<EnvironmentRecord> {
    return this.request('/environments', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  updateEnvironment(
    slug: string,
    payload: Record<string, unknown>,
  ): Promise<EnvironmentRecord> {
    return this.request(`/environments/${encodeURIComponent(slug)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  }

  deleteEnvironment(slug: string): Promise<void> {
    return this.request(`/environments/${encodeURIComponent(slug)}`, {
      method: 'DELETE',
    });
  }

  envAction(
    slug: string,
    action: 'start' | 'stop' | 'restart',
  ): Promise<Record<string, unknown>> {
    return this.request(`/environments/${encodeURIComponent(slug)}/${action}`, {
      method: 'POST',
      body: '{}',
    });
  }

  cloneEnvironment(
    slug: string,
    payload: { targetSlug: string; targetAlias?: string; displayName?: string },
  ): Promise<Record<string, unknown>> {
    return this.request(`/environments/${encodeURIComponent(slug)}/clone`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  exportEnvironment(slug: string): Promise<Record<string, unknown>> {
    return this.request(`/environments/${encodeURIComponent(slug)}/export`);
  }

  importEnvironment(
    snapshot: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    return this.request('/environments/import', {
      method: 'POST',
      body: JSON.stringify(snapshot),
    });
  }

  listSecrets(slug: string): Promise<SecretMetadata[]> {
    return this.request(`/environments/${encodeURIComponent(slug)}/secrets`);
  }

  putSecret(slug: string, name: string, value: string): Promise<SecretMetadata> {
    return this.request(`/environments/${encodeURIComponent(slug)}/secrets`, {
      method: 'PUT',
      body: JSON.stringify({ name, value }),
    });
  }

  deleteSecret(slug: string, name: string): Promise<void> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/secrets?name=${encodeURIComponent(name)}`,
      { method: 'DELETE' },
    );
  }

  listEnvMaintenance(slug: string): Promise<MaintenanceWindow[]> {
    return this.request(`/environments/${encodeURIComponent(slug)}/maintenance`);
  }

  createEnvMaintenance(
    slug: string,
    payload: {
      startsAt: string;
      endsAt: string;
      message?: string;
      allowedIps?: string[];
    },
  ): Promise<MaintenanceWindow> {
    return this.request(`/environments/${encodeURIComponent(slug)}/maintenance`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  deleteEnvMaintenance(slug: string, id: string): Promise<void> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/maintenance?id=${encodeURIComponent(id)}`,
      { method: 'DELETE' },
    );
  }

  getEnvSecurity(slug: string): Promise<ScopedSecurityResponse> {
    return this.request(`/environments/${encodeURIComponent(slug)}/security`);
  }

  putEnvSecurity(
    slug: string,
    rules: Array<{
      id?: string;
      kind: string;
      overrideInherited: boolean;
      enabled: boolean;
      config: Record<string, unknown>;
    }>,
  ): Promise<Record<string, unknown>> {
    return this.request(`/environments/${encodeURIComponent(slug)}/security`, {
      method: 'PUT',
      body: JSON.stringify({ rules }),
    });
  }

  getEnvErrorPages(slug: string): Promise<ErrorPageRecord[]> {
    return this.request(`/environments/${encodeURIComponent(slug)}/error-pages`);
  }

  putEnvErrorPage(
    slug: string,
    payload: { statusCode: number; templateHtml: string },
  ): Promise<ErrorPageRecord> {
    return this.request(`/environments/${encodeURIComponent(slug)}/error-pages`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  }

  deleteEnvErrorPage(slug: string, statusCode: number): Promise<void> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/error-pages?statusCode=${statusCode}`,
      { method: 'DELETE' },
    );
  }

  // ---- Applications ----
  listApps(slug: string): Promise<AppRecord[]> {
    return this.request(`/environments/${encodeURIComponent(slug)}/apps`);
  }

  createApp(
    slug: string,
    payload: {
      name: string;
      alias?: string;
      displayName?: string;
      domains?: string[];
      kind: string;
      provider?: string;
      settings?: Record<string, unknown>;
      desiredState?: 'RUNNING' | 'STOPPED';
    },
  ): Promise<AppRecord> {
    return this.request(`/environments/${encodeURIComponent(slug)}/apps`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  updateApp(
    slug: string,
    name: string,
    payload: Record<string, unknown>,
  ): Promise<AppRecord> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}`,
      {
        method: 'PUT',
        body: JSON.stringify(payload),
      },
    );
  }

  deleteApp(slug: string, name: string): Promise<void> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}`,
      { method: 'DELETE' },
    );
  }

  appStatus(slug: string, name: string): Promise<AppStatusResponse> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/status`,
    );
  }

  appAction(
    slug: string,
    name: string,
    action: 'start' | 'stop' | 'restart',
  ): Promise<Record<string, unknown>> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/${action}`,
      { method: 'POST', body: '{}' },
    );
  }

  reloadApp(
    slug: string,
    name: string,
    confirmDowntime = false,
  ): Promise<Record<string, unknown>> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/reload`,
      {
        method: 'POST',
        body: JSON.stringify({ confirmDowntime }),
      },
    );
  }

  updateAppRelease(
    slug: string,
    name: string,
    payload: {
      version?: string;
      releaseSource?: string;
      confirmDowntime?: boolean;
      localArchivePath?: string;
    },
  ): Promise<Record<string, unknown>> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/update`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    );
  }

  rollbackApp(
    slug: string,
    name: string,
    payload: { targetVersion?: string; force?: boolean; confirmDowntime?: boolean },
  ): Promise<Record<string, unknown>> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/rollback`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    );
  }

  getAppLogs(
    slug: string,
    name: string,
    lines = 200,
  ): Promise<{ lines: string[] }> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/logs?lines=${lines}`,
    );
  }

  getAppMaintenance(slug: string, name: string): Promise<AppMaintenance> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/maintenance`,
    );
  }

  putAppMaintenance(
    slug: string,
    name: string,
    payload: AppMaintenance,
  ): Promise<AppMaintenance> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/maintenance`,
      { method: 'PUT', body: JSON.stringify(payload) },
    );
  }

  getAppSecurity(slug: string, name: string): Promise<ScopedSecurityResponse> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/security`,
    );
  }

  putAppSecurity(
    slug: string,
    name: string,
    rules: Array<{
      id?: string;
      kind: string;
      overrideInherited: boolean;
      enabled: boolean;
      config: Record<string, unknown>;
    }>,
  ): Promise<Record<string, unknown>> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/security`,
      { method: 'PUT', body: JSON.stringify({ rules }) },
    );
  }

  getAppErrorPages(slug: string, name: string): Promise<ErrorPageRecord[]> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/error-pages`,
    );
  }

  putAppErrorPage(
    slug: string,
    name: string,
    payload: { statusCode: number; templateHtml: string },
  ): Promise<ErrorPageRecord> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/error-pages`,
      { method: 'PUT', body: JSON.stringify(payload) },
    );
  }

  deleteAppErrorPage(
    slug: string,
    name: string,
    statusCode: number,
  ): Promise<void> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/error-pages?statusCode=${statusCode}`,
      { method: 'DELETE' },
    );
  }

  // ---- DB Query & Backups ----
  getDbSchema(slug: string, name: string): Promise<SchemaTree> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/schema`,
    );
  }

  runDbQuery(
    slug: string,
    name: string,
    payload: { sql: string; allowWrite?: boolean; timeoutSeconds?: number },
    format?: 'csv',
  ): Promise<QueryResult | string> {
    const qs = format === 'csv' ? '?format=csv' : '';
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/query${qs}`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
        rawText: format === 'csv',
      },
    );
  }

  cancelDbQuery(
    slug: string,
    name: string,
    queryId: string,
  ): Promise<{ cancelled: boolean }> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/query/cancel`,
      { method: 'POST', body: JSON.stringify({ queryId }) },
    );
  }

  async listBackups(slug: string, name: string): Promise<BackupRecord[]> {
    // The engine wraps the list: `{ backups, policy, keyStatus }`.
    const res = await this.request<{ backups?: BackupRecord[] } | BackupRecord[]>(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/backups`,
    );
    return Array.isArray(res) ? res : (res.backups ?? []);
  }

  triggerBackup(
    slug: string,
    name: string,
    payload: { password?: string; encrypt?: boolean },
  ): Promise<BackupRecord> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/backup`,
      { method: 'POST', body: JSON.stringify(payload) },
    );
  }

  restoreBackup(
    slug: string,
    name: string,
    payload: { backupId: string; password?: string },
  ): Promise<Record<string, unknown>> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/restore`,
      { method: 'POST', body: JSON.stringify(payload) },
    );
  }

  unlockBackupKey(
    slug: string,
    name: string,
    password: string,
  ): Promise<Record<string, unknown>> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/backup/unlock`,
      { method: 'POST', body: JSON.stringify({ password }) },
    );
  }

  getBackupPolicy(slug: string, name: string): Promise<BackupPolicy> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/backup-policy`,
    );
  }

  putBackupPolicy(
    slug: string,
    name: string,
    payload: Partial<BackupPolicy>,
  ): Promise<BackupPolicy> {
    return this.request(
      `/environments/${encodeURIComponent(slug)}/apps/${encodeURIComponent(name)}/backup-policy`,
      { method: 'PUT', body: JSON.stringify(payload) },
    );
  }

  // ---- Releases & Drivers ----
  getReleaseOverview(): Promise<Record<string, unknown>> {
    return this.request('/release');
  }

  putReleaseConfig(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request('/release/config', {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  }

  listReleaseSources(): Promise<ReleaseSourceSummary[]> {
    return this.request('/release/sources');
  }

  upsertReleaseSource(
    name: string,
    payload: {
      url: string;
      repository?: string;
      /** Blank keeps the stored token. */
      readToken?: string;
      clearToken?: boolean;
      isDefault?: boolean;
    },
  ): Promise<ReleaseSourceSummary> {
    return this.request(`/release/sources/${encodeURIComponent(name)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  }

  deleteReleaseSource(name: string): Promise<void> {
    return this.request(`/release/sources/${encodeURIComponent(name)}`, {
      method: 'DELETE',
    });
  }

  testReleaseSource(name: string): Promise<{
    name: string;
    reachable: boolean;
    authenticated: boolean;
    statusCode: number;
    latencyMs: number;
    message: string;
  }> {
    return this.request(`/release/sources/${encodeURIComponent(name)}/test`, {
      method: 'POST',
      body: '{}',
    });
  }

  listArtifacts(environment?: string): Promise<InstalledArtifact[]> {
    const qs = environment ? `?environment=${encodeURIComponent(environment)}` : '';
    return this.request(`/release/artifacts${qs}`);
  }

  checkLauncherUpdate(): Promise<LauncherUpdateCheck> {
    return this.request('/release/update/check');
  }

  applyLauncherUpdate(manifestUrl?: string): Promise<Record<string, unknown>> {
    return this.request('/release/update/apply', {
      method: 'POST',
      body: JSON.stringify(manifestUrl ? { manifestUrl } : {}),
    });
  }

  getDrivers(): Promise<{ oracle: OracleDriverStatus }> {
    return this.request('/drivers');
  }

  async downloadOracleDriver(mirrorBaseUrl?: string): Promise<OracleDriverStatus> {
    const res = await this.request<{ oracle: OracleDriverStatus }>('/drivers', {
      method: 'POST',
      body: JSON.stringify(mirrorBaseUrl ? { baseUrlOverride: mirrorBaseUrl } : {}),
    });
    return res.oracle;
  }

  // ---- Security & SecOps ----
  getSecurityConfig(): Promise<Record<string, unknown>> {
    return this.request('/security');
  }

  putSecurityConfig(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request('/security', {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  }

  listSecurityRules(): Promise<SecurityRuleRecord[]> {
    return this.request('/security/rules');
  }

  upsertSecurityRule(rule: Partial<SecurityRuleRecord>): Promise<SecurityRuleRecord> {
    return this.request('/security/rules', {
      method: 'PUT',
      body: JSON.stringify(rule),
    });
  }

  deleteSecurityRule(id: string): Promise<void> {
    return this.request(`/security/rules?id=${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  }

  listBans(): Promise<BanEntry[]> {
    return this.request('/security/bans');
  }

  createBan(payload: {
    cidr: string;
    source?: 'manual';
    reason: string;
    expiresAt?: string | null;
  }): Promise<BanEntry> {
    return this.request('/security/bans', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  deleteBan(id: string): Promise<void> {
    return this.request(`/security/bans?id=${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  }

  listSecurityEvents(limit = 200): Promise<{ events: SecurityEventRecord[] }> {
    return this.request(`/security/events?limit=${limit}`);
  }

  getErrorPageDefaults(): Promise<ErrorPageDefaults> {
    return this.request('/security/error-pages/defaults');
  }

  listGlobalErrorPages(): Promise<ErrorPageRecord[]> {
    return this.request('/security/error-pages');
  }

  putGlobalErrorPage(payload: {
    statusCode: number;
    templateHtml: string;
  }): Promise<ErrorPageRecord> {
    return this.request('/security/error-pages', {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  }

  deleteGlobalErrorPage(statusCode: number): Promise<void> {
    return this.request(`/security/error-pages?statusCode=${statusCode}`, {
      method: 'DELETE',
    });
  }

  // ---- Observability & Alerts ----
  getObservability(): Promise<Record<string, unknown>> {
    return this.request('/observability');
  }

  putObservability(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request('/observability', {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  }

  getObservabilityLive(): Promise<ObservabilityLiveResponse> {
    return this.request('/observability/live');
  }

  getLogLevel(): Promise<{ level: string }> {
    return this.request('/logging/level');
  }

  putLogLevel(level: string): Promise<{ level: string }> {
    return this.request('/logging/level', {
      method: 'PUT',
      body: JSON.stringify({ level }),
    });
  }

  listWebhooks(): Promise<WebhookSummary[]> {
    return this.request('/alerts/webhooks');
  }

  putWebhook(
    name: string,
    payload: {
      kind: 'slack' | 'discord' | 'teams' | 'generic_json';
      /** Omit to keep the stored URL when updating. */
      url?: string;
      signingSecret?: string;
      events: string[];
      cooldownSeconds?: number;
      enabled?: boolean;
    },
  ): Promise<WebhookSummary> {
    return this.request(`/alerts/webhooks/${encodeURIComponent(name)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  }

  deleteWebhook(name: string): Promise<void> {
    return this.request(`/alerts/webhooks/${encodeURIComponent(name)}`, {
      method: 'DELETE',
    });
  }

  testWebhook(name: string): Promise<{ ok: boolean }> {
    return this.request(`/alerts/webhooks/${encodeURIComponent(name)}/test`, {
      method: 'POST',
      body: '{}',
    });
  }

  // ---- Fleet & Remote Relay ----
  getRelayConfig(): Promise<RelayConfig> {
    return this.request('/relay/config');
  }

  putRelayConfig(payload: RelayConfig): Promise<RelayConfig> {
    return this.request('/relay/config', {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  }

  getRelayTokenMeta(): Promise<RelayTokenMeta> {
    return this.request('/relay/token');
  }

  generateRelayToken(): Promise<{ token: string; createdAt: string }> {
    return this.request('/relay/token', { method: 'POST', body: '{}' });
  }

  revokeRelayToken(): Promise<{ revoked: boolean; tokenSet: boolean }> {
    return this.request('/relay/token', { method: 'DELETE' });
  }

  listFleetNodes(): Promise<FleetNodeSummary[]> {
    return this.request('/fleet/nodes', { forceLocal: true });
  }

  createFleetNode(payload: {
    displayName: string;
    groupName?: string;
    tags?: string[];
    url: string;
    caPem?: string;
    allowInsecureHttp?: boolean;
    relayToken: string;
  }): Promise<FleetNodeSummary> {
    return this.request('/fleet/nodes', {
      method: 'POST',
      body: JSON.stringify(payload),
      forceLocal: true,
    });
  }

  updateFleetNode(
    id: string,
    payload: Record<string, unknown>,
  ): Promise<FleetNodeSummary> {
    return this.request(`/fleet/nodes/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
      forceLocal: true,
    });
  }

  deleteFleetNode(id: string): Promise<void> {
    return this.request(`/fleet/nodes/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      forceLocal: true,
    });
  }

  testFleetNode(id: string): Promise<Record<string, unknown>> {
    return this.request(`/fleet/nodes/${encodeURIComponent(id)}/test`, {
      method: 'POST',
      body: '{}',
      forceLocal: true,
    });
  }

  getFleetOverview(refresh = true): Promise<FleetOverviewSnapshot> {
    return this.request(`/fleet/overview?refresh=${refresh}`, { forceLocal: true });
  }

  applyFleetUpdates(nodeIds: string[]): Promise<{
    results: Array<Partial<FleetNodeOverview> & { nodeId: string; ok: boolean; message: string }>;
  }> {
    return this.request('/fleet/updates/apply', {
      method: 'POST',
      body: JSON.stringify({ nodeIds }),
      forceLocal: true,
    });
  }

  // ---- System & Utility ----
  exportSystemConfig(): Promise<Record<string, unknown>> {
    return this.request('/system/config/export');
  }

  importSystemConfig(snapshot: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request('/system/config/import', {
      method: 'POST',
      body: JSON.stringify(snapshot),
    });
  }

  listPorts(): Promise<PortMapResponse> {
    return this.request('/ports');
  }

  checkPort(port: number): Promise<PortCheckResult> {
    return this.request(`/ports/check?port=${port}`);
  }

  setEnvironmentPortBlock(slug: string, blockIndex: number): Promise<Record<string, unknown>> {
    return this.request(`/environments/${encodeURIComponent(slug)}/ports`, {
      method: 'PUT',
      body: JSON.stringify({ blockIndex }),
    });
  }

  getDoctor(): Promise<DoctorReport> {
    return this.request('/doctor');
  }

  listActivity(limit = 100): Promise<{ entries: ActivityEntry[] }> {
    return this.request(`/activity?limit=${limit}`);
  }

  shutdownLauncher(stopApps: boolean): Promise<Record<string, unknown>> {
    return this.request(`/system/shutdown?stopApps=${stopApps}`, {
      method: 'POST',
      body: '{}',
    });
  }
}
