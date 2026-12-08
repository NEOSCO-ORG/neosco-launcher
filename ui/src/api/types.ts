export type ColorSchemeChoice = 'light' | 'dark' | 'auto';
export type DesiredState = 'RUNNING' | 'STOPPED';
export type AppKind = 'database' | 'process' | 'static';
export type RuntimeProcessState =
  | 'STARTING'
  | 'RUNNING'
  | 'UNHEALTHY'
  | 'CRASH_LOOP'
  | 'STOPPING'
  | 'STOPPED';

export interface ApiErrorBody {
  code: string;
  message: string;
  details?: unknown;
}

export interface SessionInfo {
  authMode: string;
  setupRequired: boolean;
  authenticated: boolean;
  authMethod?: 'token' | 'cookie' | 'relay' | 'loopback_none';
  actor?: string;
  totpEnabled: boolean;
  launcherVersion: string;
  tlsActive: boolean;
  publicAdminUi: boolean;
}

export interface TwoFactorStatus {
  enabled: boolean;
  recoveryCodesRemaining: number;
}

export interface TwoFactorEnrollment {
  secretBase32: string;
  otpauthUri: string;
  recoveryCodes: string[];
}

export interface EnvironmentRecord {
  schemaVersion?: string;
  slug: string;
  alias?: string | null;
  displayName?: string | null;
  group?: string | null;
  domains: string[];
  defaultApp?: string | null;
  channel: string;
  canonicalDomainOnly: boolean;
  publicStatusVisible: boolean;
  desiredState: DesiredState;
}

export interface AppRecord {
  id: string;
  environment: string;
  name: string;
  alias?: string | null;
  displayName?: string | null;
  domains: string[];
  kind: AppKind;
  provider?: string | null;
  settings: Record<string, unknown>;
  desiredState: DesiredState;
  publicStatusVisible: boolean;
  canonicalDomainOnly: boolean;
  createdAt?: string;
  updatedAt?: string;
}

export interface ProcessRuntime {
  appId: string;
  pid: number;
  startTimeSecs: number;
  port?: number | null;
  configFingerprint: string;
  state: RuntimeProcessState;
  startedAt: string;
  updatedAt: string;
}

export interface InstalledArtifact {
  id: string;
  appId: string;
  version: string;
  artifactComponent: string;
  sha256: string;
  extractedPath: string;
  dataSchemaVersion?: string | null;
  active: boolean;
  installedAt: string;
}

export interface AppStatusResponse {
  app: AppRecord;
  runtime?: ProcessRuntime | null;
  activeArtifact?: InstalledArtifact | null;
  pendingReload: boolean;
}

export interface SecretMetadata {
  environment: string;
  name: string;
  createdAt: string;
  updatedAt: string;
}

export interface MaintenanceWindow {
  id: string;
  environment: string;
  startsAt: string;
  endsAt: string;
  reason?: string | null;
  allowedIps: string[];
}

export interface AppMaintenance {
  enabled: boolean;
  message?: string | null;
  allowedIps: string[];
}

export interface ColumnInfo {
  name: string;
  dataType: string;
  nullable: boolean;
  isPrimaryKey?: boolean;
}

export interface TableInfo {
  name: string;
  tableType: string;
  columns: ColumnInfo[];
}

export interface SchemaInfo {
  name: string;
  tables: TableInfo[];
}

export interface SchemaTree {
  provider: string;
  schemas: SchemaInfo[];
}

export interface QueryResult {
  queryId: string;
  provider: string;
  readOnly: boolean;
  columns: string[];
  rows: Array<Array<unknown>>;
  rowCount: number;
  truncated: boolean;
  durationMs: number;
}

export interface BackupPolicy {
  appId: string;
  enabled: boolean;
  cronExpr: string;
  retentionCount: number;
  encrypt: boolean;
  updatedAt: string;
}

export interface BackupRecord {
  id: string;
  appId: string;
  provider: string;
  filePath: string;
  sha256: string;
  encrypted: boolean;
  sizeBytes: number;
  status: string;
  errorMessage?: string | null;
  createdAt: string;
}

export interface SecurityRuleRecord {
  id: string;
  kind: string;
  target:
    | { scope: 'global' }
    | { scope: 'environments'; environments: string[] }
    | { scope: 'apps'; apps: Array<{ envSlug: string; appName: string }> };
  overrideInherited: boolean;
  enabled: boolean;
  config: Record<string, unknown>;
  createdAt?: string;
  updatedAt?: string;
}

export interface ScopedSecurityResponse {
  scope: 'environment' | 'app';
  environment: string;
  app?: string;
  rules: SecurityRuleRecord[];
  inheritedEnvironmentRules?: SecurityRuleRecord[];
  inheritedGlobalRules: SecurityRuleRecord[];
}

export interface BanEntry {
  id: string;
  cidr: string;
  source: 'manual' | 'auto_ban' | 'crowdsec';
  reason: string;
  expiresAt?: string | null;
  hits: number;
  createdAt: string;
  updatedAt: string;
}

export interface SecurityEventRecord {
  id: number;
  ts: string;
  clientIp: string;
  environment?: string | null;
  app?: string | null;
  stage: string;
  action: string;
  ruleId?: string | null;
  status: number;
  method: string;
  path: string;
  reason: string;
}

export interface ErrorPageRecord {
  id?: string;
  scope: 'global' | 'environment' | 'app';
  target: string;
  statusCode: number;
  templateHtml: string;
  updatedAt?: string;
}

export interface ReleaseSourceSummary {
  name: string;
  url: string;
  repository?: string;
  isDefault: boolean;
  hasToken: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface OracleDriverStatus {
  installed: boolean;
  driverDir: string;
  platform: string;
  libraryFound: boolean;
  downloadAvailable: boolean;
  expectedSha256?: string | null;
  message: string;
}

export interface WebhookSummary {
  name: string;
  kind: 'slack' | 'discord' | 'teams' | 'generic_json';
  events: string[];
  cooldownSeconds: number;
  enabled: boolean;
  secretSet: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface FleetNodeSummary {
  id: string;
  displayName: string;
  groupName?: string | null;
  tags: string[];
  url: string;
  hasCustomCa: boolean;
  allowInsecureHttp: boolean;
  tokenSet: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface FleetNodeOverview {
  nodeId: string;
  displayName: string;
  groupName?: string | null;
  tags: string[];
  url: string;
  online: boolean;
  launcherVersion?: string | null;
  availableUpdate?: string | null;
  runningApps: number;
  unhealthyApps: number;
  crashLoopApps: number;
  diskFreePercent?: number | null;
  activeMaintenance: number;
  activeBans: number;
  error?: string | null;
  checkedAt: string;
}

export interface FleetOverviewSnapshot {
  generatedAt: string;
  nodes: FleetNodeOverview[];
}

export interface RelayConfig {
  relayEnabled: boolean;
  relayIpAllowlist: string[];
}

export interface RelayTokenMeta {
  tokenSet: boolean;
  createdAt?: string | null;
}

export interface ObservabilityLiveResponse {
  snapshot: {
    activeInFlight: number;
    requestsTotal: number;
    errorsTotal: number;
    diskAvailableBytes: number;
    diskTotalBytes: number;
    diskFreePercent: number;
    uptimeSeconds: number;
    apps: Array<{
      environment: string;
      app: string;
      requestsTotal: number;
      errorsTotal: number;
      latencyP95Ms: number;
    }>;
  };
  prometheusUrl: string;
}

export interface DoctorReport {
  status: string;
  dataDir: string;
  version: string;
  portRange: string;
  disk: Record<string, unknown>;
  oracleDriver: OracleDriverStatus;
  backupTools: Array<{
    tool: string;
    configuredCommand: string;
    resolvedPath?: string | null;
    available: boolean;
  }>;
  tlsActive: boolean;
}

export interface ActivityEntry {
  id: number;
  ts: string;
  actor: string;
  action: string;
  target: string;
  details: Record<string, unknown>;
}

export interface LauncherUpdateCheck {
  currentVersion: string;
  updateAvailable: boolean;
  availableVersion?: string | null;
  channel: string;
  checkedAt: string;
  downloadUrl?: string | null;
  sha256?: string | null;
  signatureUrl?: string | null;
  notes?: string | null;
  message: string;
}

export type ToolsSection =
  | 'environments'
  | 'releases'
  | 'drivers'
  | 'ports'
  | 'backups'
  | 'config'
  | 'security'
  | 'error-pages'
  | 'alerts'
  | 'fleet'
  | 'doctor'
  | 'activity'
  | 'observability'
  | 'updates';
