import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  MultiSelect,
  NumberInput,
  SegmentedControl,
  Select,
  Stack,
  Switch,
  TagsInput,
  Text,
  TextInput,
} from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { Pencil, Plus, Trash2 } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type { LauncherApiClient } from '../api/client';
import type {
  AppRecord,
  EnvironmentRecord,
  SecurityRuleRecord,
  SecurityRuleTarget,
} from '../api/types';

/** Rule kinds understood by the engine (`security::pipeline::KNOWN_RULE_KINDS`). */
export type RuleKind =
  | 'ip_rules'
  | 'rate_limit'
  | 'path_rules'
  | 'hardening'
  | 'waf'
  | 'headers_cors'
  | 'geoip'
  | 'error_interception';

type Cfg = Record<string, unknown>;

export const RULE_KINDS: ReadonlyArray<{
  value: RuleKind;
  label: string;
  help: string;
}> = [
  {
    value: 'ip_rules',
    label: 'IP allow / deny',
    help: 'Block or always allow client IPs and CIDR ranges. Allowed entries win over denied ones and skip rate limits.',
  },
  {
    value: 'rate_limit',
    label: 'Rate limit',
    help: 'Limit how many requests one client IP may send per time window. Excess requests get HTTP 429.',
  },
  {
    value: 'path_rules',
    label: 'Path rules',
    help: 'Block (403), hide (404) or explicitly allow URL paths such as /.env, /.git/** or /actuator/**. First matching rule wins.',
  },
  {
    value: 'hardening',
    label: 'Request hardening',
    help: 'Allowed HTTP methods, size limits and path-traversal / null-byte rejection.',
  },
  {
    value: 'waf',
    label: 'WAF tuning',
    help: 'Change the WAF mode for a target, turn off built-in signatures that cause false positives, or add your own regex signatures.',
  },
  {
    value: 'headers_cors',
    label: 'Security headers & CORS',
    help: 'Response security headers (HSTS, X-Frame-Options, CSP, …) and the CORS policy.',
  },
  {
    value: 'geoip',
    label: 'Country (GeoIP)',
    help: 'Allow or deny by country. Needs a GeoIP database configured on the engine.',
  },
  {
    value: 'error_interception',
    label: 'Upstream error pages',
    help: 'Replace HTML error responses (e.g. 502/503) coming from the app with the launcher error page.',
  },
];

const BUILTIN_WAF_RULES = [
  'sqli-union-select',
  'xss-script-tag',
  'path-traversal',
  'cmd-injection',
  'ssrf-metadata',
  'dotfile-backup-probe',
  'bad-scanner-ua',
];

export function defaultRuleConfig(kind: RuleKind): Cfg {
  switch (kind) {
    case 'ip_rules':
      return { allowCidrs: [], denyCidrs: [] };
    case 'rate_limit':
      return {
        enabled: true,
        requestsPerWindow: 120,
        windowSeconds: 60,
        burst: null,
        allowCidrs: [],
        routeOverrides: [],
        authRequestsPerWindow: 10,
        authWindowSeconds: 60,
      };
    case 'path_rules':
      return {
        rules: [
          {
            id: 'block-dotfiles',
            action: 'stealth_404',
            matchType: 'glob',
            pattern: '/.*/**',
            methods: [],
            enabled: true,
          },
        ],
      };
    case 'hardening':
      return {
        allowedMethods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
        rejectPathTraversal: true,
        rejectNullBytes: true,
        maxBodyBytes: null,
        maxHeaderBytes: null,
        maxUrlBytes: null,
      };
    case 'waf':
      return {
        mode: null,
        disabledRuleIds: [],
        rulePathExclusions: {},
        customRules: [],
      };
    case 'headers_cors':
      return {
        securityHeaders: {
          enabled: true,
          strictTransportSecurity: 'max-age=31536000; includeSubDomains',
          xContentTypeOptions: 'nosniff',
          xFrameOptions: 'SAMEORIGIN',
          contentSecurityPolicy: null,
          referrerPolicy: 'strict-origin-when-cross-origin',
          permissionsPolicy: null,
        },
        cors: {
          enabled: false,
          allowedOrigins: [],
          allowedMethods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
          allowedHeaders: ['Content-Type', 'Authorization'],
          exposedHeaders: [],
          allowCredentials: false,
          maxAgeSeconds: 600,
        },
      };
    case 'geoip':
      return { allowCountries: [], denyCountries: [], denyUnknown: false };
    case 'error_interception':
      return { enabled: true, statuses: [502, 503, 504], htmlOnly: true };
  }
}

const asStrings = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : []);
const asNum = (v: unknown): number | '' => (typeof v === 'number' ? v : '');
const asObj = (v: unknown): Cfg =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Cfg) : {};
const asList = (v: unknown): Cfg[] => (Array.isArray(v) ? (v as Cfg[]) : []);
const numOrNull = (v: string | number): number | null =>
  typeof v === 'number' && Number.isFinite(v) ? v : null;

export function ruleKindLabel(kind: string): string {
  return RULE_KINDS.find((k) => k.value === kind)?.label ?? `Unknown kind "${kind}"`;
}

export function describeTarget(target: SecurityRuleTarget): string {
  if (target.scope === 'global') return 'Everything';
  if (target.scope === 'environments') {
    return `Environments: ${(target.targets ?? []).join(', ') || '—'}`;
  }
  return `Apps: ${(target.targets ?? []).map((t) => `${t.envSlug}/${t.appName}`).join(', ') || '—'}`;
}

/** One-line, human-readable summary of a rule's configuration. */
export function describeRuleConfig(kind: string, cfg: Cfg): string {
  switch (kind) {
    case 'ip_rules': {
      const a = asStrings(cfg.allowCidrs);
      const d = asStrings(cfg.denyCidrs);
      return (
        [a.length ? `allow ${a.join(', ')}` : '', d.length ? `deny ${d.join(', ')}` : '']
          .filter(Boolean)
          .join(' · ') || 'no entries'
      );
    }
    case 'rate_limit':
      return `${String(cfg.requestsPerWindow ?? '?')} requests / ${String(cfg.windowSeconds ?? '?')}s per IP${
        typeof cfg.burst === 'number' ? ` (burst ${cfg.burst})` : ''
      }${cfg.enabled === false ? ' — disabled' : ''}`;
    case 'path_rules':
      return (
        asList(cfg.rules)
          .map((r) => `${String(r.action)} ${String(r.pattern)}`)
          .join(' · ') || 'no path rules'
      );
    case 'hardening':
      return `methods: ${asStrings(cfg.allowedMethods).join(', ') || 'default'}`;
    case 'waf': {
      const parts = [];
      if (typeof cfg.mode === 'string') parts.push(`mode ${cfg.mode}`);
      const dis = asStrings(cfg.disabledRuleIds);
      if (dis.length) parts.push(`disabled: ${dis.join(', ')}`);
      const custom = asList(cfg.customRules).length;
      if (custom) parts.push(`${custom} custom signature(s)`);
      return parts.join(' · ') || 'inherit global WAF';
    }
    case 'headers_cors': {
      const cors = asObj(cfg.cors);
      return `security headers ${asObj(cfg.securityHeaders).enabled === false ? 'off' : 'on'} · CORS ${
        cors.enabled ? `on (${asStrings(cors.allowedOrigins).join(', ') || 'no origins'})` : 'off'
      }`;
    }
    case 'geoip': {
      const a = asStrings(cfg.allowCountries);
      const d = asStrings(cfg.denyCountries);
      return (
        [
          a.length ? `allow ${a.join(', ')}` : '',
          d.length ? `deny ${d.join(', ')}` : '',
          cfg.denyUnknown ? 'deny unknown' : '',
        ]
          .filter(Boolean)
          .join(' · ') || 'no countries'
      );
    }
    case 'error_interception':
      return cfg.enabled
        ? `replace upstream ${asStrings(cfg.statuses).join(', ')}${cfg.htmlOnly === false ? '' : ' (HTML only)'}`
        : 'disabled';
    default:
      return JSON.stringify(cfg);
  }
}

// ---------------------------------------------------------------------------
// Per-kind config forms
// ---------------------------------------------------------------------------

interface ConfigFormProps {
  config: Cfg;
  onChange: (next: Cfg) => void;
}

function IpRulesForm({ config, onChange }: ConfigFormProps) {
  return (
    <Stack gap="xs">
      <TagsInput
        label="Always allow (IPs or CIDRs)"
        description="Press Enter after each entry, e.g. 10.0.0.0/8 or 203.0.113.7"
        value={asStrings(config.allowCidrs)}
        onChange={(v) => onChange({ ...config, allowCidrs: v })}
      />
      <TagsInput
        label="Deny (IPs or CIDRs)"
        value={asStrings(config.denyCidrs)}
        onChange={(v) => onChange({ ...config, denyCidrs: v })}
      />
    </Stack>
  );
}

function RateLimitForm({ config, onChange }: ConfigFormProps) {
  const overrides = asList(config.routeOverrides);
  const setOverride = (idx: number, patch: Cfg) =>
    onChange({
      ...config,
      routeOverrides: overrides.map((o, i) => (i === idx ? { ...o, ...patch } : o)),
    });
  return (
    <Stack gap="xs">
      <Switch
        label="Rate limiting enabled"
        checked={config.enabled !== false}
        onChange={(e) => onChange({ ...config, enabled: e.currentTarget.checked })}
      />
      <Group grow align="flex-start">
        <NumberInput
          label="Requests per window"
          min={1}
          value={asNum(config.requestsPerWindow)}
          onChange={(v) => onChange({ ...config, requestsPerWindow: numOrNull(v) ?? 1 })}
        />
        <NumberInput
          label="Window (seconds)"
          min={1}
          value={asNum(config.windowSeconds)}
          onChange={(v) => onChange({ ...config, windowSeconds: numOrNull(v) ?? 1 })}
        />
        <NumberInput
          label="Burst (optional)"
          description="Extra requests allowed in a short spike"
          min={0}
          value={asNum(config.burst)}
          onChange={(v) => onChange({ ...config, burst: numOrNull(v) })}
        />
      </Group>
      <Group grow align="flex-start">
        <NumberInput
          label="Login attempts per window"
          description="Stricter limit for the admin login endpoint"
          min={1}
          value={asNum(config.authRequestsPerWindow)}
          onChange={(v) => onChange({ ...config, authRequestsPerWindow: numOrNull(v) ?? 1 })}
        />
        <NumberInput
          label="Login window (seconds)"
          min={1}
          value={asNum(config.authWindowSeconds)}
          onChange={(v) => onChange({ ...config, authWindowSeconds: numOrNull(v) ?? 1 })}
        />
      </Group>
      <TagsInput
        label="Exempt IPs / CIDRs"
        value={asStrings(config.allowCidrs)}
        onChange={(v) => onChange({ ...config, allowCidrs: v })}
      />
      <Text size="sm" fw={600}>
        Per-path limits
      </Text>
      {overrides.map((o, idx) => (
        <Group key={idx} align="flex-end" wrap="wrap">
          <TextInput
            label="Path prefix"
            placeholder="/api/upload"
            value={String(o.pathPrefix ?? '')}
            onChange={(e) => setOverride(idx, { pathPrefix: e.currentTarget.value })}
            style={{ flex: 1, minWidth: 160 }}
          />
          <NumberInput
            label="Requests"
            min={1}
            w={110}
            value={asNum(o.requestsPerWindow)}
            onChange={(v) => setOverride(idx, { requestsPerWindow: numOrNull(v) ?? 1 })}
          />
          <NumberInput
            label="Window (s)"
            min={1}
            w={110}
            value={asNum(o.windowSeconds)}
            onChange={(v) => setOverride(idx, { windowSeconds: numOrNull(v) ?? 60 })}
          />
          <ActionIcon
            variant="subtle"
            color="red"
            aria-label="Remove path limit"
            onClick={() =>
              onChange({
                ...config,
                routeOverrides: overrides.filter((_, i) => i !== idx),
              })
            }
          >
            <Trash2 size={14} />
          </ActionIcon>
        </Group>
      ))}
      <Group>
        <Button
          size="xs"
          variant="default"
          leftSection={<Plus size={12} />}
          onClick={() =>
            onChange({
              ...config,
              routeOverrides: [
                ...overrides,
                {
                  pathPrefix: '/',
                  requestsPerWindow: 30,
                  windowSeconds: 60,
                  burst: null,
                },
              ],
            })
          }
        >
          Add per-path limit
        </Button>
      </Group>
    </Stack>
  );
}

function PathRulesForm({ config, onChange }: ConfigFormProps) {
  const rules = asList(config.rules);
  const setRule = (idx: number, patch: Cfg) =>
    onChange({
      ...config,
      rules: rules.map((r, i) => (i === idx ? { ...r, ...patch } : r)),
    });
  const addRule = (rule: Cfg) => onChange({ ...config, rules: [...rules, rule] });
  return (
    <Stack gap="xs">
      <Text size="xs" c="dimmed">
        Rules are checked top to bottom; the first match decides. Prefix matches the start of the
        path, glob supports <Code>*</Code> and <Code>**</Code>, regex is a Rust regular expression.
      </Text>
      {rules.map((r, idx) => (
        <Card key={idx} withBorder p="xs">
          <Group align="flex-end" wrap="wrap">
            <Select
              label="Action"
              w={170}
              data={[
                { value: 'deny_403', label: 'Block (403)' },
                { value: 'stealth_404', label: 'Hide (404)' },
                { value: 'allow', label: 'Allow' },
              ]}
              value={String(r.action ?? 'deny_403')}
              onChange={(v) => setRule(idx, { action: v ?? 'deny_403' })}
            />
            <Select
              label="Match"
              w={120}
              data={['prefix', 'glob', 'regex']}
              value={String(r.matchType ?? 'prefix')}
              onChange={(v) => setRule(idx, { matchType: v ?? 'prefix' })}
            />
            <TextInput
              label="Pattern"
              placeholder="/actuator/**"
              value={String(r.pattern ?? '')}
              onChange={(e) => setRule(idx, { pattern: e.currentTarget.value })}
              style={{ flex: 1, minWidth: 180 }}
            />
            <TagsInput
              label="Methods (empty = all)"
              w={200}
              value={asStrings(r.methods)}
              onChange={(v) => setRule(idx, { methods: v.map((m) => m.toUpperCase()) })}
            />
            <Switch
              label="On"
              checked={r.enabled !== false}
              onChange={(e) => setRule(idx, { enabled: e.currentTarget.checked })}
            />
            <ActionIcon
              variant="subtle"
              color="red"
              aria-label="Remove path rule"
              onClick={() =>
                onChange({
                  ...config,
                  rules: rules.filter((_, i) => i !== idx),
                })
              }
            >
              <Trash2 size={14} />
            </ActionIcon>
          </Group>
        </Card>
      ))}
      <Group gap="xs">
        <Button
          size="xs"
          variant="default"
          leftSection={<Plus size={12} />}
          onClick={() =>
            addRule({
              id: `path-${Date.now().toString(36)}`,
              action: 'deny_403',
              matchType: 'prefix',
              pattern: '/',
              methods: [],
              enabled: true,
            })
          }
        >
          Add path rule
        </Button>
        <Button
          size="xs"
          variant="subtle"
          onClick={() =>
            onChange({
              ...config,
              rules: [
                ...rules,
                {
                  id: 'hide-env',
                  action: 'stealth_404',
                  matchType: 'glob',
                  pattern: '/**/.env',
                  methods: [],
                  enabled: true,
                },
                {
                  id: 'hide-git',
                  action: 'stealth_404',
                  matchType: 'glob',
                  pattern: '/**/.git/**',
                  methods: [],
                  enabled: true,
                },
                {
                  id: 'block-actuator',
                  action: 'deny_403',
                  matchType: 'prefix',
                  pattern: '/actuator',
                  methods: [],
                  enabled: true,
                },
              ],
            })
          }
        >
          Add common probes (.env, .git, /actuator)
        </Button>
      </Group>
    </Stack>
  );
}

function HardeningForm({ config, onChange }: ConfigFormProps) {
  return (
    <Stack gap="xs">
      <TagsInput
        label="Allowed HTTP methods"
        value={asStrings(config.allowedMethods)}
        onChange={(v) => onChange({ ...config, allowedMethods: v.map((m) => m.toUpperCase()) })}
      />
      <Group>
        <Switch
          label="Reject path traversal (../)"
          checked={config.rejectPathTraversal !== false}
          onChange={(e) =>
            onChange({
              ...config,
              rejectPathTraversal: e.currentTarget.checked,
            })
          }
        />
        <Switch
          label="Reject null bytes"
          checked={config.rejectNullBytes !== false}
          onChange={(e) => onChange({ ...config, rejectNullBytes: e.currentTarget.checked })}
        />
      </Group>
      <Text size="xs" c="dimmed">
        Leave a size empty to use the global limit.
      </Text>
      <Group grow align="flex-start">
        <NumberInput
          label="Max body (bytes)"
          min={0}
          value={asNum(config.maxBodyBytes)}
          onChange={(v) => onChange({ ...config, maxBodyBytes: numOrNull(v) })}
        />
        <NumberInput
          label="Max headers (bytes)"
          min={0}
          value={asNum(config.maxHeaderBytes)}
          onChange={(v) => onChange({ ...config, maxHeaderBytes: numOrNull(v) })}
        />
        <NumberInput
          label="Max URL (bytes)"
          min={0}
          value={asNum(config.maxUrlBytes)}
          onChange={(v) => onChange({ ...config, maxUrlBytes: numOrNull(v) })}
        />
      </Group>
    </Stack>
  );
}

function WafForm({ config, onChange }: ConfigFormProps) {
  const custom = asList(config.customRules);
  const setCustom = (idx: number, patch: Cfg) =>
    onChange({
      ...config,
      customRules: custom.map((r, i) => (i === idx ? { ...r, ...patch } : r)),
    });
  return (
    <Stack gap="xs">
      <Select
        label="WAF mode for this target"
        data={[
          { value: 'inherit', label: 'Inherit global mode' },
          { value: 'block', label: 'Block (403)' },
          { value: 'detect', label: 'Detect only (log events)' },
          { value: 'off', label: 'Off' },
        ]}
        value={typeof config.mode === 'string' ? config.mode : 'inherit'}
        onChange={(v) => onChange({ ...config, mode: !v || v === 'inherit' ? null : v })}
      />
      <MultiSelect
        label="Turn off built-in signatures"
        description="Use this for false positives on a specific app"
        data={BUILTIN_WAF_RULES}
        value={asStrings(config.disabledRuleIds)}
        onChange={(v) => onChange({ ...config, disabledRuleIds: v })}
        searchable
      />
      <Text size="sm" fw={600}>
        Custom signatures
      </Text>
      {custom.map((r, idx) => (
        <Card key={idx} withBorder p="xs">
          <Group align="flex-end" wrap="wrap">
            <TextInput
              label="ID"
              w={150}
              value={String(r.id ?? '')}
              onChange={(e) => setCustom(idx, { id: e.currentTarget.value })}
            />
            <Select
              label="Inspect"
              w={120}
              data={['path', 'query', 'header', 'body']}
              value={String(r.target ?? 'path')}
              onChange={(v) => setCustom(idx, { target: v ?? 'path' })}
            />
            {r.target === 'header' ? (
              <TextInput
                label="Header name"
                w={150}
                value={String(r.headerName ?? '')}
                onChange={(e) => setCustom(idx, { headerName: e.currentTarget.value || null })}
              />
            ) : null}
            <TextInput
              label="Regex"
              value={String(r.pattern ?? '')}
              onChange={(e) => setCustom(idx, { pattern: e.currentTarget.value })}
              style={{ flex: 1, minWidth: 180 }}
            />
            <TextInput
              label="Description"
              value={String(r.description ?? '')}
              onChange={(e) => setCustom(idx, { description: e.currentTarget.value })}
              style={{ flex: 1, minWidth: 160 }}
            />
            <ActionIcon
              variant="subtle"
              color="red"
              aria-label="Remove custom signature"
              onClick={() =>
                onChange({
                  ...config,
                  customRules: custom.filter((_, i) => i !== idx),
                })
              }
            >
              <Trash2 size={14} />
            </ActionIcon>
          </Group>
        </Card>
      ))}
      <Group>
        <Button
          size="xs"
          variant="default"
          leftSection={<Plus size={12} />}
          onClick={() =>
            onChange({
              ...config,
              customRules: [
                ...custom,
                {
                  id: `custom-${Date.now().toString(36)}`,
                  description: '',
                  target: 'path',
                  pattern: '',
                  headerName: null,
                  excludedPaths: [],
                  enabled: true,
                },
              ],
            })
          }
        >
          Add custom signature
        </Button>
      </Group>
    </Stack>
  );
}

function HeadersCorsForm({ config, onChange }: ConfigFormProps) {
  const sh = asObj(config.securityHeaders);
  const cors = asObj(config.cors);
  const setSh = (patch: Cfg) => onChange({ ...config, securityHeaders: { ...sh, ...patch } });
  const setCors = (patch: Cfg) => onChange({ ...config, cors: { ...cors, ...patch } });
  const optStr = (v: unknown) => (typeof v === 'string' ? v : '');
  const strOrNull = (v: string) => (v.trim() ? v : null);
  return (
    <Stack gap="xs">
      <Switch
        label="Add security response headers"
        checked={sh.enabled !== false}
        onChange={(e) => setSh({ enabled: e.currentTarget.checked })}
      />
      <Group grow align="flex-start">
        <TextInput
          label="Strict-Transport-Security"
          description="Only sent when TLS is active"
          value={optStr(sh.strictTransportSecurity)}
          onChange={(e) => setSh({ strictTransportSecurity: strOrNull(e.currentTarget.value) })}
        />
        <TextInput
          label="X-Frame-Options"
          value={optStr(sh.xFrameOptions)}
          onChange={(e) => setSh({ xFrameOptions: strOrNull(e.currentTarget.value) })}
        />
      </Group>
      <Group grow align="flex-start">
        <TextInput
          label="Referrer-Policy"
          value={optStr(sh.referrerPolicy)}
          onChange={(e) => setSh({ referrerPolicy: strOrNull(e.currentTarget.value) })}
        />
        <TextInput
          label="X-Content-Type-Options"
          value={optStr(sh.xContentTypeOptions)}
          onChange={(e) => setSh({ xContentTypeOptions: strOrNull(e.currentTarget.value) })}
        />
      </Group>
      <TextInput
        label="Content-Security-Policy (optional)"
        value={optStr(sh.contentSecurityPolicy)}
        onChange={(e) => setSh({ contentSecurityPolicy: strOrNull(e.currentTarget.value) })}
      />
      <TextInput
        label="Permissions-Policy (optional)"
        value={optStr(sh.permissionsPolicy)}
        onChange={(e) => setSh({ permissionsPolicy: strOrNull(e.currentTarget.value) })}
      />
      <Switch
        mt="xs"
        label="Enable CORS"
        checked={Boolean(cors.enabled)}
        onChange={(e) => setCors({ enabled: e.currentTarget.checked })}
      />
      {cors.enabled ? (
        <>
          <TagsInput
            label="Allowed origins"
            placeholder="https://app.example.com"
            value={asStrings(cors.allowedOrigins)}
            onChange={(v) => setCors({ allowedOrigins: v })}
          />
          <Group grow align="flex-start">
            <TagsInput
              label="Allowed methods"
              value={asStrings(cors.allowedMethods)}
              onChange={(v) => setCors({ allowedMethods: v.map((m) => m.toUpperCase()) })}
            />
            <TagsInput
              label="Allowed headers"
              value={asStrings(cors.allowedHeaders)}
              onChange={(v) => setCors({ allowedHeaders: v })}
            />
          </Group>
          <Group align="flex-end">
            <Switch
              label="Allow credentials"
              checked={Boolean(cors.allowCredentials)}
              onChange={(e) => setCors({ allowCredentials: e.currentTarget.checked })}
            />
            <NumberInput
              label="Preflight cache (seconds)"
              min={0}
              w={200}
              value={asNum(cors.maxAgeSeconds)}
              onChange={(v) => setCors({ maxAgeSeconds: numOrNull(v) ?? 0 })}
            />
          </Group>
        </>
      ) : null}
    </Stack>
  );
}

function GeoIpForm({ config, onChange }: ConfigFormProps) {
  const upper = (v: string[]) => v.map((c) => c.trim().toUpperCase()).filter(Boolean);
  return (
    <Stack gap="xs">
      <TagsInput
        label="Only allow these countries (empty = all)"
        description="ISO 3166-1 alpha-2 codes, e.g. DE, NL, US"
        value={asStrings(config.allowCountries)}
        onChange={(v) => onChange({ ...config, allowCountries: upper(v) })}
      />
      <TagsInput
        label="Deny these countries"
        value={asStrings(config.denyCountries)}
        onChange={(v) => onChange({ ...config, denyCountries: upper(v) })}
      />
      <Switch
        label="Deny clients whose country is unknown"
        checked={Boolean(config.denyUnknown)}
        onChange={(e) => onChange({ ...config, denyUnknown: e.currentTarget.checked })}
      />
    </Stack>
  );
}

function ErrorInterceptForm({ config, onChange }: ConfigFormProps) {
  return (
    <Stack gap="xs">
      <Switch
        label="Replace upstream error pages"
        checked={Boolean(config.enabled)}
        onChange={(e) => onChange({ ...config, enabled: e.currentTarget.checked })}
      />
      <MultiSelect
        label="Status codes to replace"
        data={['500', '502', '503', '504']}
        value={asStrings(config.statuses)}
        onChange={(v) => onChange({ ...config, statuses: v.map(Number) })}
      />
      <Switch
        label="Only replace HTML responses (never touch JSON/API errors)"
        checked={config.htmlOnly !== false}
        onChange={(e) => onChange({ ...config, htmlOnly: e.currentTarget.checked })}
      />
    </Stack>
  );
}

function RuleConfigForm({ kind, ...rest }: ConfigFormProps & { kind: RuleKind }) {
  switch (kind) {
    case 'ip_rules':
      return <IpRulesForm {...rest} />;
    case 'rate_limit':
      return <RateLimitForm {...rest} />;
    case 'path_rules':
      return <PathRulesForm {...rest} />;
    case 'hardening':
      return <HardeningForm {...rest} />;
    case 'waf':
      return <WafForm {...rest} />;
    case 'headers_cors':
      return <HeadersCorsForm {...rest} />;
    case 'geoip':
      return <GeoIpForm {...rest} />;
    case 'error_interception':
      return <ErrorInterceptForm {...rest} />;
  }
}

// ---------------------------------------------------------------------------
// Editor + list
// ---------------------------------------------------------------------------

interface SecurityRulesPanelProps {
  api: LauncherApiClient;
  rules: SecurityRuleRecord[];
  environments: EnvironmentRecord[];
  appsByEnv: Record<string, AppRecord[]>;
  geoipLoaded: boolean;
  onChanged: () => Promise<void> | void;
  /** Locks new rules to this target and hides the scope picker (used on an app's Security tab). */
  fixedTarget?: SecurityRuleTarget;
  title?: string;
  description?: string;
}

type ScopeChoice = 'global' | 'environments' | 'apps';

export function SecurityRulesPanel({
  api,
  rules,
  environments,
  appsByEnv,
  geoipLoaded,
  onChanged,
  fixedTarget,
  title,
  description,
}: SecurityRulesPanelProps) {
  const [editingId, setEditingId] = useState<string | null>(null);
  // Target of the rule being edited; kept as-is when the scope picker is hidden so editing a rule
  // that targets several apps does not narrow it to the current one.
  const [editingTarget, setEditingTarget] = useState<SecurityRuleTarget | null>(null);
  const [formOpen, setFormOpen] = useState(false);
  const [kind, setKind] = useState<RuleKind>('rate_limit');
  const [scope, setScope] = useState<ScopeChoice>('global');
  const [envTargets, setEnvTargets] = useState<string[]>([]);
  const [appTargets, setAppTargets] = useState<string[]>([]);
  const [config, setConfig] = useState<Cfg>(defaultRuleConfig('rate_limit'));
  const [enabled, setEnabled] = useState(true);
  const [showJson, setShowJson] = useState(false);
  const [saving, setSaving] = useState(false);

  const envOptions = environments.map((e) => ({
    value: e.slug,
    label: `${e.displayName?.trim() || e.slug} (${e.slug})`,
  }));
  const appOptions = useMemo(
    () =>
      environments.flatMap((env) =>
        (appsByEnv[env.slug] ?? []).map((a) => ({
          value: `${env.slug}/${a.name}`,
          label: `${env.slug} / ${a.displayName?.trim() || a.name}`,
        })),
      ),
    [environments, appsByEnv],
  );

  const resetForm = (nextKind: RuleKind = 'rate_limit') => {
    setEditingId(null);
    setEditingTarget(null);
    setKind(nextKind);
    setScope('global');
    setEnvTargets([]);
    setAppTargets([]);
    setConfig(defaultRuleConfig(nextKind));
    setEnabled(true);
  };

  useEffect(() => {
    if (!formOpen) {
      setShowJson(false);
    }
  }, [formOpen]);

  const startEdit = (rule: SecurityRuleRecord) => {
    const k = RULE_KINDS.some((r) => r.value === rule.kind)
      ? (rule.kind as RuleKind)
      : 'rate_limit';
    setEditingId(rule.id);
    setEditingTarget(rule.target);
    setKind(k);
    setScope(rule.target.scope);
    setEnvTargets(rule.target.scope === 'environments' ? (rule.target.targets ?? []) : []);
    setAppTargets(
      rule.target.scope === 'apps'
        ? (rule.target.targets ?? []).map((t) => `${t.envSlug}/${t.appName}`)
        : [],
    );
    setConfig({ ...defaultRuleConfig(k), ...rule.config });
    setEnabled(rule.enabled);
    setFormOpen(true);
  };

  const buildTarget = (): SecurityRuleTarget | null => {
    if (fixedTarget) return editingTarget ?? fixedTarget;
    if (scope === 'global') return { scope: 'global' };
    if (scope === 'environments') {
      return envTargets.length ? { scope: 'environments', targets: envTargets } : null;
    }
    const targets = appTargets
      .map((v) => {
        const idx = v.indexOf('/');
        return { envSlug: v.slice(0, idx), appName: v.slice(idx + 1) };
      })
      .filter((t) => t.envSlug && t.appName);
    return targets.length ? { scope: 'apps', targets } : null;
  };

  const save = async (rule?: SecurityRuleRecord, patch?: Partial<SecurityRuleRecord>) => {
    const target = rule ? rule.target : buildTarget();
    if (!target) {
      notifications.show({
        color: 'red',
        title: 'Choose targets',
        message: 'Select at least one environment or app for this rule.',
      });
      return;
    }
    setSaving(true);
    try {
      await api.upsertSecurityRule({
        id: rule?.id ?? editingId ?? undefined,
        kind: rule?.kind ?? kind,
        target,
        // Narrower rules only take effect when they override inherited rules.
        overrideInherited: target.scope !== 'global',
        enabled: patch?.enabled ?? (rule ? rule.enabled : enabled),
        config: rule?.config ?? config,
      });
      notifications.show({
        color: 'teal',
        title: 'Security rule saved',
        message: `${ruleKindLabel(rule?.kind ?? kind)} · ${describeTarget(target)}`,
      });
      if (!rule) {
        setFormOpen(false);
        resetForm(kind);
      }
      await onChanged();
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Rule not saved',
        message: err instanceof Error ? err.message : 'Request failed',
        autoClose: 10_000,
      });
    } finally {
      setSaving(false);
    }
  };

  const remove = async (rule: SecurityRuleRecord) => {
    try {
      await api.deleteSecurityRule(rule.id);
      await onChanged();
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Delete failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    }
  };

  // A rule is effectively inactive when it is disabled, narrower without override, or shadowed by
  // a newer enabled rule with the same kind and identical scope.
  const shadowedIds = useMemo(() => {
    const ids = new Set<string>();
    const seen = new Map<string, string>();
    [...rules].reverse().forEach((r) => {
      if (!r.enabled || r.target.scope !== 'global') return;
      const key = r.kind;
      if (seen.has(key)) ids.add(r.id);
      else seen.set(key, r.id);
    });
    return ids;
  }, [rules]);

  const kindInfo = RULE_KINDS.find((k) => k.value === kind);

  return (
    <Stack gap="sm">
      <Group justify="space-between" wrap="wrap">
        <div>
          <Text fw={700} size="md">
            {title ?? 'Security rules'} ({rules.length})
          </Text>
          <Text size="xs" c="dimmed" maw={720}>
            {description ??
              'Each rule has a type and applies to everything, to chosen environments, or to chosen apps. For a given request the narrowest matching rule of each type wins: an app rule replaces the environment rule, which replaces the global rule.'}
          </Text>
        </div>
        <Button
          size="xs"
          leftSection={<Plus size={14} />}
          onClick={() => {
            resetForm(kind);
            setFormOpen((o) => !o || editingId !== null);
          }}
        >
          New rule
        </Button>
      </Group>

      {formOpen ? (
        <Card withBorder p="md">
          <Stack gap="sm">
            <Text fw={600}>{editingId ? 'Edit rule' : 'New rule'}</Text>
            <Select
              label="Rule type"
              data={RULE_KINDS.map((k) => ({ value: k.value, label: k.label }))}
              value={kind}
              disabled={editingId !== null}
              onChange={(v) => {
                const k = (v as RuleKind) ?? 'rate_limit';
                setKind(k);
                setConfig(defaultRuleConfig(k));
              }}
              allowDeselect={false}
            />
            {kindInfo ? (
              <Text size="xs" c="dimmed">
                {kindInfo.help}
              </Text>
            ) : null}
            {kind === 'geoip' && !geoipLoaded ? (
              <Alert color="yellow" title="GeoIP database not loaded">
                Country rules have no effect until a GeoIP (.mmdb) database is configured on the
                engine.
              </Alert>
            ) : null}

            {fixedTarget ? (
              <Text size="xs" c="dimmed">
                Applies to: {describeTarget(editingTarget ?? fixedTarget)}
              </Text>
            ) : (
              <div>
                <Text size="sm" fw={500} mb={4}>
                  Applies to
                </Text>
                <SegmentedControl
                  value={scope}
                  onChange={(v) => setScope(v as ScopeChoice)}
                  data={[
                    { value: 'global', label: 'Everything' },
                    { value: 'environments', label: 'Environments' },
                    { value: 'apps', label: 'Apps' },
                  ]}
                />
              </div>
            )}
            {!fixedTarget && scope === 'environments' ? (
              <MultiSelect
                label="Environments"
                placeholder={envOptions.length ? 'Pick environments' : 'No environments yet'}
                data={envOptions}
                value={envTargets}
                onChange={setEnvTargets}
                searchable
              />
            ) : null}
            {!fixedTarget && scope === 'apps' ? (
              <MultiSelect
                label="Apps"
                placeholder={appOptions.length ? 'Pick apps' : 'No apps yet'}
                data={appOptions}
                value={appTargets}
                onChange={setAppTargets}
                searchable
              />
            ) : null}

            <RuleConfigForm kind={kind} config={config} onChange={setConfig} />

            <Group justify="space-between" wrap="wrap">
              <Group>
                <Switch
                  label="Rule enabled"
                  checked={enabled}
                  onChange={(e) => setEnabled(e.currentTarget.checked)}
                />
                <Button size="xs" variant="subtle" onClick={() => setShowJson((s) => !s)}>
                  {showJson ? 'Hide JSON' : 'Show JSON'}
                </Button>
              </Group>
              <Group gap="xs">
                <Button
                  variant="default"
                  onClick={() => {
                    setFormOpen(false);
                    resetForm(kind);
                  }}
                >
                  Cancel
                </Button>
                <Button loading={saving} onClick={() => void save()}>
                  {editingId ? 'Save changes' : 'Create rule'}
                </Button>
              </Group>
            </Group>
            {showJson ? <Code block>{JSON.stringify(config, null, 2)}</Code> : null}
          </Stack>
        </Card>
      ) : null}

      {rules.length === 0 ? (
        <Text size="xs" c="dimmed">
          {fixedTarget
            ? 'No rules here yet. The inherited rules below apply.'
            : 'No rules yet. The global SecOps settings above still apply (WAF, hardening, auto-ban).'}
        </Text>
      ) : (
        rules.map((r) => {
          const known = RULE_KINDS.some((k) => k.value === r.kind);
          const inactiveReason = !known
            ? 'unknown type — ignored by the engine'
            : !r.enabled
              ? 'disabled'
              : r.target.scope !== 'global' && !r.overrideInherited
                ? 'inactive: override is off'
                : shadowedIds.has(r.id)
                  ? 'shadowed by a newer global rule of the same type'
                  : null;
          return (
            <Card key={r.id} withBorder p="xs">
              <Group justify="space-between" wrap="nowrap" align="flex-start">
                <Stack gap={2} style={{ minWidth: 0 }}>
                  <Group gap={6}>
                    <Text size="sm" fw={600}>
                      {ruleKindLabel(r.kind)}
                    </Text>
                    <Badge size="xs" variant="light">
                      {describeTarget(r.target)}
                    </Badge>
                    {inactiveReason ? (
                      <Badge size="xs" color={known ? 'gray' : 'red'}>
                        {inactiveReason}
                      </Badge>
                    ) : (
                      <Badge size="xs" color="teal">
                        active
                      </Badge>
                    )}
                  </Group>
                  <Text
                    size="xs"
                    c="dimmed"
                    className="ocean-mono"
                    style={{ wordBreak: 'break-word' }}
                  >
                    {describeRuleConfig(r.kind, r.config)}
                  </Text>
                </Stack>
                <Group gap={4} wrap="nowrap">
                  <Switch
                    size="xs"
                    aria-label={`Toggle ${r.kind} rule`}
                    checked={r.enabled}
                    disabled={!known}
                    onChange={(e) => void save(r, { enabled: e.currentTarget.checked })}
                  />
                  <ActionIcon
                    variant="subtle"
                    aria-label={`Edit ${r.kind} rule`}
                    disabled={!known}
                    onClick={() => startEdit(r)}
                  >
                    <Pencil size={14} />
                  </ActionIcon>
                  <ActionIcon
                    variant="subtle"
                    color="red"
                    aria-label={`Delete ${r.kind} rule`}
                    onClick={() => void remove(r)}
                  >
                    <Trash2 size={14} />
                  </ActionIcon>
                </Group>
              </Group>
            </Card>
          );
        })
      )}
    </Stack>
  );
}
