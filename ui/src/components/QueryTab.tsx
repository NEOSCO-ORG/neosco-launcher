import {
  Alert,
  Badge,
  Box,
  Button,
  Card,
  Code,
  Collapse,
  Group,
  NumberInput,
  ScrollArea,
  Stack,
  Switch,
  Table,
  Text,
  Textarea,
} from '@mantine/core';
import { notifications } from '@mantine/notifications';
import {
  ChevronDown,
  ChevronRight,
  Database,
  Download,
  Play,
  RefreshCw,
  Table as TableIcon,
  XCircle,
} from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import type { LauncherApiClient } from '../api/client';
import type { QueryResult, SchemaTree } from '../api/types';

interface QueryTabProps {
  api: LauncherApiClient;
  envSlug: string;
  appName: string;
  isNarrowViewport?: boolean;
}

export function QueryTab({
  api,
  envSlug,
  appName,
  isNarrowViewport,
}: QueryTabProps) {
  const [schema, setSchema] = useState<SchemaTree | null>(null);
  const [schemaError, setSchemaError] = useState<string | null>(null);
  const [expandedTables, setExpandedTables] = useState<Record<string, boolean>>({});
  const [sql, setSql] = useState('SELECT 1 AS ok;');
  const [allowWrite, setAllowWrite] = useState(false);
  const [timeoutSeconds, setTimeoutSeconds] = useState<number>(30);
  const [running, setRunning] = useState(false);
  const [activeQueryId, setActiveQueryId] = useState<string | null>(null);
  const [result, setResult] = useState<QueryResult | null>(null);
  const [queryError, setQueryError] = useState<string | null>(null);
  const cancelledRef = useRef(false);

  const loadSchema = useCallback(async () => {
    setSchemaError(null);
    try {
      const tree = await api.getDbSchema(envSlug, appName);
      setSchema(tree);
    } catch (err) {
      setSchemaError(
        err instanceof Error ? err.message : 'Unable to inspect schema',
      );
    }
  }, [api, envSlug, appName]);

  useEffect(() => {
    void loadSchema();
  }, [loadSchema]);

  const handleRun = async () => {
    setRunning(true);
    setQueryError(null);
    cancelledRef.current = false;
    const tempId = `q-${Date.now()}`;
    setActiveQueryId(tempId);

    try {
      const res = (await api.runDbQuery(envSlug, appName, {
        sql,
        allowWrite,
        timeoutSeconds,
      })) as QueryResult;
      if (!cancelledRef.current) {
        setResult(res);
        setActiveQueryId(res.queryId);
      }
    } catch (err) {
      setQueryError(err instanceof Error ? err.message : 'Query failed');
    } finally {
      setRunning(false);
    }
  };

  const handleCancel = async () => {
    cancelledRef.current = true;
    const targetId = activeQueryId || result?.queryId;
    if (!targetId) {
      setRunning(false);
      return;
    }
    try {
      await api.cancelDbQuery(envSlug, appName, targetId);
      notifications.show({
        color: 'orange',
        title: 'Query cancel requested',
        message: `Cancelled ${targetId}`,
      });
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'Cancel failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    } finally {
      setRunning(false);
    }
  };

  const downloadBlob = (filename: string, content: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleExportCsv = async () => {
    try {
      const csv = (await api.runDbQuery(
        envSlug,
        appName,
        { sql, allowWrite, timeoutSeconds },
        'csv',
      )) as string;
      downloadBlob(`${appName}-query.csv`, csv, 'text/csv;charset=utf-8');
    } catch (err) {
      notifications.show({
        color: 'red',
        title: 'CSV export failed',
        message: err instanceof Error ? err.message : 'Request failed',
      });
    }
  };

  const handleExportJson = () => {
    if (!result) return;
    downloadBlob(
      `${appName}-query.json`,
      JSON.stringify(result, null, 2),
      'application/json;charset=utf-8',
    );
  };

  return (
    <Box
      style={{
        display: 'grid',
        gridTemplateColumns: isNarrowViewport ? '1fr' : '240px 1fr',
        gap: 'var(--mantine-spacing-md)',
      }}
      data-testid="query-tab"
    >
      {/* Read-only Schema/Table/Column Tree Sidebar */}
      <Card withBorder p="sm" className="ocean-pane-elevated" data-testid="schema-tree">
        <Stack gap="xs">
          <Group justify="space-between" wrap="nowrap">
            <Group gap={6} wrap="nowrap">
              <Database size={14} color="var(--ocean-accent)" />
              <Text fw={600} size="xs">
                Schema Browser
              </Text>
            </Group>
            <Button
              size="compact-xs"
              variant="subtle"
              onClick={loadSchema}
              aria-label="Refresh schema"
            >
              <RefreshCw size={12} />
            </Button>
          </Group>

          {schemaError && (
            <Text size="xs" c="red">
              {schemaError}
            </Text>
          )}

          <ScrollArea h={isNarrowViewport ? 180 : 380}>
            <Stack gap={6}>
              {schema?.schemas.map((sc) => (
                <Stack key={sc.name} gap={4}>
                  <Text size="xs" fw={700} c="dimmed" className="ocean-mono">
                    {sc.name}
                  </Text>
                  {sc.tables.map((tbl) => {
                    const key = `${sc.name}.${tbl.name}`;
                    const open = Boolean(expandedTables[key]);
                    return (
                      <Box key={key}>
                        <Group
                          gap={4}
                          wrap="nowrap"
                          style={{ cursor: 'pointer' }}
                          onClick={() =>
                            setExpandedTables((prev) => ({
                              ...prev,
                              [key]: !open,
                            }))
                          }
                        >
                          {open ? (
                            <ChevronDown size={12} />
                          ) : (
                            <ChevronRight size={12} />
                          )}
                          <TableIcon size={12} />
                          <Text size="xs" className="ocean-mono" fw={500}>
                            {tbl.name}
                          </Text>
                        </Group>
                        <Collapse in={open}>
                          <Stack gap={2} pl="md" pt={2}>
                            {tbl.columns.map((col) => (
                              <Group key={col.name} justify="space-between" gap={4}>
                                <Text size="xs" className="ocean-mono">
                                  {col.name}
                                </Text>
                                <Text size="xs" c="dimmed" className="ocean-mono">
                                  {col.dataType}
                                </Text>
                              </Group>
                            ))}
                          </Stack>
                        </Collapse>
                      </Box>
                    );
                  })}
                </Stack>
              ))}
              {!schema && !schemaError && (
                <Text size="xs" c="dimmed">
                  Loading schema…
                </Text>
              )}
            </Stack>
          </ScrollArea>
        </Stack>
      </Card>

      {/* SQL Console & Results */}
      <Stack gap="sm">
        <Group justify="space-between" wrap="wrap" gap="sm">
          <Group gap="md" wrap="wrap">
            <Switch
              label="Allow write mode"
              checked={allowWrite}
              onChange={(e) => setAllowWrite(e.currentTarget.checked)}
            />
            <NumberInput
              label="Timeout (s)"
              size="xs"
              w={105}
              min={1}
              max={300}
              value={timeoutSeconds}
              onChange={(v) => setTimeoutSeconds(Number(v) || 30)}
            />
          </Group>

          <Group gap="xs">
            {running && (
              <Button
                size="xs"
                color="red"
                variant="light"
                leftSection={<XCircle size={14} />}
                onClick={handleCancel}
                data-testid="cancel-query-button"
              >
                Cancel
              </Button>
            )}
            <Button
              size="xs"
              leftSection={<Play size={14} />}
              loading={running}
              onClick={handleRun}
              data-testid="run-query-button"
            >
              Run Query
            </Button>
            <Button
              size="xs"
              variant="default"
              leftSection={<Download size={14} />}
              onClick={handleExportCsv}
              data-testid="export-csv-button"
            >
              CSV
            </Button>
            <Button
              size="xs"
              variant="default"
              leftSection={<Download size={14} />}
              disabled={!result}
              onClick={handleExportJson}
              data-testid="export-json-button"
            >
              JSON
            </Button>
          </Group>
        </Group>

        <Textarea
          label="SQL Statement"
          minRows={5}
          autosize
          styles={{ input: { fontFamily: 'var(--font-mono)', fontSize: 13 } }}
          value={sql}
          onChange={(e) => setSql(e.currentTarget.value)}
        />

        {queryError && (
          <Alert color="red" variant="light">
            {queryError}
          </Alert>
        )}

        {result && (
          <Stack gap="xs">
            <Group gap="xs" wrap="wrap">
              <Badge variant="light" className="tabular-nums" data-tabular-nums="true">
                {result.rowCount} rows
              </Badge>
              <Badge variant="light" color="gray" className="tabular-nums">
                {result.durationMs} ms
              </Badge>
              <Badge variant="outline" color={result.readOnly ? 'teal' : 'amber'}>
                {result.readOnly ? 'Read-Only' : 'Write Mode'}
              </Badge>
              {result.truncated && (
                <Badge color="yellow" variant="filled">
                  Truncated at 500-row limit
                </Badge>
              )}
            </Group>

            {isNarrowViewport ? (
              <Stack gap="xs" data-testid="query-results-cards">
                {result.rows.map((row, rIdx) => (
                  <Card key={rIdx} withBorder p="xs" className="ocean-pane-elevated">
                    <Stack gap={4}>
                      {result.columns.map((col, cIdx) => (
                        <Group key={col} justify="space-between" gap="xs">
                          <Text size="xs" fw={600} c="dimmed" className="ocean-mono">
                            {col}
                          </Text>
                          <Code>{String(row[cIdx] ?? 'NULL')}</Code>
                        </Group>
                      ))}
                    </Stack>
                  </Card>
                ))}
              </Stack>
            ) : (
              <ScrollArea mah={320} type="auto">
                <Table striped highlightOnHover withTableBorder withColumnBorders>
                  <Table.Thead>
                    <Table.Tr>
                      {result.columns.map((c) => (
                        <Table.Th key={c} className="ocean-mono">
                          {c}
                        </Table.Th>
                      ))}
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {result.rows.map((row, idx) => (
                      <Table.Tr key={idx}>
                        {row.map((val, cIdx) => (
                          <Table.Td key={cIdx} className="ocean-mono">
                            {val === null || val === undefined
                              ? 'NULL'
                              : String(val)}
                          </Table.Td>
                        ))}
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </ScrollArea>
            )}
          </Stack>
        )}
      </Stack>
    </Box>
  );
}
