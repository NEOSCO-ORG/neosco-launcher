import {
  ActionIcon,
  AppShell,
  Badge,
  Box,
  Breadcrumbs,
  Button,
  Drawer,
  Group,
  Kbd,
  MantineProvider,
  SegmentedControl,
  Stack,
  Tabs,
  Text,
  Title,
  Tooltip,
  useMantineColorScheme,
} from '@mantine/core';
import { useDisclosure, useMediaQuery } from '@mantine/hooks';
import { Notifications } from '@mantine/notifications';
import {
  Spotlight,
  type SpotlightActionData,
  spotlight,
} from '@mantine/spotlight';
import {
  AppWindow,
  ArrowLeft,
  Compass,
  FolderTree,
  Layers,
  Monitor,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  Server,
  Sun,
  Wrench,
} from 'lucide-react';
import { useState } from 'react';
import { oceanCssVariablesResolver, oceanTheme } from './theme';

type ColorSchemeChoice = 'light' | 'dark' | 'auto';
type CompactStackView = 'environments' | 'applications' | 'detail';
type DetailTab =
  | 'overview'
  | 'settings'
  | 'security'
  | 'backups'
  | 'query'
  | 'maintenance'
  | 'logs';

const DETAIL_TABS: ReadonlyArray<{ value: DetailTab; label: string }> = [
  { value: 'overview', label: 'Overview' },
  { value: 'settings', label: 'Settings' },
  { value: 'security', label: 'Security' },
  { value: 'backups', label: 'Backups' },
  { value: 'query', label: 'Query' },
  { value: 'maintenance', label: 'Maintenance' },
  { value: 'logs', label: 'Logs' },
];

function EnvironmentsPane({
  onSelectEmptyNext,
  showNextAction,
}: {
  onSelectEmptyNext?: () => void;
  showNextAction?: boolean;
}) {
  return (
    <Box
      className="ocean-pane"
      p="md"
      h="100%"
      data-testid="environments-pane"
    >
      <Stack gap="md" h="100%">
        <Group justify="space-between" align="center" wrap="nowrap">
          <Group gap="xs" wrap="nowrap">
            <FolderTree size={16} aria-hidden="true" />
            <Text fw={600} size="sm">
              Environments
            </Text>
          </Group>
          <Badge
            variant="light"
            size="sm"
            className="tabular-nums"
            data-tabular-nums="true"
          >
            0
          </Badge>
        </Group>

        <Stack
          justify="center"
          align="center"
          ta="center"
          gap="xs"
          p="md"
          style={{ flex: 1 }}
          className="ocean-pane-elevated"
        >
          <Layers size={24} aria-hidden="true" />
          <Text size="sm" fw={500}>
            No environments configured
          </Text>
          <Text size="xs" c="dimmed">
            Production, stage, development, or custom environment groups will
            appear here once created.
          </Text>
          {showNextAction && onSelectEmptyNext ? (
            <Button
              variant="light"
              size="sm"
              mt="xs"
              mih={40}
              onClick={onSelectEmptyNext}
            >
              View applications
            </Button>
          ) : null}
        </Stack>
      </Stack>
    </Box>
  );
}

function ApplicationsPane({
  onSelectEmptyNext,
  showNextAction,
}: {
  onSelectEmptyNext?: () => void;
  showNextAction?: boolean;
}) {
  return (
    <Box
      className="ocean-pane"
      p="md"
      h="100%"
      data-testid="applications-pane"
    >
      <Stack gap="md" h="100%">
        <Group justify="space-between" align="center" wrap="nowrap">
          <Group gap="xs" wrap="nowrap">
            <AppWindow size={16} aria-hidden="true" />
            <Text fw={600} size="sm">
              Applications
            </Text>
          </Group>
          <Badge
            variant="light"
            size="sm"
            className="tabular-nums"
            data-tabular-nums="true"
          >
            0
          </Badge>
        </Group>

        <Stack
          justify="center"
          align="center"
          ta="center"
          gap="xs"
          p="md"
          style={{ flex: 1 }}
          className="ocean-pane-elevated"
        >
          <Server size={24} aria-hidden="true" />
          <Text size="sm" fw={500}>
            No applications to display
          </Text>
          <Text size="xs" c="dimmed">
            Select an environment to manage its database, process, and static
            applications.
          </Text>
          {showNextAction && onSelectEmptyNext ? (
            <Button
              variant="light"
              size="sm"
              mt="xs"
              mih={40}
              onClick={onSelectEmptyNext}
            >
              Open detail workspace
            </Button>
          ) : null}
        </Stack>
      </Stack>
    </Box>
  );
}

function DetailPane({
  activeTab,
  onTabChange,
}: {
  activeTab: DetailTab;
  onTabChange: (tab: DetailTab) => void;
}) {
  return (
    <Box className="ocean-pane" p="md" h="100%" data-testid="detail-pane">
      <Stack gap="md" h="100%">
        <Group justify="space-between" align="center" wrap="wrap" gap="xs">
          <Stack gap={2}>
            <Title order={4} size="h5">
              Workspace Overview
            </Title>
            <Text size="xs" c="dimmed" className="ocean-mono">
              /neosco-launcher/
            </Text>
          </Stack>
          <Badge variant="outline" size="sm">
            Idle
          </Badge>
        </Group>

        <Tabs
          value={activeTab}
          onChange={(value) => {
            if (value) {
              onTabChange(value as DetailTab);
            }
          }}
        >
          <Tabs.List className="ocean-tab-scroll" style={{ flexWrap: 'nowrap' }}>
            {DETAIL_TABS.map((tab) => (
              <Tabs.Tab key={tab.value} value={tab.value} mih={40}>
                {tab.label}
              </Tabs.Tab>
            ))}
          </Tabs.List>
        </Tabs>

        <Stack
          justify="center"
          align="center"
          ta="center"
          gap="xs"
          p="lg"
          style={{ flex: 1 }}
          className="ocean-pane-elevated"
        >
          <Compass size={28} aria-hidden="true" />
          <Text size="sm" fw={500}>
            Select an application to inspect details
          </Text>
          <Text size="xs" c="dimmed" maw={420}>
            Application health, settings, security policies, backups, read-only
            query console, maintenance windows, and live logs appear here.
          </Text>
        </Stack>
      </Stack>
    </Box>
  );
}

export function LauncherShell() {
  const { colorScheme, setColorScheme } = useMantineColorScheme();
  const [railExpanded, setRailExpanded] = useState(true);
  const [drawerOpened, { open: openDrawer, close: closeDrawer }] =
    useDisclosure(false);
  const [compactStack, setCompactStack] =
    useState<CompactStackView>('environments');
  const [activeTab, setActiveTab] = useState<DetailTab>('overview');

  const isWide = useMediaQuery('(min-width: 80em)', true);
  const isLaptop = useMediaQuery(
    '(min-width: 64em) and (max-width: 79.99em)',
    false,
  );
  const isTablet = useMediaQuery(
    '(min-width: 48em) and (max-width: 63.99em)',
    false,
  );
  const isNarrow = !isWide && !isLaptop && !isTablet;

  const spotlightActions: SpotlightActionData[] = [
    {
      id: 'theme-light',
      label: 'Theme: Light Ocean',
      description: 'Switch interface to Light Ocean color scheme',
      onClick: () => setColorScheme('light'),
      leftSection: <Sun size={16} aria-hidden="true" />,
    },
    {
      id: 'theme-dark',
      label: 'Theme: Dark Ocean',
      description: 'Switch interface to Dark Ocean color scheme',
      onClick: () => setColorScheme('dark'),
      leftSection: <Moon size={16} aria-hidden="true" />,
    },
    {
      id: 'theme-auto',
      label: 'Theme: System Auto',
      description: 'Follow operating system appearance preference',
      onClick: () => setColorScheme('auto'),
      leftSection: <Monitor size={16} aria-hidden="true" />,
    },
    {
      id: 'nav-environments',
      label: 'View Environments',
      description: 'Focus the environments workspace pane',
      onClick: () => {
        if (isNarrow) {
          setCompactStack('environments');
        } else if (isTablet) {
          openDrawer();
        }
      },
      leftSection: <FolderTree size={16} aria-hidden="true" />,
    },
    {
      id: 'nav-tools',
      label: 'Tools',
      description: 'Tools route (/neosco-launcher/tools)',
      onClick: () => {
        setActiveTab('overview');
      },
      leftSection: <Wrench size={16} aria-hidden="true" />,
    },
  ];

  const handleSchemeChange = (value: string) => {
    if (value === 'light' || value === 'dark' || value === 'auto') {
      setColorScheme(value as ColorSchemeChoice);
    }
  };

  return (
    <>
      <Spotlight
        actions={spotlightActions}
        nothingFound="No matching commands"
        highlightQuery
        shortcut={['mod + K']}
        searchProps={{
          leftSection: <Search size={16} aria-hidden="true" />,
          placeholder: 'Search environments, apps, or commands...',
        }}
      />

      <Drawer
        opened={drawerOpened && isTablet}
        onClose={closeDrawer}
        title="Workspace Navigation"
        size="lg"
        padding="md"
      >
        <Stack gap="md">
          <EnvironmentsPane />
          <ApplicationsPane />
        </Stack>
      </Drawer>

      <AppShell
        header={{ height: 56 }}
        padding="md"
        styles={{
          main: {
            display: 'flex',
            flexDirection: 'column',
            minHeight: '100dvh',
          },
        }}
      >
        <AppShell.Header className="ocean-header" px="md">
          <Group h="100%" justify="space-between" align="center" wrap="nowrap">
            <Group gap="sm" wrap="nowrap">
              {isLaptop ? (
                <Tooltip
                  label={
                    railExpanded
                      ? 'Collapse environment rail'
                      : 'Expand environment rail'
                  }
                >
                  <ActionIcon
                    variant="subtle"
                    size="lg"
                    miw={40}
                    mih={40}
                    aria-label={
                      railExpanded
                        ? 'Collapse environment rail'
                        : 'Expand environment rail'
                    }
                    onClick={() => setRailExpanded((prev) => !prev)}
                  >
                    {railExpanded ? (
                      <PanelLeftClose size={18} aria-hidden="true" />
                    ) : (
                      <PanelLeftOpen size={18} aria-hidden="true" />
                    )}
                  </ActionIcon>
                </Tooltip>
              ) : null}

              {isTablet ? (
                <ActionIcon
                  variant="subtle"
                  size="lg"
                  miw={40}
                  mih={40}
                  aria-label="Open navigation drawer"
                  onClick={openDrawer}
                >
                  <PanelLeftOpen size={18} aria-hidden="true" />
                </ActionIcon>
              ) : null}

              <Group gap="xs" wrap="nowrap">
                <Layers size={20} aria-hidden="true" />
                <Text fw={600} size="sm" style={{ whiteSpace: 'nowrap' }}>
                  Neosco Launcher
                </Text>
              </Group>

              <Badge
                variant="light"
                size="sm"
                visibleFrom="sm"
                className="ocean-mono"
              >
                Local
              </Badge>
            </Group>

            <Group gap="xs" wrap="nowrap">
              <Button
                variant="default"
                size="xs"
                mih={36}
                leftSection={<Search size={14} aria-hidden="true" />}
                rightSection={
                  <Kbd size="xs" visibleFrom="sm">
                    ⌘K
                  </Kbd>
                }
                aria-label="Open command palette"
                onClick={() => spotlight.open()}
              >
                <Text size="xs" visibleFrom="xs">
                  Search
                </Text>
              </Button>

              <SegmentedControl
                size="xs"
                aria-label="Color scheme"
                value={colorScheme}
                onChange={handleSchemeChange}
                data={[
                  {
                    value: 'light',
                    label: (
                      <Group gap={4} wrap="nowrap">
                        <Sun size={13} aria-hidden="true" />
                        <Text size="xs" visibleFrom="md">
                          Light
                        </Text>
                      </Group>
                    ),
                  },
                  {
                    value: 'dark',
                    label: (
                      <Group gap={4} wrap="nowrap">
                        <Moon size={13} aria-hidden="true" />
                        <Text size="xs" visibleFrom="md">
                          Dark
                        </Text>
                      </Group>
                    ),
                  },
                  {
                    value: 'auto',
                    label: (
                      <Group gap={4} wrap="nowrap">
                        <Monitor size={13} aria-hidden="true" />
                        <Text size="xs" visibleFrom="md">
                          System
                        </Text>
                      </Group>
                    ),
                  },
                ]}
              />
            </Group>
          </Group>
        </AppShell.Header>

        <AppShell.Main>
          {isWide ? (
            <Box
              data-layout-tier="wide"
              style={{
                flex: 1,
                display: 'grid',
                gridTemplateColumns:
                  'minmax(220px, 260px) minmax(260px, 320px) minmax(0, 1fr)',
                gap: 'var(--mantine-spacing-md)',
              }}
            >
              <EnvironmentsPane />
              <ApplicationsPane />
              <DetailPane activeTab={activeTab} onTabChange={setActiveTab} />
            </Box>
          ) : null}

          {isLaptop ? (
            <Box
              data-layout-tier="laptop"
              style={{
                flex: 1,
                display: 'grid',
                gridTemplateColumns: railExpanded
                  ? 'minmax(200px, 240px) minmax(240px, 300px) minmax(0, 1fr)'
                  : 'minmax(260px, 320px) minmax(0, 1fr)',
                gap: 'var(--mantine-spacing-md)',
              }}
            >
              {railExpanded ? <EnvironmentsPane /> : null}
              <ApplicationsPane />
              <DetailPane activeTab={activeTab} onTabChange={setActiveTab} />
            </Box>
          ) : null}

          {isTablet ? (
            <Box
              data-layout-tier="tablet"
              style={{ flex: 1, display: 'flex', flexDirection: 'column' }}
            >
              <DetailPane activeTab={activeTab} onTabChange={setActiveTab} />
            </Box>
          ) : null}

          {isNarrow ? (
            <Stack
              data-layout-tier="compact"
              gap="sm"
              style={{ flex: 1 }}
            >
              <Group justify="space-between" align="center" wrap="nowrap">
                <Breadcrumbs>
                  <Button
                    variant="subtle"
                    size="xs"
                    mih={40}
                    onClick={() => setCompactStack('environments')}
                  >
                    Environments
                  </Button>
                  {compactStack !== 'environments' ? (
                    <Button
                      variant="subtle"
                      size="xs"
                      mih={40}
                      onClick={() => setCompactStack('applications')}
                    >
                      Apps
                    </Button>
                  ) : null}
                  {compactStack === 'detail' ? (
                    <Text size="xs" fw={600}>
                      Detail
                    </Text>
                  ) : null}
                </Breadcrumbs>

                {compactStack !== 'environments' ? (
                  <Button
                    variant="default"
                    size="xs"
                    mih={40}
                    leftSection={<ArrowLeft size={14} aria-hidden="true" />}
                    onClick={() =>
                      setCompactStack(
                        compactStack === 'detail'
                          ? 'applications'
                          : 'environments',
                      )
                    }
                  >
                    Back
                  </Button>
                ) : null}
              </Group>

              <Box style={{ flex: 1 }}>
                {compactStack === 'environments' ? (
                  <EnvironmentsPane
                    showNextAction
                    onSelectEmptyNext={() => setCompactStack('applications')}
                  />
                ) : null}
                {compactStack === 'applications' ? (
                  <ApplicationsPane
                    showNextAction
                    onSelectEmptyNext={() => setCompactStack('detail')}
                  />
                ) : null}
                {compactStack === 'detail' ? (
                  <DetailPane activeTab={activeTab} onTabChange={setActiveTab} />
                ) : null}
              </Box>
            </Stack>
          ) : null}
        </AppShell.Main>
      </AppShell>
    </>
  );
}

export function App() {
  return (
    <MantineProvider
      theme={oceanTheme}
      cssVariablesResolver={oceanCssVariablesResolver}
      defaultColorScheme="auto"
    >
      <Notifications />
      <LauncherShell />
    </MantineProvider>
  );
}

export default App;
