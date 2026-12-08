import {
  Alert,
  Box,
  Button,
  Card,
  Center,
  Group,
  PasswordInput,
  Stack,
  Text,
  TextInput,
  Title,
} from '@mantine/core';
import { Lock, ShieldCheck } from 'lucide-react';
import { type FormEvent, useState } from 'react';
import type { LauncherApiClient } from '../api/client';
import type { SessionInfo } from '../api/types';
import logoUrl from '../assets/logo.png';

interface AuthGateProps {
  api: LauncherApiClient;
  session: SessionInfo;
  onAuthenticated: () => Promise<void> | void;
}

export function AuthGate({ api, session, onAuthenticated }: AuthGateProps) {
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [recoveryCode, setRecoveryCode] = useState('');
  const [totpStep, setTotpStep] = useState(session.totpEnabled);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);

    if (session.setupRequired && password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      if (session.setupRequired) {
        await api.setupPassword(password);
        await api.login({ password });
        await onAuthenticated();
        return;
      }

      const res = await api.login({
        password,
        totpCode: totpCode.trim() || undefined,
        recoveryCode: recoveryCode.trim() || undefined,
      });
      if (res.totpRequired) {
        setTotpStep(true);
        setError('Two-factor authentication code is required.');
        return;
      }
      await onAuthenticated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Center h="100vh" p="md" data-testid="auth-gate">
      <Card withBorder w="100%" maw={420} p="xl" className="ocean-pane">
        <Stack gap="md">
          <Box>
            <Group gap="sm" align="center" wrap="nowrap">
              <img
                src={logoUrl}
                alt="Neosco Launcher logo"
                width={40}
                height={40}
                style={{ borderRadius: 8, display: 'block', flexShrink: 0 }}
              />
              <Title order={3}>
                {session.setupRequired
                  ? 'Initial Admin Setup'
                  : 'Sign in to Neosco Launcher'}
              </Title>
            </Group>
            <Text size="sm" c="dimmed" mt={6}>
              {session.setupRequired
                ? 'Create the local operator password to secure admin endpoints.'
                : 'Authenticate to manage environments, apps, backups, SecOps, and fleet nodes.'}
            </Text>
          </Box>

          {error && (
            <Alert color="red" variant="light">
              {error}
            </Alert>
          )}

          <form onSubmit={handleSubmit}>
            <Stack gap="sm">
              <PasswordInput
                label="Admin Password"
                required
                leftSection={<Lock size={15} />}
                value={password}
                onChange={(e) => setPassword(e.currentTarget.value)}
                autoFocus
              />

              {session.setupRequired && (
                <PasswordInput
                  label="Confirm Password"
                  required
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.currentTarget.value)}
                />
              )}

              {!session.setupRequired && totpStep && (
                <>
                  <TextInput
                    label="Authenticator TOTP Code"
                    placeholder="123456"
                    className="ocean-mono"
                    leftSection={<ShieldCheck size={15} />}
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.currentTarget.value)}
                  />
                  <TextInput
                    label="Or Recovery Code"
                    placeholder="Single-use backup code"
                    className="ocean-mono"
                    value={recoveryCode}
                    onChange={(e) => setRecoveryCode(e.currentTarget.value)}
                  />
                </>
              )}

              <Button type="submit" loading={submitting} fullWidth mt="xs">
                {session.setupRequired ? 'Create Password & Sign In' : 'Sign In'}
              </Button>
            </Stack>
          </form>
        </Stack>
      </Card>
    </Center>
  );
}
