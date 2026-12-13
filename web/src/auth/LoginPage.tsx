import { useState } from 'react';
import { Alert, Button, Card, PasswordInput, Stack, Text, TextInput, Title } from '@mantine/core';
import { IconActivity } from '@tabler/icons-react';
import { useAuth } from './AuthContext';

export function LoginPage() {
  const { login } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError('');
    try { await login(email, password); }
    catch (reason) { setError(reason instanceof Error ? reason.message : 'Sign-in failed.'); }
    finally { setBusy(false); }
  }

  return <main className="auth-screen"><Card className="auth-card" padding="xl" shadow="md">
    <div className="auth-brand"><span className="brand-mark"><IconActivity size={19} /></span><Text size="lg" fw={800}>hanabi</Text></div>
    <Title order={2} mt="lg">Sign in to Hanabi</Title><Text c="dimmed" size="sm" mb="md">Use the administrator account provisioned for this deployment.</Text>
    <form onSubmit={(event) => void submit(event)}><Stack>
      {error && <Alert color="red" role="alert">{error}</Alert>}
      <TextInput label="Email" type="email" autoComplete="username" value={email} onChange={(event) => setEmail(event.currentTarget.value)} required autoFocus />
      <PasswordInput label="Password" autoComplete="current-password" value={password} onChange={(event) => setPassword(event.currentTarget.value)} required />
      <Button type="submit" loading={busy} fullWidth mt="sm">Sign in</Button>
    </Stack></form>
  </Card></main>;
}
