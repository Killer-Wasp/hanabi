import { useState } from 'react';
import { Alert, Button, Card, PasswordInput, Stack, TextInput, Title } from '@mantine/core';
import { IconCheck, IconX } from '@tabler/icons-react';
import { api } from '../api/client';
import { useAuth } from './AuthContext';

export function AccountPage() {
  const { user, updateUser, clearSession } = useAuth();
  const [displayName, setDisplayName] = useState(user?.display_name ?? '');
  const [profileError, setProfileError] = useState('');
  const [profileSaved, setProfileSaved] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [passwordError, setPasswordError] = useState('');
  const [savingProfile, setSavingProfile] = useState(false);
  const [savingPassword, setSavingPassword] = useState(false);

  async function saveProfile(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault(); setSavingProfile(true); setProfileError(''); setProfileSaved(false);
    try { updateUser(await api.updateProfile(displayName)); setProfileSaved(true); }
    catch (reason) { setProfileError(reason instanceof Error ? reason.message : 'Profile could not be saved.'); }
    finally { setSavingProfile(false); }
  }

  async function changePassword(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault(); setPasswordError('');
    if (newPassword !== confirmPassword) { setPasswordError('New passwords do not match.'); return; }
    if ([...newPassword].length < 15) { setPasswordError('Use at least 15 characters.'); return; }
    setSavingPassword(true);
    try { await api.changePassword(currentPassword, newPassword); clearSession(); }
    catch (reason) { setPasswordError(reason instanceof Error ? reason.message : 'Password could not be changed.'); }
    finally { setSavingPassword(false); }
  }

  return <>
    <Title order={2} className="page-heading">Account</Title>
    <Card padding="lg" maw={640} mb="md"><Title order={4} mb="md">Profile</Title><form onSubmit={(event) => void saveProfile(event)}><Stack>
      {profileError && <Alert color="red" icon={<IconX size={16} />}>{profileError}</Alert>}{profileSaved && <Alert color="teal" icon={<IconCheck size={16} />}>Profile saved.</Alert>}
      <TextInput label="Email" value={user?.email ?? ''} readOnly description="Email is fixed when the deployment administrator is first provisioned." />
      <TextInput label="Display name" value={displayName} onChange={(event) => setDisplayName(event.currentTarget.value)} required maxLength={120} />
      <Button type="submit" loading={savingProfile} w="fit-content">Save profile</Button>
    </Stack></form></Card>
    <Card padding="lg" maw={640}><Title order={4} mb="md">Change password</Title><form onSubmit={(event) => void changePassword(event)}><Stack>
      {passwordError && <Alert color="red" icon={<IconX size={16} />}>{passwordError}</Alert>}
      <PasswordInput label="Current password" autoComplete="current-password" value={currentPassword} onChange={(event) => setCurrentPassword(event.currentTarget.value)} required />
      <PasswordInput label="New password" autoComplete="new-password" value={newPassword} onChange={(event) => setNewPassword(event.currentTarget.value)} minLength={15} required />
      <PasswordInput label="Confirm new password" autoComplete="new-password" value={confirmPassword} onChange={(event) => setConfirmPassword(event.currentTarget.value)} minLength={15} required />
      <Button type="submit" loading={savingPassword} w="fit-content">Change password</Button>
    </Stack></form></Card>
  </>;
}
