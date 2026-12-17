import Constants from 'expo-constants';
import { Alert, ScrollView, Text } from 'react-native';

import { Button, Card, styles } from '../../components/ui';
import { useAuth } from '../../lib/auth';

export default function Account() {
  const { user, server, config, signOut, forgetServer } = useAuth();
  const local = config?.mode === 'local';

  function confirmSignOut() {
    Alert.alert('Sign out?', 'You will need to sign in again to use the app.', [
      { text: 'Cancel', style: 'cancel' },
      { text: 'Sign out', style: 'destructive', onPress: () => void signOut() },
    ]);
  }

  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content}>
      <Card>
        <Text style={styles.h2}>{user?.name || user?.email || 'Signed in'}</Text>
        {user?.email ? <Text style={styles.muted}>{user.email}</Text> : null}
        {user ? <Text style={styles.muted}>Role: {user.role}</Text> : null}
      </Card>
      <Card>
        <Text style={styles.label}>Server</Text>
        <Text style={styles.text} selectable>
          {server}
        </Text>
        {config ? (
          <Text style={styles.muted}>
            {local ? 'Single-user install' : 'Hosted service'} · server v{config.version}
          </Text>
        ) : null}
      </Card>
      {local ? null : <Button title="Sign out" variant="danger" onPress={confirmSignOut} />}
      <Button
        title={local ? 'Use a different server' : 'Sign out and use a different server'}
        variant="secondary"
        onPress={async () => {
          await signOut();
          await forgetServer();
        }}
      />
      <Text style={[styles.hint, { textAlign: 'center' }]}>
        App v{Constants.expoConfig?.version ?? '?'} · Scan only people and assets you are
        authorized to investigate.
      </Text>
    </ScrollView>
  );
}
