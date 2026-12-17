import { useState } from 'react';
import { KeyboardAvoidingView, Platform, ScrollView, Text, View } from 'react-native';

import { Button, ErrorText, Field, errorText, styles } from '../components/ui';
import { useAuth } from '../lib/auth';

export default function Login() {
  const { config, server, signInWithBrowser, signInWithPassword, forgetServer } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<'sso' | 'password' | null>(null);

  // Older servers (before mobile sign-in) have no config endpoint: offer both.
  const sso = config ? config.sso : true;
  const passwordLogin = config ? config.password_login : true;

  async function browser() {
    setBusy('sso');
    setError(null);
    try {
      await signInWithBrowser();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(null);
    }
  }

  async function submit() {
    if (!email || !password) return setError('Enter your email and password.');
    setBusy('password');
    setError(null);
    try {
      await signInWithPassword(email, password);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(null);
    }
  }

  return (
    <KeyboardAvoidingView
      style={styles.screen}
      behavior={Platform.OS === 'ios' ? 'padding' : undefined}
    >
      <ScrollView contentContainerStyle={styles.content} keyboardShouldPersistTaps="handled">
        <Text style={styles.muted}>{server}</Text>
        <ErrorText error={error} />
        {sso ? (
          <View style={{ gap: 8 }}>
            <Button
              title={`Sign in with ${config?.sso_name || 'SSO'}`}
              onPress={browser}
              busy={busy === 'sso'}
              disabled={!!busy}
            />
            <Text style={styles.hint}>
              Opens your server's sign-in page in the browser, then brings you back here.
            </Text>
          </View>
        ) : null}
        {sso && passwordLogin ? (
          <Text style={[styles.muted, { textAlign: 'center' }]}>or</Text>
        ) : null}
        {passwordLogin ? (
          <View style={{ gap: 12 }}>
            <Field
              label="Email"
              value={email}
              onChangeText={setEmail}
              autoCapitalize="none"
              autoComplete="email"
              keyboardType="email-address"
              textContentType="username"
            />
            <Field
              label="Password"
              value={password}
              onChangeText={setPassword}
              secureTextEntry
              autoComplete="current-password"
              textContentType="password"
              returnKeyType="go"
              onSubmitEditing={submit}
            />
            <Button
              title="Sign in"
              variant={sso ? 'secondary' : 'primary'}
              onPress={submit}
              busy={busy === 'password'}
              disabled={!!busy}
            />
          </View>
        ) : null}
        {!sso && !passwordLogin ? (
          <Text style={styles.text}>This server has no sign-in method turned on.</Text>
        ) : null}
        <Button title="Use a different server" variant="secondary" onPress={forgetServer} />
      </ScrollView>
    </KeyboardAvoidingView>
  );
}
