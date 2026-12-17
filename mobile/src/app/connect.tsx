import { useState } from 'react';
import { KeyboardAvoidingView, Platform, ScrollView, Text, View } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';

import { Button, ErrorText, Field, errorText, styles } from '../components/ui';
import { useAuth } from '../lib/auth';
import { normalizeServerUrl } from '../lib/url';

export default function Connect() {
  const { connect } = useAuth();
  const [address, setAddress] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit() {
    const check = normalizeServerUrl(address);
    if (!check.ok) return setError(check.error);
    setBusy(true);
    setError(null);
    try {
      await connect(check.url);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <SafeAreaView style={styles.screen}>
      <KeyboardAvoidingView
        style={{ flex: 1 }}
        behavior={Platform.OS === 'ios' ? 'padding' : undefined}
      >
        <ScrollView contentContainerStyle={[styles.content, { paddingTop: 48 }]}>
          <Text style={{ fontSize: 44 }}>🛡️</Text>
          <Text style={styles.h1}>Privacy Trace Scanner</Text>
          <Text style={styles.text}>
            Connect to your Privacy Trace Scanner server. This is the address you open in your
            browser, for example https://pts.example.com.
          </Text>
          <View style={{ gap: 12, marginTop: 12 }}>
            <Field
              label="Server address"
              value={address}
              onChangeText={setAddress}
              placeholder="https://pts.example.com"
              autoCapitalize="none"
              autoCorrect={false}
              keyboardType="url"
              returnKeyType="go"
              onSubmitEditing={submit}
              hint="Plain http:// only works for addresses on your home network."
            />
            <ErrorText error={error} />
            <Button title="Connect" onPress={submit} busy={busy} />
          </View>
        </ScrollView>
      </KeyboardAvoidingView>
    </SafeAreaView>
  );
}
