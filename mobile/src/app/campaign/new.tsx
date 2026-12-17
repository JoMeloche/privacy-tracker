import { useRouter } from 'expo-router';
import { useState } from 'react';
import { KeyboardAvoidingView, Platform, ScrollView, Switch, Text, View } from 'react-native';

import { Button, ErrorText, Field, errorText, styles } from '../../components/ui';
import { useAuth } from '../../lib/auth';

function list(text: string): string[] {
  return text
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export default function NewCampaign() {
  const { api } = useAuth();
  const router = useRouter();
  const [form, setForm] = useState({
    name: '',
    first: '',
    last: '',
    emails: '',
    phones: '',
    street: '',
    city: '',
    state: '',
    postal: '',
    country: 'US',
  });
  const [consent, setConsent] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const set = (k: keyof typeof form) => (v: string) => setForm((f) => ({ ...f, [k]: v }));

  async function submit() {
    setError(null);
    if (!form.first.trim() || !form.last.trim()) return setError('Enter a first and last name.');
    if (!list(form.emails).length) return setError('Enter at least one email address.');
    if (!consent) return setError('Confirm that you may act for this person.');
    const hasAddress = form.street || form.city || form.postal;
    setBusy(true);
    try {
      const camp = await api.createCampaign(
        form.name.trim() || `${form.first.trim()} ${form.last.trim()}`,
        {
          first_name: form.first.trim(),
          last_name: form.last.trim(),
          emails: list(form.emails),
          phones: list(form.phones),
          addresses: hasAddress
            ? [
                {
                  street: form.street.trim() || undefined,
                  city: form.city.trim() || undefined,
                  state: form.state.trim() || undefined,
                  postal_code: form.postal.trim() || undefined,
                  country: form.country.trim().toUpperCase() || 'US',
                },
              ]
            : [],
        },
      );
      router.replace(`/campaign/${camp.id}`);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <KeyboardAvoidingView
      style={styles.screen}
      behavior={Platform.OS === 'ios' ? 'padding' : undefined}
    >
      <ScrollView contentContainerStyle={styles.content} keyboardShouldPersistTaps="handled">
        <Text style={styles.text}>
          Requests go to every data broker in the server's catalog. The details below are what
          brokers need to find the person. They are stored encrypted on your server.
        </Text>
        <Field label="Campaign name (optional)" value={form.name} onChangeText={set('name')} />
        <Field label="First name" value={form.first} onChangeText={set('first')} />
        <Field label="Last name" value={form.last} onChangeText={set('last')} />
        <Field
          label="Email addresses"
          value={form.emails}
          onChangeText={set('emails')}
          autoCapitalize="none"
          keyboardType="email-address"
          hint="Separate several with commas."
        />
        <Field
          label="Phone numbers (optional)"
          value={form.phones}
          onChangeText={set('phones')}
          keyboardType="phone-pad"
        />
        <Text style={styles.label}>Current address (optional, many brokers ask for it)</Text>
        <Field label="Street" value={form.street} onChangeText={set('street')} />
        <View style={styles.row}>
          <View style={{ flex: 2 }}>
            <Field label="City" value={form.city} onChangeText={set('city')} />
          </View>
          <View style={{ flex: 1 }}>
            <Field label="State" value={form.state} onChangeText={set('state')} />
          </View>
        </View>
        <View style={styles.row}>
          <View style={{ flex: 1 }}>
            <Field label="Postal code" value={form.postal} onChangeText={set('postal')} />
          </View>
          <View style={{ flex: 1 }}>
            <Field
              label="Country"
              value={form.country}
              onChangeText={set('country')}
              autoCapitalize="characters"
              maxLength={2}
            />
          </View>
        </View>
        <View style={[styles.row, { justifyContent: 'space-between' }]}>
          <Text style={[styles.text, { flex: 1 }]}>
            This is me, or I have this person's permission to request deletion of their data.
          </Text>
          <Switch value={consent} onValueChange={setConsent} />
        </View>
        <ErrorText error={error} />
        <Button title="Start sending requests" onPress={submit} busy={busy} />
      </ScrollView>
    </KeyboardAvoidingView>
  );
}
