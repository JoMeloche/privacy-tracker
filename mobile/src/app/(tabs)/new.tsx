import * as DocumentPicker from 'expo-document-picker';
import * as ImagePicker from 'expo-image-picker';
import { useRouter } from 'expo-router';
import { useEffect, useState } from 'react';
import { KeyboardAvoidingView, Platform, Pressable, ScrollView, Switch, Text, View } from 'react-native';

import { Button, Card, ErrorText, Field, errorText, styles } from '../../components/ui';
import type { Scanner, UploadFile } from '../../lib/api';
import { useAuth } from '../../lib/auth';
import { TARGET_PLACEHOLDER } from '../../lib/labels';

export default function NewScan() {
  const { api, user } = useAuth();
  const router = useRouter();
  const [scanners, setScanners] = useState<Scanner[]>([]);
  const [choice, setChoice] = useState<string>('username');
  const [target, setTarget] = useState('');
  const [file, setFile] = useState<UploadFile | null>(null);
  const [purpose, setPurpose] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api
      .scanners()
      .then((list) => {
        // The pipeline test scanner is for admins checking the worker.
        const visible = list.filter((s) => s.name !== 'echo' || user?.role === 'admin');
        setScanners(visible);
        if (visible.length && !visible.some((s) => s.name === choice)) setChoice(visible[0].name);
      })
      .catch((e) => setError(errorText(e)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api]);

  const scanner = scanners.find((s) => s.name === choice);
  const isFile = scanner?.target_kind === 'file';

  async function pickDocument() {
    const res = await DocumentPicker.getDocumentAsync({ copyToCacheDirectory: true });
    if (!res.canceled && res.assets[0]) {
      const a = res.assets[0];
      setFile({ uri: a.uri, name: a.name, mimeType: a.mimeType });
    }
  }

  async function pickPhoto() {
    const res = await ImagePicker.launchImageLibraryAsync({
      mediaTypes: ['images', 'videos'],
      quality: 1,
      allowsEditing: false,
      // Ask iOS for the original file so its metadata is kept.
      preferredAssetRepresentationMode:
        ImagePicker.UIImagePickerPreferredAssetRepresentationMode.Current,
    });
    if (!res.canceled && res.assets[0]) {
      const a = res.assets[0];
      setFile({
        uri: a.uri,
        name: a.fileName || a.uri.split('/').pop() || 'photo.jpg',
        mimeType: a.mimeType,
      });
    }
  }

  async function submit() {
    setError(null);
    if (!scanner) return setError('Choose what to scan.');
    if (isFile ? !file : !target.trim()) {
      return setError(isFile ? 'Choose a file to scan.' : 'Enter what to scan.');
    }
    if (!purpose.trim()) return setError('Say why you are running this scan.');
    if (!authorized) return setError('Confirm that you are allowed to scan this.');
    setBusy(true);
    try {
      const job = isFile
        ? await api.uploadScan(file!, purpose, scanner.name)
        : await api.startScan(scanner.name, target, purpose);
      setTarget('');
      setFile(null);
      setPurpose('');
      setAuthorized(false);
      router.push(`/scan/${job.id}`);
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
        <Text style={styles.label}>What do you want to check?</Text>
        {scanners.map((s) => (
          <Pressable key={s.name} onPress={() => setChoice(s.name)}>
            <Card style={s.name === choice ? styles.chipOn : undefined}>
              <Text style={styles.h2}>{s.title}</Text>
              {s.description ? <Text style={styles.muted}>{s.description}</Text> : null}
            </Card>
          </Pressable>
        ))}

        {scanner && !isFile ? (
          <Field
            label={scanner.target_kind === 'domain' ? 'Domain' : 'Username'}
            value={target}
            onChangeText={setTarget}
            placeholder={TARGET_PLACEHOLDER[scanner.target_kind]}
            autoCapitalize="none"
            autoCorrect={false}
            keyboardType={scanner.target_kind === 'domain' ? 'url' : 'default'}
          />
        ) : null}

        {isFile ? (
          <View style={{ gap: 8 }}>
            <Text style={styles.label}>File</Text>
            <View style={[styles.row, { flexWrap: 'wrap' }]}>
              <Button title="Choose photo" variant="secondary" onPress={pickPhoto} />
              <Button title="Choose file" variant="secondary" onPress={pickDocument} />
            </View>
            {file ? <Text style={styles.text}>Selected: {file.name}</Text> : null}
            <Text style={styles.hint}>
              Phones can remove location data when you pick from the photo library. Use Choose
              file to scan the exact file you plan to share.
            </Text>
          </View>
        ) : null}

        <Field
          label="Why are you running this scan?"
          value={purpose}
          onChangeText={setPurpose}
          placeholder="Checking my own accounts"
          multiline
          hint="Saved in the audit log with your name."
        />

        <View style={[styles.row, { justifyContent: 'space-between' }]}>
          <Text style={[styles.text, { flex: 1 }]}>
            This is me, something I own, or I am authorized to investigate it.
          </Text>
          <Switch value={authorized} onValueChange={setAuthorized} />
        </View>

        <ErrorText error={error} />
        <Button title="Start scan" onPress={submit} busy={busy} />
      </ScrollView>
    </KeyboardAvoidingView>
  );
}
