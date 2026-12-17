import { Stack, useLocalSearchParams } from 'expo-router';
import { useEffect, useMemo, useState } from 'react';
import { ActivityIndicator, Linking, Pressable, ScrollView, Text, View } from 'react-native';

import {
  Badge,
  Card,
  ErrorText,
  colors,
  errorText,
  severityColor,
  styles,
  when,
} from '../../components/ui';
import type { Finding, ScanJob } from '../../lib/api';
import { useAuth } from '../../lib/auth';
import { SCANNER_LABEL } from '../../lib/labels';

const ORDER = { high: 0, medium: 1, low: 2, info: 3 } as const;

function FindingRow({ f }: { f: Finding }) {
  const tone = severityColor[f.severity] ?? severityColor.info;
  const link = f.source_url && /^https?:\/\//.test(f.source_url) ? f.source_url : null;
  return (
    <Card style={{ borderLeftWidth: 4, borderLeftColor: tone.fg }}>
      <View style={[styles.row, { justifyContent: 'space-between' }]}>
        <Text style={styles.muted}>{f.category}</Text>
        <Badge label={f.severity} tone={tone} />
      </View>
      <Text style={styles.h2}>{f.title}</Text>
      <Text style={styles.text} selectable>
        {f.value}
      </Text>
      {link ? (
        <Pressable onPress={() => Linking.openURL(link)}>
          <Text style={{ color: colors.primary }} numberOfLines={1}>
            {link}
          </Text>
        </Pressable>
      ) : null}
    </Card>
  );
}

export default function ScanDetail() {
  const { id } = useLocalSearchParams<{ id: string }>();
  const { api } = useAuth();
  const [job, setJob] = useState<ScanJob | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let stop = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      try {
        const j = await api.scan(id);
        if (stop) return;
        setJob(j);
        setError(null);
        if (j.status === 'queued' || j.status === 'running') timer = setTimeout(tick, 2000);
      } catch (e) {
        if (!stop) setError(errorText(e));
      }
    };
    void tick();
    return () => {
      stop = true;
      if (timer) clearTimeout(timer);
    };
  }, [api, id]);

  const findings = useMemo(
    () =>
      [...(job?.result?.findings ?? [])].sort(
        (a, b) => (ORDER[a.severity] ?? 9) - (ORDER[b.severity] ?? 9),
      ),
    [job],
  );

  const busy = job && (job.status === 'queued' || job.status === 'running');

  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content}>
      <Stack.Screen options={{ title: job ? (SCANNER_LABEL[job.scanner] ?? job.scanner) : 'Scan' }} />
      <ErrorText error={error} />
      {!job && !error ? <ActivityIndicator color={colors.primary} /> : null}
      {job ? (
        <>
          <Card>
            <View style={[styles.row, { justifyContent: 'space-between' }]}>
              <Text style={[styles.h1, { flex: 1 }]} numberOfLines={2}>
                {job.label}
              </Text>
              <Badge label={job.status} />
            </View>
            <Text style={styles.muted}>Started {when(job.created_at)}</Text>
            {job.purpose ? <Text style={styles.muted}>Reason: {job.purpose}</Text> : null}
          </Card>
          {busy ? (
            <View style={[styles.row, { justifyContent: 'center', padding: 16 }]}>
              <ActivityIndicator color={colors.primary} />
              <Text style={styles.muted}>Scanning. This can take a minute.</Text>
            </View>
          ) : null}
          {job.status === 'failed' ? <ErrorText error={job.error || 'The scan failed.'} /> : null}
          {job.status === 'succeeded' ? (
            <Text style={styles.h2}>
              {findings.length} finding{findings.length === 1 ? '' : 's'}
            </Text>
          ) : null}
          {findings.map((f, i) => (
            <FindingRow key={`${f.category}-${i}`} f={f} />
          ))}
          {job.result?.errors?.length ? (
            <Card>
              <Text style={styles.h2}>Could not check</Text>
              {job.result.errors.map((e, i) => (
                <Text key={i} style={styles.muted}>
                  • {e}
                </Text>
              ))}
            </Card>
          ) : null}
        </>
      ) : null}
    </ScrollView>
  );
}
