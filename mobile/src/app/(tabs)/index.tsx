import { useFocusEffect, useRouter } from 'expo-router';
import { useCallback, useState } from 'react';
import { FlatList, Pressable, RefreshControl, Text, View } from 'react-native';

import { Badge, Card, Empty, ErrorText, colors, errorText, styles, when } from '../../components/ui';
import type { ScanJob } from '../../lib/api';
import { useAuth } from '../../lib/auth';
import { SCANNER_LABEL } from '../../lib/labels';

function summary(job: ScanJob): string {
  if (job.status === 'failed') return job.error || 'Failed';
  if (job.status !== 'succeeded') return job.status === 'queued' ? 'Waiting to start' : 'Running…';
  const n = job.result?.findings.length ?? 0;
  const high = job.result?.findings.filter((f) => f.severity === 'high').length ?? 0;
  return `${n} finding${n === 1 ? '' : 's'}${high ? `, ${high} high` : ''}`;
}

export default function Scans() {
  const { api } = useAuth();
  const router = useRouter();
  const [scans, setScans] = useState<ScanJob[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const load = useCallback(async () => {
    try {
      setScans(await api.scans());
      setError(null);
    } catch (e) {
      setError(errorText(e));
    }
  }, [api]);

  useFocusEffect(
    useCallback(() => {
      void load();
    }, [load]),
  );

  async function refresh() {
    setRefreshing(true);
    await load();
    setRefreshing(false);
  }

  return (
    <FlatList
      style={styles.screen}
      contentContainerStyle={styles.content}
      data={scans ?? []}
      keyExtractor={(s) => s.id}
      refreshControl={<RefreshControl refreshing={refreshing} onRefresh={refresh} />}
      ListHeaderComponent={<ErrorText error={error} />}
      ListEmptyComponent={
        scans ? (
          <Empty
            title="No scans yet"
            body="Start one from the New scan tab: look up a username, a domain or a photo's metadata."
          />
        ) : undefined
      }
      renderItem={({ item }) => (
        <Pressable onPress={() => router.push(`/scan/${item.id}`)}>
          <Card>
            <View style={[styles.row, { justifyContent: 'space-between' }]}>
              <Text style={styles.muted}>{SCANNER_LABEL[item.scanner] ?? item.scanner}</Text>
              <Badge label={item.status} />
            </View>
            <Text style={styles.h2} numberOfLines={1}>
              {item.label}
            </Text>
            <Text style={{ color: item.status === 'failed' ? colors.danger : colors.text }}>
              {summary(item)}
            </Text>
            <Text style={styles.hint}>{when(item.created_at)}</Text>
          </Card>
        </Pressable>
      )}
    />
  );
}
