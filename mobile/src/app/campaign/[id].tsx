import { useLocalSearchParams } from 'expo-router';
import { useCallback, useEffect, useState } from 'react';
import { ActivityIndicator, RefreshControl, ScrollView, Text, View } from 'react-native';

import { Badge, Button, Card, ErrorText, colors, errorText, styles, when } from '../../components/ui';
import type { Campaign, RemovalRequest } from '../../lib/api';
import { useAuth } from '../../lib/auth';
import { REQUEST_STATUS_LABEL } from '../../lib/labels';

// Statuses where sending again can help. Missing info and manual steps need the person first.
const RETRYABLE = new Set(['failed', 'rejected', 'dry_run']);

function RequestRow({ r, onRetry }: { r: RemovalRequest; onRetry: (id: string) => void }) {
  return (
    <Card>
      <View style={[styles.row, { justifyContent: 'space-between' }]}>
        <Text style={[styles.h2, { flex: 1 }]}>{r.broker_name}</Text>
        <Badge label={r.status} />
      </View>
      <Text style={styles.muted}>
        {REQUEST_STATUS_LABEL[r.status] ?? r.status}
        {r.law ? ` · ${r.law.toUpperCase()}` : ''}
        {r.method_type && r.method_type !== 'manual' ? ` · by ${r.method_type.replace(/_/g, ' ')}` : ''}
      </Text>
      {r.status_reason ? <Text style={styles.text}>{r.status_reason}</Text> : null}
      {r.sent_at ? <Text style={styles.hint}>Sent {when(r.sent_at)}</Text> : null}
      {r.deadline_at ? <Text style={styles.hint}>Legal deadline {when(r.deadline_at)}</Text> : null}
      {r.open_tasks ? (
        <Text style={{ color: colors.warn }}>Needs you: see the to-do list.</Text>
      ) : null}
      {RETRYABLE.has(r.status) ? (
        <Button title="Try again" variant="secondary" onPress={() => onRetry(r.id)} />
      ) : null}
    </Card>
  );
}

export default function CampaignDetail() {
  const { id } = useLocalSearchParams<{ id: string }>();
  const { api } = useAuth();
  const [camp, setCamp] = useState<Campaign | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [running, setRunning] = useState(false);

  const load = useCallback(async () => {
    try {
      setCamp(await api.campaign(id));
      setError(null);
    } catch (e) {
      setError(errorText(e));
    }
  }, [api, id]);

  useEffect(() => {
    void load();
  }, [load]);

  async function runAgain() {
    setRunning(true);
    try {
      await api.runCampaign(id);
      setTimeout(load, 1500);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setRunning(false);
    }
  }

  async function retry(requestId: string) {
    try {
      await api.retryRequest(requestId);
      setTimeout(load, 1500);
    } catch (e) {
      setError(errorText(e));
    }
  }

  return (
    <ScrollView
      style={styles.screen}
      contentContainerStyle={styles.content}
      refreshControl={
        <RefreshControl
          refreshing={refreshing}
          onRefresh={async () => {
            setRefreshing(true);
            await load();
            setRefreshing(false);
          }}
        />
      }
    >
      <ErrorText error={error} />
      {!camp && !error ? <ActivityIndicator color={colors.primary} /> : null}
      {camp ? (
        <>
          <Text style={styles.h1}>{camp.name}</Text>
          <Text style={styles.muted}>Started {when(camp.created_at)}</Text>
          <Button
            title="Process again now"
            variant="secondary"
            onPress={runAgain}
            busy={running}
          />
          {(camp.requests ?? []).map((r) => (
            <RequestRow key={r.id} r={r} onRetry={retry} />
          ))}
        </>
      ) : null}
    </ScrollView>
  );
}
