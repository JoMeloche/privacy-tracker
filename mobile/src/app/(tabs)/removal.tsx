import { useFocusEffect, useRouter } from 'expo-router';
import { useCallback, useState } from 'react';
import { Linking, Pressable, RefreshControl, ScrollView, Text, View } from 'react-native';

import {
  Badge,
  Button,
  Card,
  Empty,
  ErrorText,
  Notice,
  errorText,
  styles,
  when,
} from '../../components/ui';
import type { Campaign, ManualTask, RemovalStatus } from '../../lib/api';
import { useAuth } from '../../lib/auth';
import { REQUEST_STATUS_LABEL } from '../../lib/labels';

function TaskCard({ task, onDone }: { task: ManualTask; onDone: () => void }) {
  const { api } = useAuth();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function finish(outcome: 'completed' | 'dismissed') {
    setBusy(true);
    try {
      await api.finishTask(task.id, outcome);
      onDone();
    } catch (e) {
      setError(errorText(e));
      setBusy(false);
    }
  }

  return (
    <Card>
      <Badge label={task.kind} />
      <Text style={styles.h2}>{task.title}</Text>
      <Text style={styles.text}>{task.instructions}</Text>
      {Object.entries(task.values).map(([k, v]) => (
        <Text key={k} style={styles.muted} selectable>
          {k.replace(/_/g, ' ')}: <Text style={styles.text}>{v}</Text>
        </Text>
      ))}
      <ErrorText error={error} />
      <View style={[styles.row, { flexWrap: 'wrap' }]}>
        {task.url ? (
          <Button title="Open page" variant="secondary" onPress={() => Linking.openURL(task.url!)} />
        ) : null}
        <Button title="Done" onPress={() => finish('completed')} busy={busy} />
        <Button title="Skip" variant="secondary" onPress={() => finish('dismissed')} disabled={busy} />
      </View>
    </Card>
  );
}

export default function Removal() {
  const { api } = useAuth();
  const router = useRouter();
  const [status, setStatus] = useState<RemovalStatus | null>(null);
  const [campaigns, setCampaigns] = useState<Campaign[] | null>(null);
  const [tasks, setTasks] = useState<ManualTask[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const load = useCallback(async () => {
    try {
      const [s, c, t] = await Promise.all([api.removalStatus(), api.campaigns(), api.tasks()]);
      setStatus(s);
      setCampaigns(c);
      setTasks(t);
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
    <ScrollView
      style={styles.screen}
      contentContainerStyle={styles.content}
      refreshControl={<RefreshControl refreshing={refreshing} onRefresh={refresh} />}
    >
      <ErrorText error={error} />
      {status?.dry_run ? (
        <Notice>
          Dry run is on, so nothing is sent to data brokers yet. An admin turns it off on the
          server with PTS_REMOVAL_DRY_RUN=false.
        </Notice>
      ) : null}
      {status && !status.dry_run && !status.smtp_configured ? (
        <Notice>Email sending is not set up on the server, so email requests will wait.</Notice>
      ) : null}

      <Button title="New removal campaign" onPress={() => router.push('/campaign/new')} />

      {tasks.length ? (
        <>
          <Text style={styles.h2}>Your to-do list ({tasks.length})</Text>
          <Text style={styles.muted}>
            These brokers need a person: a captcha, an ID check or a confirmation.
          </Text>
          {tasks.map((t) => (
            <TaskCard key={t.id} task={t} onDone={load} />
          ))}
        </>
      ) : null}

      <Text style={styles.h2}>Campaigns</Text>
      {campaigns && !campaigns.length ? (
        <Empty
          title="No campaigns yet"
          body="A campaign sends deletion requests to every data broker in the catalog for one person."
        />
      ) : null}
      {campaigns?.map((c) => {
        const total = Object.values(c.counts).reduce((a, b) => a + b, 0);
        return (
          <Pressable key={c.id} onPress={() => router.push(`/campaign/${c.id}`)}>
            <Card>
              <Text style={styles.h2}>{c.name}</Text>
              <Text style={styles.muted}>
                {total} broker{total === 1 ? '' : 's'} · started {when(c.created_at)}
              </Text>
              <View style={[styles.row, { flexWrap: 'wrap' }]}>
                {Object.entries(c.counts).map(([k, n]) => (
                  <Badge key={k} label={`${REQUEST_STATUS_LABEL[k] ?? k}: ${n}`} />
                ))}
              </View>
            </Card>
          </Pressable>
        );
      })}
    </ScrollView>
  );
}
