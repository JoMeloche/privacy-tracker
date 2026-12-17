import type { ReactNode } from 'react';
import {
  ActivityIndicator,
  Pressable,
  type PressableProps,
  StyleSheet,
  Text,
  TextInput,
  type TextInputProps,
  View,
  type ViewStyle,
} from 'react-native';

export const colors = {
  bg: '#F4F6FA',
  card: '#FFFFFF',
  text: '#111827',
  muted: '#6B7280',
  border: '#E5E7EB',
  primary: '#2453D6',
  primaryText: '#FFFFFF',
  danger: '#B42318',
  dangerBg: '#FEF3F2',
  warnBg: '#FFFAEB',
  warn: '#B54708',
  ok: '#067647',
  okBg: '#ECFDF3',
};

export const severityColor: Record<string, { fg: string; bg: string }> = {
  high: { fg: '#B42318', bg: '#FEF3F2' },
  medium: { fg: '#B54708', bg: '#FFFAEB' },
  low: { fg: '#175CD3', bg: '#EFF8FF' },
  info: { fg: '#344054', bg: '#F2F4F7' },
};

const statusTone: Record<string, { fg: string; bg: string }> = {
  succeeded: { fg: colors.ok, bg: colors.okBg },
  completed: { fg: colors.ok, bg: colors.okBg },
  failed: { fg: colors.danger, bg: colors.dangerBg },
  rejected: { fg: colors.danger, bg: colors.dangerBg },
  running: { fg: '#175CD3', bg: '#EFF8FF' },
  sent: { fg: '#175CD3', bg: '#EFF8FF' },
  awaiting_confirmation: { fg: colors.warn, bg: colors.warnBg },
  manual: { fg: colors.warn, bg: colors.warnBg },
  needs_info: { fg: colors.warn, bg: colors.warnBg },
};

export function Badge({ label, tone }: { label: string; tone?: { fg: string; bg: string } }) {
  const t = tone ?? statusTone[label] ?? severityColor.info;
  return (
    <View style={[styles.badge, { backgroundColor: t.bg }]}>
      <Text style={[styles.badgeText, { color: t.fg }]}>{label.replace(/_/g, ' ')}</Text>
    </View>
  );
}

export function Card({ children, style }: { children: ReactNode; style?: ViewStyle }) {
  return <View style={[styles.card, style]}>{children}</View>;
}

export function Button({
  title,
  onPress,
  variant = 'primary',
  busy,
  disabled,
  ...rest
}: PressableProps & {
  title: string;
  variant?: 'primary' | 'secondary' | 'danger';
  busy?: boolean;
}) {
  const off = disabled || busy;
  return (
    <Pressable
      accessibilityRole="button"
      onPress={onPress}
      disabled={off}
      style={({ pressed }) => [
        styles.button,
        variant === 'primary' && styles.buttonPrimary,
        variant === 'danger' && styles.buttonDanger,
        (pressed || off) && { opacity: 0.6 },
      ]}
      {...rest}
    >
      {busy ? (
        <ActivityIndicator color={variant === 'secondary' ? colors.primary : '#fff'} />
      ) : (
        <Text
          style={[
            styles.buttonText,
            variant !== 'secondary' && { color: colors.primaryText },
          ]}
        >
          {title}
        </Text>
      )}
    </Pressable>
  );
}

export function Field({ label, hint, ...props }: TextInputProps & { label: string; hint?: string }) {
  return (
    <View style={{ gap: 6 }}>
      <Text style={styles.label}>{label}</Text>
      <TextInput
        placeholderTextColor={colors.muted}
        style={[styles.input, props.multiline && { minHeight: 80, textAlignVertical: 'top' }]}
        {...props}
      />
      {hint ? <Text style={styles.hint}>{hint}</Text> : null}
    </View>
  );
}

export function ErrorText({ error }: { error: string | null | undefined }) {
  if (!error) return null;
  return (
    <View style={styles.errorBox}>
      <Text style={{ color: colors.danger }}>{error}</Text>
    </View>
  );
}

export function Notice({ children, tone = 'warn' }: { children: ReactNode; tone?: 'warn' | 'ok' }) {
  return (
    <View
      style={[
        styles.errorBox,
        { backgroundColor: tone === 'warn' ? colors.warnBg : colors.okBg },
      ]}
    >
      <Text style={{ color: tone === 'warn' ? colors.warn : colors.ok }}>{children}</Text>
    </View>
  );
}

export function Empty({ title, body }: { title: string; body?: string }) {
  return (
    <View style={{ padding: 32, alignItems: 'center', gap: 8 }}>
      <Text style={styles.h2}>{title}</Text>
      {body ? <Text style={[styles.muted, { textAlign: 'center' }]}>{body}</Text> : null}
    </View>
  );
}

export function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export function when(iso: string | null | undefined): string {
  if (!iso) return '';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '' : d.toLocaleString();
}

export const styles = StyleSheet.create({
  screen: { flex: 1, backgroundColor: colors.bg },
  content: { padding: 16, gap: 12 },
  card: {
    backgroundColor: colors.card,
    borderRadius: 12,
    padding: 14,
    gap: 8,
    borderWidth: StyleSheet.hairlineWidth,
    borderColor: colors.border,
  },
  h1: { fontSize: 24, fontWeight: '700', color: colors.text },
  h2: { fontSize: 17, fontWeight: '600', color: colors.text },
  text: { fontSize: 15, color: colors.text },
  muted: { fontSize: 13, color: colors.muted },
  label: { fontSize: 14, fontWeight: '600', color: colors.text },
  hint: { fontSize: 12, color: colors.muted },
  input: {
    backgroundColor: colors.card,
    borderWidth: 1,
    borderColor: colors.border,
    borderRadius: 10,
    paddingHorizontal: 12,
    paddingVertical: 10,
    fontSize: 16,
    color: colors.text,
  },
  button: {
    minHeight: 46,
    borderRadius: 10,
    alignItems: 'center',
    justifyContent: 'center',
    paddingHorizontal: 16,
    borderWidth: 1,
    borderColor: colors.primary,
    backgroundColor: colors.card,
  },
  buttonPrimary: { backgroundColor: colors.primary },
  buttonDanger: { backgroundColor: colors.danger, borderColor: colors.danger },
  buttonText: { fontSize: 16, fontWeight: '600', color: colors.primary },
  badge: { alignSelf: 'flex-start', borderRadius: 999, paddingHorizontal: 8, paddingVertical: 2 },
  badgeText: { fontSize: 12, fontWeight: '600', textTransform: 'capitalize' },
  errorBox: { backgroundColor: colors.dangerBg, borderRadius: 10, padding: 12 },
  row: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  chip: {
    borderWidth: 1,
    borderColor: colors.border,
    borderRadius: 999,
    paddingHorizontal: 12,
    paddingVertical: 8,
    backgroundColor: colors.card,
  },
  chipOn: { borderColor: colors.primary, backgroundColor: '#EEF3FF' },
});
