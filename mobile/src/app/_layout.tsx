import { Stack } from 'expo-router';
import { StatusBar } from 'expo-status-bar';
import * as WebBrowser from 'expo-web-browser';
import { ActivityIndicator, View } from 'react-native';
import { SafeAreaProvider } from 'react-native-safe-area-context';

import { colors } from '../components/ui';
import { AuthProvider, useAuth } from '../lib/auth';

// Closes the sign-in popup when the app runs on the web.
WebBrowser.maybeCompleteAuthSession();

function RootStack() {
  const { ready, server, signedIn } = useAuth();
  if (!ready) {
    return (
      <View style={{ flex: 1, alignItems: 'center', justifyContent: 'center' }}>
        <ActivityIndicator color={colors.primary} />
      </View>
    );
  }
  return (
    <Stack
      screenOptions={{
        headerTintColor: colors.primary,
        headerTitleStyle: { color: colors.text },
        contentStyle: { backgroundColor: colors.bg },
      }}
    >
      <Stack.Protected guard={signedIn}>
        <Stack.Screen name="(tabs)" options={{ headerShown: false }} />
        <Stack.Screen name="scan/[id]" options={{ title: 'Scan' }} />
        <Stack.Screen name="campaign/[id]" options={{ title: 'Removal campaign' }} />
        <Stack.Screen name="campaign/new" options={{ title: 'New removal campaign' }} />
      </Stack.Protected>
      <Stack.Protected guard={!signedIn && !!server}>
        <Stack.Screen name="login" options={{ title: 'Sign in' }} />
      </Stack.Protected>
      <Stack.Protected guard={!server}>
        <Stack.Screen name="connect" options={{ headerShown: false }} />
      </Stack.Protected>
    </Stack>
  );
}

export default function RootLayout() {
  return (
    <SafeAreaProvider>
      <AuthProvider>
        <StatusBar style="dark" />
        <RootStack />
      </AuthProvider>
    </SafeAreaProvider>
  );
}
