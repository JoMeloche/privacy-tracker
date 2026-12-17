import * as SecureStore from 'expo-secure-store';
import { Platform } from 'react-native';

// Keychain (iOS) and Keystore-backed storage (Android). The web build, used
// only for development previews, falls back to localStorage.
const web = Platform.OS === 'web';

export const storage = {
  get(key: string): Promise<string | null> {
    return web ? Promise.resolve(localStorage.getItem(key)) : SecureStore.getItemAsync(key);
  },
  async set(key: string, value: string): Promise<void> {
    if (web) localStorage.setItem(key, value);
    else await SecureStore.setItemAsync(key, value);
  },
  async remove(key: string): Promise<void> {
    if (web) localStorage.removeItem(key);
    else await SecureStore.deleteItemAsync(key);
  },
};
