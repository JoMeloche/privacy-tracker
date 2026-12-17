import * as Crypto from 'expo-crypto';
import * as Device from 'expo-device';
import * as WebBrowser from 'expo-web-browser';
import {
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';

import { Api, type AuthConfig, type User } from './api';
import { storage } from './storage';
import { base64ToBase64Url, bytesToBase64Url, parseAuthRedirect } from './url';

export const APP_REDIRECT = 'ptscanner://auth';
const SERVER_KEY = 'pts.server';
const TOKEN_KEY = 'pts.token';

type AuthState = {
  ready: boolean;
  /** True once there is a token (or a single-user install that needs none). */
  signedIn: boolean;
  server: string | null;
  config: AuthConfig | null;
  user: User | null;
  api: Api;
  /** Check a server address and remember it. Throws with a readable message. */
  connect: (url: string) => Promise<AuthConfig>;
  forgetServer: () => Promise<void>;
  signInWithPassword: (email: string, password: string) => Promise<void>;
  /** Returns false when the person closed the browser without finishing. */
  signInWithBrowser: () => Promise<boolean>;
  signOut: () => Promise<void>;
};

const AuthContext = createContext<AuthState | null>(null);

function deviceName(): string {
  // modelName ("Pixel 8"), not deviceName, which often holds the owner's name.
  return `${Device.modelName ?? 'Phone'} (mobile app)`;
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [ready, setReady] = useState(false);
  const [server, setServer] = useState<string | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const [config, setConfig] = useState<AuthConfig | null>(null);
  const [user, setUser] = useState<User | null>(null);
  const tokenRef = useRef<string | null>(null);

  const clearSession = useCallback(async () => {
    tokenRef.current = null;
    setToken(null);
    setUser(null);
    await storage.remove(TOKEN_KEY);
  }, []);

  const api = useMemo(
    () =>
      new Api(server ?? '', token, () => {
        void clearSession();
      }),
    [server, token, clearSession],
  );

  // Restore the saved server and token at start-up.
  useEffect(() => {
    (async () => {
      try {
        const savedServer = await storage.get(SERVER_KEY);
        if (!savedServer) return;
        const savedToken = await storage.get(TOKEN_KEY);
        setServer(savedServer);
        const probe = new Api(savedServer, savedToken);
        const cfg = await probe.config().catch(() => null);
        setConfig(cfg);
        if (cfg?.mode === 'local' || savedToken) {
          const me = await probe.me().catch(() => null);
          if (me) {
            tokenRef.current = savedToken;
            setToken(savedToken);
            setUser(me);
          } else if (savedToken && cfg) {
            // Server answered but the token is no longer valid.
            await storage.remove(TOKEN_KEY);
          } else if (savedToken) {
            // Offline: keep the token and try again on the next request.
            tokenRef.current = savedToken;
            setToken(savedToken);
          }
        }
      } finally {
        setReady(true);
      }
    })();
  }, []);

  // Fill in the user after an offline start, once the server answers again.
  useEffect(() => {
    if (ready && token && !user && server) {
      api
        .me()
        .then(setUser)
        .catch(() => undefined);
    }
  }, [ready, token, user, server, api]);

  const finishSignIn = useCallback(async (base: string, newToken: string, me: User) => {
    await storage.set(TOKEN_KEY, newToken);
    tokenRef.current = newToken;
    setToken(newToken);
    setUser(me);
    setServer(base);
  }, []);

  const connect = useCallback(async (url: string) => {
    const probe = new Api(url);
    let cfg: AuthConfig;
    try {
      cfg = await probe.config();
    } catch (e) {
      throw new Error(
        e instanceof Error && e.message.startsWith('Could not reach')
          ? e.message
          : 'This address does not look like a Privacy Trace Scanner server.',
      );
    }
    if (!cfg || typeof cfg.mode !== 'string') {
      throw new Error('This address does not look like a Privacy Trace Scanner server.');
    }
    await storage.set(SERVER_KEY, url);
    setServer(url);
    setConfig(cfg);
    if (cfg.mode === 'local') {
      // Single-user install: no sign-in.
      const me = await probe.me();
      setUser(me);
    }
    return cfg;
  }, []);

  const forgetServer = useCallback(async () => {
    await clearSession();
    await storage.remove(SERVER_KEY);
    setServer(null);
    setConfig(null);
  }, [clearSession]);

  const signInWithPassword = useCallback(
    async (email: string, password: string) => {
      if (!server) throw new Error('Choose a server first.');
      const res = await new Api(server).passwordLogin(email.trim(), password, deviceName());
      await finishSignIn(server, res.token, res.user);
    },
    [server, finishSignIn],
  );

  const signInWithBrowser = useCallback(async () => {
    if (!server) throw new Error('Choose a server first.');
    const verifier = bytesToBase64Url(Crypto.getRandomBytes(32));
    const challenge = base64ToBase64Url(
      await Crypto.digestStringAsync(Crypto.CryptoDigestAlgorithm.SHA256, verifier, {
        encoding: Crypto.CryptoEncoding.BASE64,
      }),
    );
    const state = bytesToBase64Url(Crypto.getRandomBytes(16));
    const params = new URLSearchParams({
      redirect_uri: APP_REDIRECT,
      code_challenge: challenge,
      state,
      device_name: deviceName(),
    });
    const result = await WebBrowser.openAuthSessionAsync(
      `${server}/auth/mobile/authorize?${params.toString()}`,
      APP_REDIRECT,
    );
    if (result.type !== 'success') return false;
    const back = parseAuthRedirect(result.url);
    if (back.error) throw new Error(back.error);
    if (!back.code || back.state !== state) {
      throw new Error('Sign-in did not finish. Please try again.');
    }
    const res = await new Api(server).exchangeCode(back.code, verifier, deviceName());
    await finishSignIn(server, res.token, res.user);
    return true;
  }, [server, finishSignIn]);

  const signOut = useCallback(async () => {
    if (server && tokenRef.current) {
      await new Api(server, tokenRef.current).logout().catch(() => undefined);
    }
    await clearSession();
  }, [server, clearSession]);

  const value = useMemo<AuthState>(
    () => ({
      ready,
      signedIn: !!token || !!user,
      server,
      config,
      user,
      api,
      connect,
      forgetServer,
      signInWithPassword,
      signInWithBrowser,
      signOut,
    }),
    [
      ready,
      token,
      server,
      config,
      user,
      api,
      connect,
      forgetServer,
      signInWithPassword,
      signInWithBrowser,
      signOut,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside <AuthProvider>');
  return ctx;
}
