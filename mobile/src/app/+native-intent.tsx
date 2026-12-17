// The browser sign-in returns to ptscanner://auth?code=...; the sign-in code in
// lib/auth.tsx reads that link itself, so the router should not navigate on it.
export function redirectSystemPath({ path }: { path: string; initial: boolean }) {
  try {
    if (/^(ptscanner:\/\/)?\/?auth(\?|$)/.test(path)) return null;
    return path;
  } catch {
    return path;
  }
}
