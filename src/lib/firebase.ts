import { initializeApp, getApps, type FirebaseApp } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  signInWithEmailAndPassword,
  createUserWithEmailAndPassword,
  signOut,
  onAuthStateChanged,
  type Auth,
  type User,
} from 'firebase/auth';

interface FirebaseWebConfig {
  apiKey: string;
  authDomain: string;
  projectId: string;
  storageBucket: string;
  messagingSenderId: string;
  appId: string;
}

const buildTimeConfig: FirebaseWebConfig = {
  apiKey: (import.meta.env.VITE_FIREBASE_API_KEY || '').trim(),
  authDomain: (import.meta.env.VITE_FIREBASE_AUTH_DOMAIN || '').trim(),
  projectId: (import.meta.env.VITE_FIREBASE_PROJECT_ID || '').trim(),
  storageBucket: (import.meta.env.VITE_FIREBASE_STORAGE_BUCKET || '').trim(),
  messagingSenderId: (import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID || '').trim(),
  appId: (import.meta.env.VITE_FIREBASE_APP_ID || '').trim(),
};

let app: FirebaseApp | null = null;
let auth: Auth | null = null;
const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

function initFromConfig(cfg: FirebaseWebConfig): boolean {
  if (!cfg.apiKey || !cfg.authDomain || !cfg.projectId) {
    return false;
  }
  if (!auth) {
    app = getApps().length > 0 ? getApps()[0] : initializeApp(cfg);
    auth = getAuth(app);
  }
  return true;
}

initFromConfig(buildTimeConfig);

export function isFirebaseConfigured(): boolean {
  return auth !== null;
}

export async function ensureFirebaseInitialized(): Promise<boolean> {
  if (auth) return true;
  try {
    const res = await fetch('/api/auth/firebase-config');
    if (!res.ok) return false;
    const cfg = (await res.json()) as Partial<FirebaseWebConfig>;
    return initFromConfig({
      apiKey: (cfg.apiKey || '').trim(),
      authDomain: (cfg.authDomain || '').trim(),
      projectId: (cfg.projectId || '').trim(),
      storageBucket: (cfg.storageBucket || '').trim(),
      messagingSenderId: (cfg.messagingSenderId || '').trim(),
      appId: (cfg.appId || '').trim(),
    });
  } catch {
    return false;
  }
}

export interface AuthenticatedUser {
  uid: string;
  email: string;
  displayName: string;
  photoURL?: string;
  provider: 'google' | 'password' | 'local';
}

function mapFirebaseUser(user: User): AuthenticatedUser {
  const isGoogle = user.providerData.some((p) => p.providerId === 'google.com');
  return {
    uid: user.uid,
    email: user.email || '',
    displayName: user.displayName || user.email || 'Forensic Investigator',
    photoURL: user.photoURL || undefined,
    provider: isGoogle ? 'google' : 'password',
  };
}

export function subscribeToAuthState(
  callback: (user: AuthenticatedUser | null) => void
): () => void {
  if (!auth) {
    callback(null);
    return () => {};
  }
  return onAuthStateChanged(auth, (fbUser) => {
    callback(fbUser ? mapFirebaseUser(fbUser) : null);
  });
}

export async function signInWithGoogle(): Promise<AuthenticatedUser> {
  await ensureFirebaseInitialized();
  if (!auth) {
    throw new Error(
      'Firebase Authentication is not configured yet. Add VITE_FIREBASE_* environment variables.'
    );
  }
  const result = await signInWithPopup(auth, googleProvider);
  return mapFirebaseUser(result.user);
}

export async function signInWithEmail(
  email: string,
  password: string
): Promise<AuthenticatedUser> {
  await ensureFirebaseInitialized();
  if (!auth) {
    throw new Error(
      'Firebase Authentication is not configured yet. Add VITE_FIREBASE_* environment variables.'
    );
  }
  const result = await signInWithEmailAndPassword(auth, email.trim(), password);
  return mapFirebaseUser(result.user);
}

export async function registerWithEmail(
  email: string,
  password: string
): Promise<AuthenticatedUser> {
  await ensureFirebaseInitialized();
  if (!auth) {
    throw new Error(
      'Firebase Authentication is not configured yet. Add VITE_FIREBASE_* environment variables.'
    );
  }
  const result = await createUserWithEmailAndPassword(auth, email.trim(), password);
  return mapFirebaseUser(result.user);
}

export async function signOutUser(): Promise<void> {
  if (auth) {
    await signOut(auth);
  }
}
