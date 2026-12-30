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

const firebaseConfig = {
  apiKey: (import.meta.env.VITE_FIREBASE_API_KEY || '').trim(),
  authDomain: (import.meta.env.VITE_FIREBASE_AUTH_DOMAIN || '').trim(),
  projectId: (import.meta.env.VITE_FIREBASE_PROJECT_ID || '').trim(),
  storageBucket: (import.meta.env.VITE_FIREBASE_STORAGE_BUCKET || '').trim(),
  messagingSenderId: (import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID || '').trim(),
  appId: (import.meta.env.VITE_FIREBASE_APP_ID || '').trim(),
};

export const isFirebaseConfigured = Boolean(
  firebaseConfig.apiKey && firebaseConfig.authDomain && firebaseConfig.projectId
);

let app: FirebaseApp | null = null;
let auth: Auth | null = null;
const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

if (isFirebaseConfigured) {
  app = getApps().length > 0 ? getApps()[0] : initializeApp(firebaseConfig);
  auth = getAuth(app);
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
