import { useState, type FormEvent } from 'react';
import { AlertTriangle, Lock, Mail, ShieldCheck, UserPlus } from 'lucide-react';
import {
  isFirebaseConfigured,
  registerWithEmail,
  signInWithEmail,
  signInWithGoogle,
  type AuthenticatedUser,
} from '../lib/firebase';

interface LoginPageProps {
  firebaseReady: boolean;
  onAuthenticated: (user: AuthenticatedUser) => void;
}

export default function LoginPage({ firebaseReady, onAuthenticated }: LoginPageProps) {
  const [mode, setMode] = useState<'signin' | 'register'>('signin');
  const [email, setEmail] = useState<string>('');
  const [password, setPassword] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string>('');

  const handleGoogleSignIn = async () => {
    setError('');
    setLoading(true);
    try {
      const user = await signInWithGoogle();
      onAuthenticated(user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Google Sign-In failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleEmailSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    if (!email.trim() || !password) {
      setError('Please enter both email and password.');
      return;
    }
    setLoading(true);
    try {
      const user =
        mode === 'signin'
          ? await signInWithEmail(email, password)
          : await registerWithEmail(email, password);
      onAuthenticated(user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleLocalFallback = () => {
    onAuthenticated({
      uid: 'local-workstation',
      email: 'investigator@local',
      displayName: 'Lead Investigator (Local)',
      provider: 'local',
    });
  };

  return (
    <div className="min-h-screen bg-[#0A1120] text-slate-100 flex items-center justify-center p-4">
      <div className="w-full max-w-md rounded-xl border border-slate-800 bg-[#111B2E] p-6 sm:p-8 space-y-6 shadow-xl">
        <div className="space-y-2 text-center">
          <div className="inline-flex items-center gap-2 rounded-full border border-blue-700/60 bg-blue-950/50 px-3 py-1 text-xs font-mono text-blue-300">
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            ETA-Forensics Access Gate
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-50">
            Investigator Sign In
          </h1>
          <p className="text-xs text-slate-400 leading-relaxed">
            An Explainable AI-Assisted Framework for Automated Time-Anchor Identification and Temporal Anomaly Analysis in Digital Forensics.
          </p>
        </div>

        {!firebaseReady && !isFirebaseConfigured() && (
          <div
            role="status"
            className="rounded-lg border border-amber-700/70 bg-amber-950/30 p-3 text-xs text-amber-200 space-y-2"
          >
            <div className="font-semibold flex items-center gap-1.5">
              <AlertTriangle className="h-3.5 w-3.5 text-amber-400 shrink-0" aria-hidden="true" />
              Firebase Web Config Not Set
            </div>
            <p className="text-amber-200/90">
              Add <code className="font-mono">VITE_FIREBASE_API_KEY</code>,{' '}
              <code className="font-mono">VITE_FIREBASE_AUTH_DOMAIN</code>, and{' '}
              <code className="font-mono">VITE_FIREBASE_PROJECT_ID</code> to enable Google &amp; Email sign-in.
            </p>
            <button
              type="button"
              onClick={handleLocalFallback}
              className="w-full rounded-md border border-amber-600/80 bg-amber-900/40 px-3 py-2 text-xs font-medium text-amber-100 hover:bg-amber-900/60"
            >
              Continue in Local Workstation Mode
            </button>
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="rounded-md border border-red-800/80 bg-red-950/40 px-3 py-2.5 text-xs text-red-200 flex items-center gap-2"
          >
            <AlertTriangle className="h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        <button
          type="button"
          disabled={loading}
          onClick={handleGoogleSignIn}
          className="w-full flex items-center justify-center gap-2.5 rounded-md border border-slate-700 bg-white px-4 py-2.5 text-sm font-medium text-slate-900 hover:bg-slate-100 disabled:opacity-60 transition-colors"
        >
          <svg className="h-4 w-4" viewBox="0 0 24 24" aria-hidden="true">
            <path
              fill="#4285F4"
              d="M23.745 12.27c0-.7-.06-1.4-.19-2.07H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.665-5.17 3.665-9.17Z"
            />
            <path
              fill="#34A853"
              d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.88-3.05c-1.08.72-2.45 1.16-4.05 1.16-3.12 0-5.77-2.11-6.72-4.96H1.29v3.14C3.26 21.3 7.31 24 12 24Z"
            />
            <path
              fill="#FBBC05"
              d="M5.28 14.24c-.24-.72-.38-1.49-.38-2.24s.14-1.52.38-2.24V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.99-3.14Z"
            />
            <path
              fill="#EA4335"
              d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.99 3.14c.95-2.85 3.6-4.96 6.72-4.96Z"
            />
          </svg>
          <span>Sign in with Google</span>
        </button>

        <div className="relative flex items-center py-1">
          <div className="flex-grow border-t border-slate-800" />
          <span className="mx-3 text-[11px] uppercase tracking-wider text-slate-500">
            or email sign in
          </span>
          <div className="flex-grow border-t border-slate-800" />
        </div>

        <form onSubmit={handleEmailSubmit} className="space-y-3.5">
          <div>
            <label htmlFor="login-email" className="block text-xs text-slate-400 mb-1">
              Investigator Email
            </label>
            <div className="relative">
              <Mail className="h-4 w-4 text-slate-500 absolute left-3 top-2.5" aria-hidden="true" />
              <input
                id="login-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="investigator@example.com"
                className="w-full rounded-md border border-slate-700 bg-[#0A1120] pl-9 pr-3 py-2 text-xs text-slate-100 placeholder:text-slate-600"
              />
            </div>
          </div>

          <div>
            <label htmlFor="login-password" className="block text-xs text-slate-400 mb-1">
              Password
            </label>
            <div className="relative">
              <Lock className="h-4 w-4 text-slate-500 absolute left-3 top-2.5" aria-hidden="true" />
              <input
                id="login-password"
                type="password"
                required
                minLength={6}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••"
                className="w-full rounded-md border border-slate-700 bg-[#0A1120] pl-9 pr-3 py-2 text-xs text-slate-100 placeholder:text-slate-600"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full flex items-center justify-center gap-2 rounded-md bg-blue-600 px-4 py-2.5 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-60 transition-colors"
          >
            {mode === 'signin' ? (
              <>
                <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{loading ? 'Signing in...' : 'Sign In with Email'}</span>
              </>
            ) : (
              <>
                <UserPlus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{loading ? 'Creating account...' : 'Create Investigator Account'}</span>
              </>
            )}
          </button>
        </form>

        <div className="text-center text-xs text-slate-400">
          {mode === 'signin' ? (
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setError('');
              }}
              className="text-blue-400 hover:underline"
            >
              Need an account? Register with Email
            </button>
          ) : (
            <button
              type="button"
              onClick={() => {
                setMode('signin');
                setError('');
              }}
              className="text-blue-400 hover:underline"
            >
              Already have an account? Sign In
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
