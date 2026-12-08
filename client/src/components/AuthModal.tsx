import React, { useState } from 'react';
import { ShieldCheck, Lock, User as UserIcon, Mail, KeyRound, Loader2, Cpu } from 'lucide-react';
import { ApiService } from '../services/api';
import { CryptoEngineService } from '../services/cryptoEngine';
import { User } from '../types';

interface AuthModalProps {
  onSuccess: (user: User) => void;
}

export const AuthModal: React.FC<AuthModalProps> = ({ onSuccess }) => {
  const [isLogin, setIsLogin] = useState(true);
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  const [loading, setLoading] = useState(false);
  const [cryptoStep, setCryptoStep] = useState<string>('');
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);

    try {
      if (isLogin) {
        setCryptoStep('Verifying credentials with relay server...');
        const res = await ApiService.login({ username, password });

        setCryptoStep('Unlocking encrypted local cryptographic vault...');
        // Unlock persistent C engine vault using user's password
        try {
          await CryptoEngineService.unlockVault(res.user.username, password);

          // Check if public keys exist on server; if not uploaded yet (new device), publish bundle
          try {
            await ApiService.fetchPrekeyBundle(res.user.id);
          } catch {
            setCryptoStep('Publishing quantum-authenticated public bundle...');
            const bundle = await CryptoEngineService.getPublicBundle(res.user.username);
            await ApiService.uploadKeyBundle(bundle);
          }
        } catch (daemonErr: any) {
          // Local crypto engine unreachable ("Failed to fetch"): don't block login.
          // Keep the password so App.tsx's 5s auto-heal unlocks the vault once the engine is up.
          if (daemonErr instanceof TypeError) {
            console.warn('Crypto engine unreachable, continuing login:', daemonErr);
            CryptoEngineService.setSessionVaultKey(res.user.username, password);
          } else {
            throw daemonErr; // e.g. wrong vault password still shows an error
          }
        }

        onSuccess(res.user);
      } else {
        if (password !== confirmPassword) {
          throw new Error('Passwords do not match');
        }

        setCryptoStep('Registering account with untrusted relay...');
        const res = await ApiService.register({
          username,
          display_name: displayName,
          email,
          password,
          confirmPassword,
        });

        setCryptoStep('Generating ML-DSA-65 & ML-KEM-1024 identity vault in C engine...');
        try {
          // Unlock/create fresh encrypted vault for new user
          await CryptoEngineService.unlockVault(res.user.username, password);
          const bundle = await CryptoEngineService.getPublicBundle(res.user.username);

          setCryptoStep('Publishing quantum-authenticated public bundle...');
          await ApiService.uploadKeyBundle(bundle);
        } catch (daemonErr: any) {
          if (daemonErr instanceof TypeError) {
            console.warn('Crypto engine unreachable during registration, saving session key for auto-heal:', daemonErr);
            CryptoEngineService.setSessionVaultKey(res.user.username, password);
          } else {
            localStorage.removeItem('signal_jwt_token');
            throw daemonErr;
          }
        }

        onSuccess(res.user);
      }
    } catch (err: any) {
      console.error('Auth error:', err);
      setError(err.message || 'Authentication failed');
    } finally {
      setLoading(false);
      setCryptoStep('');
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-md">
      <div className="w-full max-w-md bg-slate-900 border border-slate-800 rounded-2xl shadow-2xl p-6 sm:p-8">
        {/* Header */}
        <div className="text-center mb-6">
          <div className="w-14 h-14 rounded-2xl bg-gradient-to-tr from-signal-600 to-quantum-purple mx-auto flex items-center justify-center shadow-xl shadow-signal-600/25 mb-3">
            <ShieldCheck className="w-8 h-8 text-white" />
          </div>
          <h2 className="text-2xl font-bold text-white tracking-tight">
            {isLogin ? 'Welcome Back' : 'Create Quantum-Secure Account'}
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            End-to-end encrypted with Signal PQXDH & Triple Ratchet (C Core)
          </p>
        </div>

        {error && (
          <div className="mb-4 p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-400 text-xs flex items-center space-x-2">
            <span>{error}</span>
          </div>
        )}

        {/* Form */}
        <form onSubmit={handleSubmit} className="space-y-4">
          {!isLogin && (
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Display Name</label>
              <div className="relative">
                <input
                  type="text"
                  required
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="Alice Smith"
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-slate-200 placeholder-slate-600 focus:outline-none focus:border-signal-500 transition"
                />
              </div>
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              Username {isLogin && 'or Email'}
            </label>
            <div className="relative">
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="alice"
                className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-slate-200 placeholder-slate-600 focus:outline-none focus:border-signal-500 transition"
              />
            </div>
          </div>

          {!isLogin && (
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Email Address</label>
              <div className="relative">
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="alice@example.com"
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-slate-200 placeholder-slate-600 focus:outline-none focus:border-signal-500 transition"
                />
              </div>
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Password</label>
            <div className="relative">
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-slate-200 placeholder-slate-600 focus:outline-none focus:border-signal-500 transition"
              />
            </div>
          </div>

          {!isLogin && (
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Confirm Password</label>
              <div className="relative">
                <input
                  type="password"
                  required
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-slate-200 placeholder-slate-600 focus:outline-none focus:border-signal-500 transition"
                />
              </div>
            </div>
          )}

          {cryptoStep && (
            <div className="p-3 rounded-xl bg-signal-950/40 border border-signal-800/60 text-signal-300 text-xs flex items-center space-x-2 animate-pulse">
              <Cpu className="w-4 h-4 text-signal-400 shrink-0" />
              <span>{cryptoStep}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full py-2.5 px-4 rounded-xl bg-gradient-to-r from-signal-600 to-quantum-purple hover:from-signal-500 hover:to-quantum-purple/90 text-white font-medium text-sm transition shadow-lg shadow-signal-600/20 disabled:opacity-50 flex items-center justify-center space-x-2"
          >
            {loading ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>Processing Cryptographic Handshake...</span>
              </>
            ) : (
              <span>{isLogin ? 'Sign In & Unlock Vault' : 'Generate Keys & Register'}</span>
            )}
          </button>
        </form>

        {/* Toggle Mode */}
        <div className="mt-6 text-center text-xs text-slate-400">
          {isLogin ? "Don't have a cryptographic identity yet?" : 'Already registered?'}
          <button
            onClick={() => {
              setIsLogin(!isLogin);
              setError(null);
            }}
            className="ml-1 text-signal-400 hover:text-signal-300 font-medium underline"
          >
            {isLogin ? 'Register now' : 'Sign in'}
          </button>
        </div>
      </div>
    </div>
  );
};
