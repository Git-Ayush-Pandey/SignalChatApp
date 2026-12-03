import React, { useState } from 'react';
import { Lock, Loader2, LogOut, AlertCircle } from 'lucide-react';
import { User } from '../types';
import { CryptoEngineService } from '../services/cryptoEngine';

interface VaultUnlockModalProps {
  user: User;
  onUnlocked: () => void;
  onLogout: () => void;
}

export const VaultUnlockModal: React.FC<VaultUnlockModalProps> = ({
  user,
  onUnlocked,
  onLogout,
}) => {
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password) return;
    setError(null);
    setLoading(true);
    try {
      await CryptoEngineService.unlockVault(user.username, password);
      onUnlocked();
    } catch (err: any) {
      setError(err.message || 'Incorrect password. Failed to decrypt cryptographic vault.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/85 backdrop-blur-md">
      <div className="w-full max-w-md bg-slate-900 border border-slate-800 rounded-2xl shadow-2xl p-6 sm:p-8">
        <div className="text-center mb-6">
          <div className="w-14 h-14 rounded-2xl bg-gradient-to-tr from-signal-600 to-quantum-purple mx-auto flex items-center justify-center shadow-xl shadow-signal-600/25 mb-3">
            <Lock className="w-7 h-7 text-white" />
          </div>
          <h2 className="text-xl font-bold text-white tracking-tight">
            Unlock Cryptographic Vault
          </h2>
          <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
            Signed in as <span className="text-slate-200 font-semibold">@{user.username}</span>. Enter your account password to unlock your local encryption keys and restore message decryption.
          </p>
        </div>

        {error && (
          <div className="mb-4 p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-400 text-xs flex items-start space-x-2">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleUnlock} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              Account Password
            </label>
            <input
              type="password"
              autoFocus
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter password to unlock vault"
              className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2.5 text-sm text-slate-200 placeholder-slate-600 focus:outline-none focus:border-signal-500 transition"
            />
          </div>

          <button
            type="submit"
            disabled={loading || !password}
            className="w-full py-2.5 px-4 rounded-xl bg-signal-600 hover:bg-signal-500 text-white font-semibold text-sm shadow-lg shadow-signal-600/25 transition flex items-center justify-center space-x-2 disabled:opacity-50"
          >
            {loading ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>Decrypting Vault...</span>
              </>
            ) : (
              <span>Unlock Vault</span>
            )}
          </button>
        </form>

        <div className="mt-4 pt-4 border-t border-slate-800/80 flex justify-center">
          <button
            type="button"
            onClick={onLogout}
            className="text-xs text-slate-400 hover:text-rose-400 transition inline-flex items-center space-x-1.5"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Sign out & switch account</span>
          </button>
        </div>
      </div>
    </div>
  );
};
