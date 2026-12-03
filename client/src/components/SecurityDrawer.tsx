import React, { useState } from 'react';
import { X, ShieldCheck, Copy, Check, QrCode, Lock, Cpu, Sparkles, CheckCircle2 } from 'lucide-react';
import { Contact, SessionSecurityInfo } from '../types';

interface SecurityDrawerProps {
  contact: Contact | null;
  securityInfo: SessionSecurityInfo | null;
  isVaultLocked?: boolean;
  onClose: () => void;
  isVerified: boolean;
  onToggleVerify: () => void;
}

export const SecurityDrawer: React.FC<SecurityDrawerProps> = ({
  contact,
  securityInfo,
  isVaultLocked,
  onClose,
  isVerified,
  onToggleVerify,
}) => {
  const [copied, setCopied] = useState(false);

  const safetyNumber = securityInfo?.safety_number || '';

  const handleCopy = () => {
    if (!safetyNumber) return;
    navigator.clipboard.writeText(safetyNumber);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-md">
      <div className="w-full max-w-lg bg-slate-900 border border-slate-800 rounded-3xl shadow-2xl p-6 sm:p-7 relative max-h-[90vh] overflow-y-auto">
        {/* Close Button */}
        <button
          onClick={onClose}
          className="absolute right-5 top-5 p-2 rounded-xl text-slate-400 hover:text-white hover:bg-slate-800 transition"
        >
          <X className="w-5 h-5" />
        </button>

        {/* Title */}
        <div className="flex items-center space-x-3 mb-6">
          <div className="w-12 h-12 rounded-2xl bg-gradient-to-tr from-signal-600 to-quantum-purple flex items-center justify-center shadow-lg shadow-signal-600/25">
            <ShieldCheck className="w-6 h-6 text-white" />
          </div>
          <div>
            <h3 className="text-lg font-bold text-white tracking-tight">
              Cryptographic Security
            </h3>
            <p className="text-xs text-slate-400">
              End-to-End Encryption & Identity Verification
            </p>
          </div>
        </div>

        {/* Safety Number Block */}
        <div className="mb-6 p-4 rounded-2xl bg-slate-950 border border-slate-800">
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Safety Number (Fingerprint)
            </span>
            {safetyNumber && (
              <button
                onClick={handleCopy}
                className="text-xs text-signal-400 hover:text-signal-300 flex items-center space-x-1 font-medium transition"
              >
                {copied ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span className="text-emerald-400">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            )}
          </div>

          {contact && safetyNumber ? (
            <>
              <p className="text-xs text-slate-500 mb-3 leading-relaxed">
                Compare this 60-digit number with <strong>{contact.display_name}</strong> in person or via an alternate channel to verify that no man-in-the-middle has intercepted your keys.
              </p>

              <div className="p-3.5 rounded-xl bg-slate-900 border border-slate-800/80 font-mono text-center text-sm tracking-wider text-signal-300 font-bold select-all leading-relaxed">
                {safetyNumber}
              </div>

              <div className="mt-4 pt-3 border-t border-slate-800/60 flex items-center justify-between">
                <div className="flex items-center space-x-2">
                  <CheckCircle2 className={`w-4 h-4 ${isVerified ? 'text-emerald-400' : 'text-slate-600'}`} />
                  <span className="text-xs font-medium text-slate-300">
                    {isVerified ? 'Marked as Verified' : 'Unverified Identity'}
                  </span>
                </div>
                <button
                  onClick={onToggleVerify}
                  className={`px-3 py-1.5 rounded-xl text-xs font-medium border transition ${isVerified
                      ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400 hover:bg-emerald-500/20'
                      : 'bg-signal-600/20 border-signal-600/40 text-signal-300 hover:bg-signal-600 hover:text-white'
                    }`}
                >
                  {isVerified ? 'Verified' : 'Verify Contact'}
                </button>
              </div>
            </>
          ) : contact ? (
            <p className="text-xs text-slate-400 leading-relaxed">
              {isVaultLocked
                ? `Unlock your cryptographic vault to view your shared 60-digit Safety Number with ${contact.display_name}.`
                : `Cryptographic session with ${contact.display_name} has not been established yet. Send or receive a message in this chat to generate the shared 60-digit Safety Number.`}
            </p>
          ) : (
            <p className="text-xs text-slate-500 leading-relaxed">
              Open a conversation with a contact to view and verify the shared 60-digit Safety Number for that session.
            </p>
          )}
        </div>

        {/* Cryptographic Algorithm Specifications */}
        <div className="space-y-3">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Active Cryptographic Specifications (C Core)
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
            <div className="p-3 rounded-xl bg-slate-950 border border-slate-800/80">
              <span className="text-slate-500 block text-[10px] uppercase font-mono">Key Agreement</span>
              <span className="font-semibold text-slate-200">PQXDH</span>
              <span className="text-slate-400 text-[11px] block mt-0.5">X25519 + ML-KEM-1024</span>
            </div>

            <div className="p-3 rounded-xl bg-slate-950 border border-slate-800/80">
              <span className="text-slate-500 block text-[10px] uppercase font-mono">PQ Authentication</span>
              <span className="font-semibold text-slate-200">ML-DSA-65</span>
              <span className="text-slate-400 text-[11px] block mt-0.5">NIST FIPS 204 Signatures</span>
            </div>

            <div className="p-3 rounded-xl bg-slate-950 border border-slate-800/80">
              <span className="text-slate-500 block text-[10px] uppercase font-mono">Continuous Ratchet</span>
              <span className="font-semibold text-slate-200">Triple Ratchet</span>
              <span className="text-slate-400 text-[11px] block mt-0.5">Double Ratchet + ML-KEM Braid</span>
            </div>

            <div className="p-3 rounded-xl bg-slate-950 border border-slate-800/80">
              <span className="text-slate-500 block text-[10px] uppercase font-mono">Payload Cipher</span>
              <span className="font-semibold text-slate-200">AES-256-GCM</span>
              <span className="text-slate-400 text-[11px] block mt-0.5">AEAD with Authenticated Data</span>
            </div>
          </div>

          {/* Ratchet Session Metrics */}
          {securityInfo && (
            <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 text-xs space-y-1.5 font-mono">
              <div className="flex justify-between text-slate-400 text-[11px]">
                <span>Active Braid Epoch:</span>
                <span className="text-quantum-teal font-semibold">Epoch {securityInfo.active_pq_epoch}</span>
              </div>
              <div className="flex justify-between text-slate-400 text-[11px]">
                <span>Sending Chain Counter (Ns):</span>
                <span className="text-slate-200">{securityInfo.ratchet_ns}</span>
              </div>
              <div className="flex justify-between text-slate-400 text-[11px]">
                <span>Receiving Chain Counter (Nr):</span>
                <span className="text-slate-200">{securityInfo.ratchet_nr}</span>
              </div>
              <div className="flex justify-between text-slate-400 text-[11px]">
                <span>Total Messages (Sent / Recv):</span>
                <span className="text-slate-200">{securityInfo.total_sent} / {securityInfo.total_received}</span>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

