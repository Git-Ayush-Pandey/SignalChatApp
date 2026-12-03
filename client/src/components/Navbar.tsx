import React from 'react';
import { ShieldCheck, LogOut, Lock } from 'lucide-react';
import { User } from '../types';

interface NavbarProps {
  user: User | null;
  onLogout: () => void;
  onOpenSecurity: () => void;
  engineOnline?: boolean;
}

export const Navbar: React.FC<NavbarProps> = ({
  user,
  onLogout,
  onOpenSecurity,
}) => {
  return (
    <header className="h-16 bg-slate-900/90 border-b border-slate-800 backdrop-blur-md px-4 sm:px-6 flex items-center justify-between z-20">
      {/* Brand */}
      <div className="flex items-center space-x-3">
        <div className="w-10 h-10 rounded-xl bg-gradient-to-tr from-signal-600 to-quantum-purple flex items-center justify-center shadow-lg shadow-signal-600/20">
          <ShieldCheck className="w-6 h-6 text-white" />
        </div>
        <div>
          <div className="flex items-center space-x-2">
            <span className="font-bold text-lg tracking-tight text-white">Signal PQ</span>
            <span className="text-[10px] font-semibold uppercase px-2 py-0.5 rounded-full bg-quantum-purple/20 text-quantum-purple border border-quantum-purple/30">
              Quantum-Secure
            </span>
          </div>
          <p className="text-xs text-slate-400 hidden sm:block">
            Post-Quantum End-to-End Encrypted Chat (C Core)
          </p>
        </div>
      </div>

      {/* Security & User Profile */}
      <div className="flex items-center space-x-3 sm:space-x-4">
        {user && (
          <>
            <button
              onClick={onOpenSecurity}
              className="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700/80 text-slate-200 text-xs font-medium border border-slate-700 transition"
              title="View Cryptographic Security & Safety Number"
            >
              <Lock className="w-3.5 h-3.5 text-quantum-teal" />
              <span className="hidden sm:inline">Security</span>
            </button>

            <div className="flex items-center space-x-2 pl-2 border-l border-slate-800">
              <div className="w-8 h-8 rounded-full bg-signal-600/30 border border-signal-500/40 flex items-center justify-center text-signal-300 font-semibold text-xs">
                {user.display_name.charAt(0).toUpperCase()}
              </div>
              <div className="hidden lg:block text-left text-xs">
                <div className="font-medium text-slate-200">{user.display_name}</div>
                <div className="text-slate-500 font-mono">@{user.username}</div>
              </div>
              <button
                onClick={onLogout}
                className="p-1.5 text-slate-400 hover:text-rose-400 hover:bg-rose-950/30 rounded-lg transition"
                title="Logout"
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          </>
        )}
      </div>
    </header>
  );
};

