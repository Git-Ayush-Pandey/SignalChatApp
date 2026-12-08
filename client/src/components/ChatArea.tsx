import React, { useState, useRef, useEffect } from 'react';
import { Send, Lock, Check, CheckCheck, Loader2, AlertCircle, ArrowLeft } from 'lucide-react';
import { Contact, DecryptedMessage, User } from '../types';

interface ChatAreaProps {
  currentUser: User;
  contact: Contact;
  messages: DecryptedMessage[];
  onSendMessage: (text: string) => Promise<boolean>;
  onOpenSecurity: () => void;
  onBack?: () => void;
  isSending: boolean;
  engineOnline?: boolean;
  safetyNumber?: string;
  isKeyChanged?: boolean;
}

export const ChatArea: React.FC<ChatAreaProps> = ({
  currentUser,
  contact,
  messages,
  onSendMessage,
  onOpenSecurity,
  onBack,
  isSending,
  engineOnline = true,
  safetyNumber,
  isKeyChanged,
}) => {
  const [inputText, setInputText] = useState('');
  const messagesEndRef = useRef<HTMLDivElement>(null);

  const scrollToBottom = () => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  };

  useEffect(() => {
    scrollToBottom();
  }, [messages]);

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!inputText.trim() || isSending) return;
    const text = inputText.trim();
    const sent = await onSendMessage(text);
    if (sent) {
      setInputText('');
    }
  };

  return (
    <div className="flex-1 flex flex-col h-full bg-slate-950 overflow-hidden relative">
      {/* Header */}
      <div className="h-16 px-4 sm:px-6 bg-slate-900/80 border-b border-slate-800 backdrop-blur-md flex items-center justify-between z-10 shrink-0">
        <div className="flex items-center space-x-3 min-w-0">
          {onBack && (
            <button
              onClick={onBack}
              className="p-1.5 -ml-1 mr-1 rounded-xl text-slate-400 hover:text-white hover:bg-slate-800 transition md:hidden"
              title="Back to Conversations"
            >
              <ArrowLeft className="w-5 h-5" />
            </button>
          )}
          <div className="relative">
            <div className="w-10 h-10 rounded-full bg-gradient-to-tr from-signal-600 to-quantum-purple flex items-center justify-center font-bold text-sm text-white shadow-md">
              {contact.display_name.charAt(0).toUpperCase()}
            </div>
            {contact.is_online && (
              <span className="absolute bottom-0 right-0 w-2.5 h-2.5 rounded-full bg-emerald-400 ring-2 ring-slate-900" />
            )}
          </div>

          <div className="min-w-0">
            <h3 className="text-sm font-semibold text-slate-200 truncate">
              {contact.display_name}
            </h3>
            <div className="flex items-center space-x-2 text-xs text-slate-400">
              <span className="font-mono truncate">@{contact.username}</span>
              <span>•</span>
              <span className={contact.is_online ? 'text-emerald-400 font-medium' : 'text-slate-500'}>
                {contact.is_online ? 'Online' : 'Offline'}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Engine Offline Banner */}
      {!engineOnline && (
        <div className="p-3 bg-amber-500/10 border-b border-amber-500/20 text-amber-300 text-xs flex items-center space-x-2 px-4 sm:px-6 z-10">
          <AlertCircle className="w-4 h-4 text-amber-400 shrink-0" />
          <span>
            <strong>Local Crypto Engine Offline:</strong> Cannot reach <code className="font-mono">127.0.0.1:5005</code>. Run <code className="font-mono">start-daemon.bat</code> on your PC and allow local network access to send or decrypt messages.
          </span>
        </div>
      )}

      {/* Safety Alert if identity key changed */}
      {isKeyChanged && (
        <div className="p-3 bg-amber-500/10 border-b border-amber-500/20 text-amber-300 text-xs flex items-center justify-between px-4 sm:px-6 z-10">
          <div className="flex items-center space-x-2">
            <AlertCircle className="w-4 h-4 text-amber-400 shrink-0" />
            <span>
              <strong>Security Alert:</strong> {contact.display_name}'s cryptographic identity key has changed! Verify Safety Number before sharing confidential data.
            </span>
          </div>
          <button
            onClick={onOpenSecurity}
            className="px-2 py-1 rounded bg-amber-500/20 hover:bg-amber-500/30 text-amber-200 text-[11px] font-semibold underline shrink-0 ml-2"
          >
            Verify
          </button>
        </div>
      )}

      {/* Messages Scroll Area */}
      <div className="flex-1 overflow-y-auto p-4 sm:p-6 space-y-4">
        {/* E2EE Info Callout */}
        <div className="max-w-md mx-auto p-3.5 rounded-2xl bg-slate-900/70 border border-slate-800 text-center space-y-1 text-xs text-slate-400 shadow-sm">
          <div className="flex items-center justify-center space-x-1.5 text-signal-400 font-semibold text-[11px] uppercase tracking-wider">
            <Lock className="w-3.5 h-3.5" />
            <span>End-to-End Encrypted (C Engine)</span>
          </div>
          <p className="text-[11px] text-slate-500 leading-relaxed">
            Messages in this chat are secured with <strong>PQXDH</strong>, <strong>ML-KEM-1024</strong>, <strong>ML-DSA-65</strong>, and the <strong>Triple Ratchet (ML-KEM Braid)</strong>. The relay server cannot read message content.
          </p>
        </div>

        {/* Message Stream */}
        {messages.map((m) => {
          const isMe = m.sender_id === currentUser.id;
          return (
            <div
              key={m.id}
              className={`flex flex-col ${isMe ? 'items-end' : 'items-start'}`}
            >
              <div
                className={`max-w-[85%] sm:max-w-md rounded-2xl px-4 py-2.5 shadow-sm text-sm break-words ${isMe
                    ? 'bg-gradient-to-tr from-signal-600 to-signal-500 text-white rounded-br-sm'
                    : 'bg-slate-800/90 text-slate-200 border border-slate-700/60 rounded-bl-sm'
                  }`}
              >
                <p className="leading-relaxed whitespace-pre-wrap">{m.plaintext}</p>
                <div
                  className={`flex items-center justify-end space-x-1.5 mt-1 text-[10px] ${isMe ? 'text-signal-200/80' : 'text-slate-400'
                    }`}
                >
                  <span>
                    {new Date(m.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                  </span>
                  {isMe && (
                    <span>
                      {m.delivery_status === 'sending' ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin opacity-70" />
                      ) : m.delivery_status === 'failed' ? (
                        <span className="inline-flex items-center space-x-1 text-rose-300">
                          <AlertCircle className="w-3.5 h-3.5" />
                          <span>Not sent</span>
                        </span>
                      ) : m.delivery_status === 'read' || m.delivery_status === 'delivered' ? (
                        <CheckCheck className="w-3.5 h-3.5 text-signal-200" />
                      ) : (
                        <Check className="w-3.5 h-3.5 opacity-70" />
                      )}
                    </span>
                  )}
                </div>
              </div>
            </div>
          );
        })}
        <div ref={messagesEndRef} />
      </div>

      {/* Input Form */}
      <div className="p-3 sm:p-4 bg-slate-900 border-t border-slate-800 shrink-0">
        <form onSubmit={handleSend} className="flex items-center space-x-2">
          <input
            type="text"
            value={inputText}
            onChange={(e) => setInputText(e.target.value)}
            placeholder={`Message ${contact.display_name} (encrypted with Triple Ratchet)...`}
            className="flex-1 bg-slate-950 border border-slate-800 rounded-xl px-4 py-2.5 text-sm text-slate-200 placeholder-slate-500 focus:outline-none focus:border-signal-500 transition"
          />
          <button
            type="submit"
            disabled={!inputText.trim() || isSending}
            className="p-2.5 rounded-xl bg-signal-600 hover:bg-signal-500 text-white transition shadow-lg shadow-signal-600/20 disabled:opacity-40 disabled:cursor-not-allowed shrink-0"
          >
            {isSending ? (
              <Loader2 className="w-5 h-5 animate-spin" />
            ) : (
              <Send className="w-5 h-5" />
            )}
          </button>
        </form>
      </div>
    </div>
  );
};

