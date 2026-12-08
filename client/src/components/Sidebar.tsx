import React, { useState, useMemo } from 'react';
import {
  Search,
  MessageSquarePlus,
  ArrowLeft,
  X,
  Check,
  CheckCheck,
  Lock,
  LogOut,
  ShieldCheck,
  UserPlus,
  MessageSquare,
  Loader2,
  Users
} from 'lucide-react';
import { Contact, User } from '../types';

interface SidebarProps {
  currentUser: User | null;
  contacts: Contact[];
  activeContact: Contact | null;
  onSelectContact: (contact: Contact) => void;
  onAddContact: (user: User) => void;
  searchResults: User[];
  onSearch: (q: string) => void;
  isSearching: boolean;
  searchError?: string | null;
  onOpenSecurity?: () => void;
  onLogout?: () => void;
}

export function formatConversationTime(timestamp?: number): string {
  if (!timestamp) return '';
  const date = new Date(timestamp);
  const now = new Date();

  const isToday = date.toDateString() === now.toDateString();
  if (isToday) {
    return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }

  const yesterday = new Date(now);
  yesterday.setDate(now.getDate() - 1);
  const isYesterday = date.toDateString() === yesterday.toDateString();
  if (isYesterday) {
    return 'Yesterday';
  }

  const diffDays = Math.floor((now.getTime() - date.getTime()) / (1000 * 60 * 60 * 24));
  if (diffDays < 7) {
    return date.toLocaleDateString([], { weekday: 'short' });
  }

  return date.toLocaleDateString([], { month: 'numeric', day: 'numeric' });
}

export const Sidebar: React.FC<SidebarProps> = ({
  currentUser,
  contacts,
  activeContact,
  onSelectContact,
  onAddContact,
  searchResults,
  onSearch,
  isSearching,
  searchError,
  onOpenSecurity,
  onLogout,
}) => {
  // Mode: 'chats' = conversation list; 'new_chat' = user discovery search
  const [viewMode, setViewMode] = useState<'chats' | 'new_chat'>('chats');
  const [conversationFilter, setConversationFilter] = useState('');
  const [userSearchQuery, setUserSearchQuery] = useState('');

  // Filter existing conversations in real-time
  const filteredConversations = useMemo(() => {
    if (!conversationFilter.trim()) return contacts;
    const term = conversationFilter.toLowerCase();
    return contacts.filter(
      (c) =>
        c.display_name.toLowerCase().includes(term) ||
        c.username.toLowerCase().includes(term) ||
        (c.last_message && c.last_message.toLowerCase().includes(term))
    );
  }, [contacts, conversationFilter]);

  const handleUserSearchInput = (e: React.ChangeEvent<HTMLInputElement>) => {
    const val = e.target.value;
    setUserSearchQuery(val);
    onSearch(val);
  };

  const openNewChatView = (initialQuery: string = '') => {
    setViewMode('new_chat');
    setUserSearchQuery(initialQuery);
    onSearch(initialQuery);
  };

  return (
    <aside className="w-full md:w-96 bg-slate-900 border-r border-slate-800 flex flex-col h-full z-10 shrink-0 select-none">
      {/* ------------------------------------------------------------------ */}
      {/* HEADER                                                             */}
      {/* ------------------------------------------------------------------ */}
      {viewMode === 'chats' ? (
        <div className="h-16 px-4 bg-slate-900/90 border-b border-slate-800 flex items-center justify-between shrink-0">
          {/* Current User Info */}
          <div className="flex items-center space-x-3 min-w-0">
            <div className="relative">
              <div className="w-10 h-10 rounded-full bg-gradient-to-tr from-signal-600 to-quantum-purple flex items-center justify-center font-bold text-sm text-white shadow-md">
                {currentUser?.display_name ? currentUser.display_name.charAt(0).toUpperCase() : 'U'}
              </div>
              <span className="absolute bottom-0 right-0 w-2.5 h-2.5 rounded-full bg-emerald-400 ring-2 ring-slate-900" />
            </div>
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-slate-200 truncate leading-tight">
                {currentUser?.display_name || 'My Account'}
              </h2>
              <span className="text-[11px] text-slate-400 font-mono truncate block">
                @{currentUser?.username || 'user'}
              </span>
            </div>
          </div>

          {/* Action Icons */}
          <div className="flex items-center space-x-1">
            <button
              onClick={() => openNewChatView()}
              className="p-2 rounded-xl text-slate-400 hover:text-white hover:bg-slate-800 transition"
              title="New Chat (Find Users)"
            >
              <MessageSquarePlus className="w-5 h-5 text-signal-400" />
            </button>
            {onLogout && (
              <button
                onClick={onLogout}
                className="p-2 rounded-xl text-slate-400 hover:text-rose-400 hover:bg-rose-950/30 transition"
                title="Logout"
              >
                <LogOut className="w-4 h-4" />
              </button>
            )}
          </div>
        </div>
      ) : (
        /* New Chat Header */
        <div className="h-16 px-4 bg-slate-900/95 border-b border-slate-800 flex items-center space-x-3 shrink-0">
          <button
            onClick={() => setViewMode('chats')}
            className="p-2 rounded-xl text-slate-400 hover:text-white hover:bg-slate-800 transition"
            title="Back to Chats"
          >
            <ArrowLeft className="w-5 h-5" />
          </button>
          <div className="flex-1">
            <h3 className="text-sm font-semibold text-white">New Chat</h3>
            <p className="text-[11px] text-slate-400">Discover registered users</p>
          </div>
        </div>
      )}

      {/* ------------------------------------------------------------------ */}
      {/* SEARCH BAR                                                         */}
      {/* ------------------------------------------------------------------ */}
      {viewMode === 'chats' ? (
        <div className="p-3 border-b border-slate-800 bg-slate-900/50">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={conversationFilter}
              onChange={(e) => setConversationFilter(e.target.value)}
              placeholder="Search or start new chat..."
              className="w-full bg-slate-950 border border-slate-800 rounded-xl pl-10 pr-9 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-signal-500 transition"
            />
            {conversationFilter && (
              <button
                onClick={() => setConversationFilter('')}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>
      ) : (
        <div className="p-3 border-b border-slate-800 bg-slate-900/50">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              autoFocus
              value={userSearchQuery}
              onChange={handleUserSearchInput}
              placeholder="Search name or username..."
              className="w-full bg-slate-950 border border-slate-800 rounded-xl pl-10 pr-9 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-signal-500 transition"
            />
            {isSearching ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin text-signal-400 absolute right-3 top-1/2 -translate-y-1/2" />
            ) : userSearchQuery ? (
              <button
                onClick={() => {
                  setUserSearchQuery('');
                  onSearch('');
                }}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            ) : null}
          </div>
        </div>
      )}

      {/* ------------------------------------------------------------------ */}
      {/* CONTENT LIST                                                       */}
      {/* ------------------------------------------------------------------ */}
      <div className="flex-1 overflow-y-auto">
        {viewMode === 'chats' ? (
          /* ================================================================ */
          /* CONVERSATION LIST (WhatsApp style)                               */
          /* ================================================================ */
          filteredConversations.length === 0 ? (
            conversationFilter.trim() ? (
              <div className="p-6 text-center space-y-3">
                <p className="text-xs text-slate-400">
                  No conversations match "{conversationFilter}"
                </p>
                <button
                  onClick={() => openNewChatView(conversationFilter)}
                  className="px-3 py-1.5 rounded-xl bg-signal-600/20 hover:bg-signal-600/30 text-signal-400 text-xs font-medium border border-signal-500/30 transition inline-flex items-center space-x-1.5"
                >
                  <Search className="w-3.5 h-3.5" />
                  <span>Search All Registered Users</span>
                </button>
              </div>
            ) : (
              <div className="p-8 text-center space-y-4">
                <div className="w-14 h-14 rounded-2xl bg-slate-800/80 mx-auto flex items-center justify-center text-signal-400 shadow-inner">
                  <MessageSquare className="w-7 h-7" />
                </div>
                <div>
                  <h4 className="text-sm font-semibold text-slate-200">Welcome!</h4>
                  <p className="text-xs text-slate-400 mt-1 max-w-xs mx-auto leading-relaxed">
                    Start a new conversation by finding someone.
                  </p>
                </div>
                <button
                  onClick={() => openNewChatView()}
                  className="px-4 py-2 rounded-xl bg-signal-600 hover:bg-signal-500 text-white text-xs font-semibold shadow-lg shadow-signal-600/25 transition inline-flex items-center space-x-2"
                >
                  <MessageSquarePlus className="w-4 h-4" />
                  <span>New Chat</span>
                </button>
              </div>
            )
          ) : (
            <div className="divide-y divide-slate-800/40">
              {filteredConversations.map((c) => {
                const isSelected = activeContact?.id === c.id;
                const formattedTime = formatConversationTime(c.last_activity);
                const hasUnread = c.unread_count && c.unread_count > 0;

                return (
                  <button
                    key={c.id}
                    onClick={() => onSelectContact(c)}
                    className={`w-full text-left p-3.5 transition flex items-center space-x-3 group relative ${
                      isSelected
                        ? 'bg-slate-800/80 border-l-4 border-signal-500'
                        : 'hover:bg-slate-800/40 border-l-4 border-transparent'
                    }`}
                  >
                    {/* Avatar with online dot */}
                    <div className="relative shrink-0">
                      <div className="w-12 h-12 rounded-full bg-gradient-to-tr from-signal-600 to-quantum-purple flex items-center justify-center font-bold text-sm text-white shadow-md">
                        {c.display_name.charAt(0).toUpperCase()}
                      </div>
                      {c.is_online && (
                        <span className="absolute bottom-0 right-0 w-3 h-3 rounded-full bg-emerald-400 ring-2 ring-slate-900 shadow-sm shadow-emerald-400/50" />
                      )}
                    </div>

                    {/* Middle: Name & Preview */}
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center justify-between mb-1">
                        <span
                          className={`text-sm font-semibold truncate ${
                            isSelected ? 'text-white' : 'text-slate-200 group-hover:text-white'
                          }`}
                        >
                          {c.display_name}
                        </span>
                        {formattedTime && (
                          <span
                            className={`text-[11px] shrink-0 font-mono ${
                              hasUnread ? 'text-signal-400 font-medium' : 'text-slate-400'
                            }`}
                          >
                            {formattedTime}
                          </span>
                        )}
                      </div>

                      {/* Bottom line: checkmark + preview + unread pill */}
                      <div className="flex items-center justify-between">
                        <p className="text-xs text-slate-400 truncate flex items-center min-w-0 pr-2">
                          {c.latest_message_is_outgoing && (
                            <CheckCheck className="w-3.5 h-3.5 text-signal-400 shrink-0 inline mr-1" />
                          )}
                          <span className="truncate">
                            {c.last_message || 'Started conversation'}
                          </span>
                        </p>

                        {hasUnread ? (
                          <span className="ml-2 px-2 py-0.5 rounded-full bg-signal-500 text-white text-[10px] font-bold shrink-0 shadow-sm shadow-signal-500/30">
                            {c.unread_count}
                          </span>
                        ) : null}
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          )
        ) : (
          /* ================================================================ */
          /* NEW CHAT / USER DISCOVERY VIEW                                   */
          /* ================================================================ */
          <div className="p-2 space-y-1">
            <div className="px-3 py-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400 flex items-center justify-between">
              <span>Matching Users ({searchResults.length})</span>
            </div>

            {searchError ? (
              <div className="p-4 m-2 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs text-center">
                {searchError}
              </div>
            ) : searchResults.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-400 space-y-2">
                <Users className="w-8 h-8 text-slate-400 mx-auto" />
                <p>
                  {isSearching
                    ? 'Searching registered users...'
                    : userSearchQuery.trim()
                    ? `No registered users found matching "${userSearchQuery}"`
                    : 'No other registered users found yet.'}
                </p>
              </div>
            ) : (
              searchResults.map((u) => {
                const existing = contacts.find((c) => c.id === u.id);
                const hasExistingChat = !!existing;

                return (
                  <div
                    key={u.id}
                    className="flex items-center justify-between p-3 rounded-xl hover:bg-slate-800/60 transition group"
                  >
                    <div className="flex items-center space-x-3 min-w-0">
                      <div className="relative shrink-0">
                        <div className="w-10 h-10 rounded-full bg-gradient-to-tr from-signal-700 to-slate-800 border border-signal-500/30 flex items-center justify-center font-bold text-sm text-signal-200">
                          {u.display_name.charAt(0).toUpperCase()}
                        </div>
                        {u.is_online && (
                          <span className="absolute bottom-0 right-0 w-2.5 h-2.5 rounded-full bg-emerald-400 ring-2 ring-slate-900" />
                        )}
                      </div>
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-slate-200 truncate">
                          {u.display_name}
                        </div>
                        <div className="text-[11px] text-slate-400 font-mono truncate">
                          @{u.username}
                        </div>
                      </div>
                    </div>

                    <button
                      onClick={() => {
                        if (hasExistingChat && existing) {
                          onSelectContact(existing);
                        } else {
                          onAddContact(u);
                        }
                        setViewMode('chats');
                        setUserSearchQuery('');
                        setConversationFilter('');
                      }}
                      className={`px-3 py-1.5 rounded-xl text-xs font-semibold transition flex items-center space-x-1.5 shrink-0 ${
                        hasExistingChat
                          ? 'bg-signal-600 hover:bg-signal-500 text-white shadow-md shadow-signal-600/20'
                          : 'bg-slate-800 hover:bg-signal-600 text-slate-300 hover:text-white border border-slate-700'
                      }`}
                    >
                      {hasExistingChat ? (
                        <>
                          <MessageSquare className="w-3.5 h-3.5" />
                          <span>Open Chat</span>
                        </>
                      ) : (
                        <>
                          <UserPlus className="w-3.5 h-3.5" />
                          <span>Start Chat</span>
                        </>
                      )}
                    </button>
                  </div>
                );
              })
            )}
          </div>
        )}
      </div>
    </aside>
  );
};
