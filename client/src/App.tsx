import React, { useState, useEffect } from 'react';
import { Navbar } from './components/Navbar';
import { Sidebar } from './components/Sidebar';
import { ChatArea } from './components/ChatArea';
import { AuthModal } from './components/AuthModal';
import { SecurityDrawer } from './components/SecurityDrawer';
import { VaultUnlockModal } from './components/VaultUnlockModal';
import { ApiService } from './services/api';
import { CryptoEngineService } from './services/cryptoEngine';
import { LocalStoreService } from './services/localStore';
import { wsClient } from './services/websocket';
import { User, Contact, DecryptedMessage, SessionSecurityInfo } from './types';
import { MessageSquare, ShieldCheck } from 'lucide-react';

const isHandshakeEnvelope = (encryptedPayload?: string, messageType?: number): boolean => {
  if (messageType === 1) return true;
  if (!encryptedPayload) return false;
  try {
    const parsed = JSON.parse(encryptedPayload);
    return parsed?.type === 1 || parsed?.type === 'HANDSHAKE_INIT' || Boolean(parsed?.handshake_init);
  } catch {
    return false;
  }
};

export const App: React.FC = () => {
  const [currentUser, setCurrentUser] = useState<User | null>(null);
  const [engineOnline, setEngineOnline] = useState(false);
  const [contacts, setContacts] = useState<Contact[]>([]);
  const [activeContact, setActiveContact] = useState<Contact | null>(null);
  const [messages, setMessages] = useState<DecryptedMessage[]>([]);
  const [searchResults, setSearchResults] = useState<User[]>([]);
  const [isSearching, setIsSearching] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);
  const [isSending, setIsSending] = useState(false);

  const [showSecurityDrawer, setShowSecurityDrawer] = useState(false);
  const [securityInfo, setSecurityInfo] = useState<SessionSecurityInfo | null>(null);
  const [verifiedContacts, setVerifiedContacts] = useState<Record<string, boolean>>({});
  const [isVaultLocked, setIsVaultLocked] = useState(false);

  const checkVaultAndHeal = async (username: string): Promise<'unlocked' | 'locked' | 'offline'> => {
    try {
      const status = await CryptoEngineService.checkStatus(username);
      setEngineOnline(true);
      if (status.unlocked) {
        setIsVaultLocked(false);
        return 'unlocked';
      }
      if (CryptoEngineService.getSessionVaultKey(username)) {
        try {
          await CryptoEngineService.unlockVault(username);
          setIsVaultLocked(false);
          return 'unlocked';
        } catch {
          // Saved session password rejected or expired
        }
      }
      setIsVaultLocked(true);
      return 'locked';
    } catch {
      setEngineOnline(false);
      return 'offline';
    }
  };

  const ensureVaultUnlocked = async (username: string): Promise<boolean> => {
    const state = await checkVaultAndHeal(username);
    return state === 'unlocked';
  };

  const ensurePublicBundleUploaded = async (user: User) => {
    try {
      await ApiService.fetchPrekeyBundle(user.id);
    } catch {
      try {
        const bundle = await CryptoEngineService.getPublicBundle(user.username);
        await ApiService.uploadKeyBundle(bundle);
      } catch (e) {
        console.warn('Auto key bundle upload note:', e);
      }
    }
  };

  // 1. Initial auth check
  useEffect(() => {
    const token = localStorage.getItem('signal_jwt_token');
    if (token) {
      ApiService.getMe()
        .then(async (res) => {
          await LocalStoreService.init(res.user.id);
          setCurrentUser(res.user);
          const unlocked = await ensureVaultUnlocked(res.user.username);
          if (unlocked) {
            await ensurePublicBundleUploaded(res.user);
          }
          wsClient.connect(token);
        })
        .catch(() => {
          localStorage.removeItem('signal_jwt_token');
          setCurrentUser(null);
        });
    }
  }, []);

  // 2. Poll C Engine status & auto-heal vault unlock + missing key bundle if daemon comes online
  useEffect(() => {
    const checkEngine = async () => {
      if (!currentUser) {
        CryptoEngineService.checkStatus('default')
          .then(() => setEngineOnline(true))
          .catch(() => setEngineOnline(false));
        return;
      }
      const prevOffline = !engineOnline;
      const state = await checkVaultAndHeal(currentUser.username);
      if (state === 'unlocked' && prevOffline) {
        await ensurePublicBundleUploaded(currentUser);
      }
    };

    checkEngine();
    const interval = setInterval(checkEngine, 5000);
    return () => clearInterval(interval);
  }, [currentUser, engineOnline]);

  // 3. Load contacts
  const loadContacts = async (autoSelectFirst: boolean = false) => {
    if (!currentUser) return;
    try {
      // Show cached contacts immediately from localStore
      const cached = await LocalStoreService.getContacts();
      if (cached.length > 0) {
        setContacts(cached);
        if (autoSelectFirst && !activeContact) {
          handleSelectContact(cached[0]);
        }
      }

      // Fetch fresh conversations from server
      const res = await ApiService.fetchConversations();
      const serverConvos: Contact[] = (res.conversations || []).map((c: any) => ({
        id: c.otherParticipantId || c.id,
        username: c.otherParticipantUsername || c.username,
        display_name: c.otherParticipantDisplayName || c.display_name,
        email: c.otherParticipantEmail || c.email || '',
        created_at: c.latestMessageTimestamp || c.created_at || Date.now(),
        conversation_id: c.conversationId,
        conversationId: c.conversationId,
        last_payload: c.last_payload,
        last_activity: c.latestMessageTimestamp || c.last_activity,
        unread_count: c.unreadCount !== undefined ? c.unreadCount : (c.unread_count || 0),
        is_online: c.is_online
      }));

      // Enrich with local decrypted message previews
      const enriched = await LocalStoreService.enrichContactsWithPreviews(serverConvos);
      setContacts(enriched);
      await LocalStoreService.saveContacts(enriched);

      if (autoSelectFirst && !activeContact && enriched.length > 0) {
        handleSelectContact(enriched[0]);
      }
    } catch (err) {
      console.error('Failed to load contacts', err);
    }
  };

  useEffect(() => {
    if (currentUser && !isVaultLocked) {
      LocalStoreService.init(currentUser.id).then(() => {
        loadContacts(true);
      });
    }
  }, [currentUser, isVaultLocked]);

  // 4. WebSocket subscriptions
  useEffect(() => {
    if (!currentUser) return;

    const unsubscribe = wsClient.subscribe(async (event) => {
      if (event.type === 'presence_update') {
        setContacts((prev) =>
          prev.map((c) => (c.id === event.user_id ? { ...c, is_online: event.online } : c))
        );
        if (activeContact && activeContact.id === event.user_id) {
          setActiveContact((prev) => (prev ? { ...prev, is_online: event.online } : null));
        }
      } else if (event.type === 'encrypted_message') {
        const isVaultErr = (err: any) =>
          String(err?.message || '').toLowerCase().includes('vault is locked');

        // Handle PQXDH handshake envelopes silently in background (never display in chat UI)
        if (isHandshakeEnvelope(event.encrypted_payload, event.message_type)) {
          if (!LocalStoreService.hasProcessedHandshake(event.id)) {
            const unlocked = await ensureVaultUnlocked(currentUser.username);
            if (!unlocked) return;
            try {
              const existingSec = await CryptoEngineService.getSessionSecurityInfo(
                currentUser.username,
                event.sender_id
              );
              if (!existingSec || !existingSec.is_active) {
                await CryptoEngineService.decryptMessage(
                  currentUser.username,
                  event.encrypted_payload,
                  event.sender_id
                );
              }
              LocalStoreService.markHandshakeProcessed(event.id);
            } catch (hsErr) {
              console.warn('[E2EE] Background handshake processing note:', hsErr);
            }
          }

          if (activeContact && activeContact.id === event.sender_id) {
            const refreshedSec = await CryptoEngineService.getSessionSecurityInfo(
              currentUser.username,
              event.sender_id
            );
            setSecurityInfo(refreshedSec);
            ApiService.markAsRead(event.sender_id).catch(() => {});
          }

          loadContacts(false);
          return;
        }

        // Incoming encrypted envelope from relay!
        // Deduplicate using local store
        const alreadyExists = await LocalStoreService.hasMessage(event.id);
        if (alreadyExists) return;

        const unlocked = await ensureVaultUnlocked(currentUser.username);
        if (!unlocked) {
          // Wait until user unlocks vault instead of caching an unreadable error message
          return;
        }

        try {
          const dec = await CryptoEngineService.decryptMessage(
            currentUser.username,
            event.encrypted_payload,
            event.sender_id
          );

          if (dec.plaintext === 'HANDSHAKE_INIT') {
            LocalStoreService.markHandshakeProcessed(event.id);
            loadContacts(false);
            return;
          }

          const newMsg: DecryptedMessage = {
            id: event.id,
            sender_id: event.sender_id,
            receiver_id: event.receiver_id,
            plaintext: dec.plaintext || 'Unable to decrypt this message',
            created_at: event.created_at,
            delivery_status: 'delivered',
            active_pq_epoch: dec.active_pq_epoch,
            safety_number: dec.safety_number,
            is_outgoing: false,
          };

          await LocalStoreService.saveMessage(newMsg);

          const isViewingThisChat = activeContact && activeContact.id === event.sender_id;

          if (isViewingThisChat) {
            setMessages((prev) => [...prev, newMsg]);
            ApiService.markAsRead(event.sender_id).catch(() => {});
          }

          // Real-time conversation list update: bump to top with updated preview and unread count
          setContacts((prev) => {
            const existing = prev.find((c) => c.id === event.sender_id);
            const updatedContact: Contact = existing
              ? {
                  ...existing,
                  last_message: newMsg.plaintext,
                  last_activity: newMsg.created_at,
                  latest_message_is_outgoing: false,
                  unread_count: isViewingThisChat ? 0 : (existing.unread_count || 0) + 1,
                }
              : {
                  id: event.sender_id,
                  username: 'user',
                  display_name: 'Contact',
                  email: '',
                  created_at: newMsg.created_at,
                  last_message: newMsg.plaintext,
                  last_activity: newMsg.created_at,
                  latest_message_is_outgoing: false,
                  unread_count: isViewingThisChat ? 0 : 1,
                  is_online: true,
                };

            const filtered = prev.filter((c) => c.id !== event.sender_id);
            const newList = [updatedContact, ...filtered];
            LocalStoreService.saveContacts(newList);
            return newList;
          });

          loadContacts(false);
        } catch (decErr: any) {
          if (isVaultErr(decErr)) {
            setIsVaultLocked(true);
            return;
          }
          console.error('[E2EE] C engine decryption error on incoming envelope:', decErr);
          const failedMsg: DecryptedMessage = {
            id: event.id,
            sender_id: event.sender_id,
            receiver_id: event.receiver_id,
            plaintext: 'Unable to decrypt this message',
            created_at: event.created_at,
            delivery_status: 'delivered',
            is_outgoing: false,
          };
          await LocalStoreService.saveMessage(failedMsg);
          if (activeContact && (event.sender_id === activeContact.id || event.receiver_id === activeContact.id)) {
            setMessages((prev) => [...prev, failedMsg]);
          }
        }
      } else if (event.type === 'message_status_update') {
        await LocalStoreService.updateMessageStatus(event.message_id, event.status);
        setMessages((prev) =>
          prev.map((m) => (m.id === event.message_id ? { ...m, delivery_status: event.status } : m))
        );
      }
    });

    return () => unsubscribe();
  }, [currentUser, activeContact]);

  // 5. Select contact & load conversation
  const handleSelectContact = async (contact: Contact) => {
    setActiveContact(contact);
    if (!currentUser) return;

    // Load and render all cached messages from IndexedDB immediately!
    const cachedMsgs = await LocalStoreService.getMessages(contact.id);
    setMessages(cachedMsgs);

    const unlocked = await ensureVaultUnlocked(currentUser.username);
    if (!unlocked) {
      setSecurityInfo(null);
      return;
    }

    try {
      // 1. Fetch envelopes first so any pending incoming HANDSHAKE_INIT is processed
      //    before creating a conflicting outbound session.
      const hasLegacyArtifacts = cachedMsgs.some(
        (m) => m.plaintext === 'Unable to decrypt this message' || m.plaintext === 'HANDSHAKE_INIT'
      );
      const lastTs = !hasLegacyArtifacts && cachedMsgs.length > 0 ? cachedMsgs[cachedMsgs.length - 1].created_at : 0;
      const res = await ApiService.fetchConversationEnvelopes(contact.id, lastTs);

      // 2. Check existing session; if missing, process any pending incoming handshake first
      let secInfo = await CryptoEngineService.getSessionSecurityInfo(currentUser.username, contact.id);

      if (!secInfo || !secInfo.is_active) {
        const pendingIncomingHandshake = res.messages.find(
          (env: any) =>
            env.sender_id !== currentUser.id &&
            isHandshakeEnvelope(env.encrypted_payload, env.message_type)
        );

        if (pendingIncomingHandshake) {
          try {
            await CryptoEngineService.decryptMessage(
              currentUser.username,
              pendingIncomingHandshake.encrypted_payload,
              contact.id
            );
            LocalStoreService.markHandshakeProcessed(pendingIncomingHandshake.id);
            secInfo = await CryptoEngineService.getSessionSecurityInfo(currentUser.username, contact.id);
          } catch (hsErr) {
            console.warn('Pending handshake processing note:', hsErr);
          }
        }
      }

      // Only initiate a fresh outbound PQXDH session if no active session exists yet
      if (!secInfo || !secInfo.is_active) {
        const bundle = await ApiService.fetchPrekeyBundle(contact.id);
        const initResult = await CryptoEngineService.initiateSession(
          currentUser.username,
          contact.id,
          bundle,
          currentUser.id
        );

        // Send initial handshake envelope to server relay
        await ApiService.sendEncryptedPayload(contact.id, JSON.stringify(initResult.envelope), 1);
        secInfo = await CryptoEngineService.getSessionSecurityInfo(currentUser.username, contact.id);
      }

      setSecurityInfo(secInfo);

      // 3. Mark incoming messages as read
      ApiService.markAsRead(contact.id).catch(() => {});

      // 4. Sync remaining message envelopes
      let newlyDecryptedCount = 0;
      let cleanedLegacy = false;
      for (const env of res.messages) {
        const isMe = env.sender_id === currentUser.id;

        if (isHandshakeEnvelope(env.encrypted_payload, env.message_type)) {
          if (await LocalStoreService.hasMessage(env.id)) {
            await LocalStoreService.deleteMessage(env.id);
            cleanedLegacy = true;
          }
          if (!isMe && !LocalStoreService.hasProcessedHandshake(env.id)) {
            try {
              if (!secInfo || !secInfo.is_active) {
                await CryptoEngineService.decryptMessage(
                  currentUser.username,
                  env.encrypted_payload,
                  contact.id
                );
                secInfo = await CryptoEngineService.getSessionSecurityInfo(currentUser.username, contact.id);
                setSecurityInfo(secInfo);
              }
              LocalStoreService.markHandshakeProcessed(env.id);
            } catch (hsErr) {
              console.warn('Handshake sync note:', env.id, hsErr);
            }
          }
          continue;
        }

        const existingLocal = await LocalStoreService.getMessage(env.id);
        if (existingLocal && existingLocal.plaintext !== 'Unable to decrypt this message') {
          continue;
        }

        if (isMe) {
          if (!existingLocal) {
            const outMsg: DecryptedMessage = {
              id: env.id,
              sender_id: env.sender_id,
              receiver_id: env.receiver_id,
              plaintext: 'Unable to decrypt this message',
              created_at: env.created_at,
              delivery_status: env.delivery_status,
              is_outgoing: true,
            };
            await LocalStoreService.saveMessage(outMsg);
            newlyDecryptedCount++;
          }
        } else {
          try {
            const dec = await CryptoEngineService.decryptMessage(
              currentUser.username,
              env.encrypted_payload,
              contact.id
            );
            if (dec.plaintext === 'HANDSHAKE_INIT') {
              if (existingLocal) {
                await LocalStoreService.deleteMessage(env.id);
                cleanedLegacy = true;
              }
              LocalStoreService.markHandshakeProcessed(env.id);
              continue;
            }
            const inMsg: DecryptedMessage = {
              id: env.id,
              sender_id: env.sender_id,
              receiver_id: env.receiver_id,
              plaintext: dec.plaintext || 'Unable to decrypt this message',
              created_at: env.created_at,
              delivery_status: env.delivery_status,
              active_pq_epoch: dec.active_pq_epoch,
              safety_number: dec.safety_number,
              is_outgoing: false,
            };
            await LocalStoreService.saveMessage(inMsg);
            newlyDecryptedCount++;
          } catch (err: any) {
            if (String(err?.message || '').toLowerCase().includes('vault is locked')) {
              setIsVaultLocked(true);
              return;
            }
            console.error('Decryption failed for envelope:', env.id, err);
            if (!existingLocal) {
              const failedMsg: DecryptedMessage = {
                id: env.id,
                sender_id: env.sender_id,
                receiver_id: env.receiver_id,
                plaintext: 'Unable to decrypt this message',
                created_at: env.created_at,
                delivery_status: env.delivery_status,
                is_outgoing: false,
              };
              await LocalStoreService.saveMessage(failedMsg);
              newlyDecryptedCount++;
            }
          }
        }
      }

      if (newlyDecryptedCount > 0 || cleanedLegacy) {
        const updated = await LocalStoreService.getMessages(contact.id);
        setMessages(updated);
      }
    } catch (err) {
      console.error('Failed to open conversation:', err);
    }
  };

  // 6. Send Message
  const handleSendMessage = async (text: string): Promise<boolean> => {
    if (!currentUser || !activeContact) return false;

    const vaultState = await checkVaultAndHeal(currentUser.username);
    if (vaultState === 'offline') {
      alert('Local C Crypto Engine (http://127.0.0.1:5005) is offline or blocked by your browser. Run start-daemon.bat on your PC and allow local network access, then try again.');
      return false;
    }
    if (vaultState === 'locked') {
      return false;
    }

    setIsSending(true);

    const tempId = 'out_' + Date.now() + '_' + Math.random().toString(36).substring(2, 7);
    const now = Date.now();

    const optimisticMsg: DecryptedMessage = {
      id: tempId,
      sender_id: currentUser.id,
      receiver_id: activeContact.id,
      plaintext: text,
      created_at: now,
      delivery_status: 'sending',
      active_pq_epoch: 1,
      is_outgoing: true,
    };

    setMessages((prev) => [...prev, optimisticMsg]);

    try {
      // Ensure active session exists before encrypting
      let secBefore = await CryptoEngineService.getSessionSecurityInfo(currentUser.username, activeContact.id);
      if (!secBefore || !secBefore.is_active) {
        const bundle = await ApiService.fetchPrekeyBundle(activeContact.id);
        const initResult = await CryptoEngineService.initiateSession(
          currentUser.username,
          activeContact.id,
          bundle,
          currentUser.id
        );
        await ApiService.sendEncryptedPayload(activeContact.id, JSON.stringify(initResult.envelope), 1);
      }

      // 1. Encrypt message locally using C engine
      const encRes = await CryptoEngineService.encryptMessage(
        currentUser.username,
        activeContact.id,
        text,
        currentUser.id
      );

      // 2. Relay ciphertext envelope to server
      const sendRes = await ApiService.sendEncryptedPayload(
        activeContact.id,
        JSON.stringify(encRes.envelope),
        2
      );

      // 3. Save confirmed message in local IndexedDB
      const confirmedMsg: DecryptedMessage = {
        id: sendRes.message_id,
        sender_id: currentUser.id,
        receiver_id: activeContact.id,
        plaintext: text,
        created_at: sendRes.created_at || now,
        delivery_status: sendRes.delivery_status || 'delivered',
        active_pq_epoch: encRes.envelope.braid_chunk?.epoch || 1,
        is_outgoing: true,
      };

      await LocalStoreService.saveMessage(confirmedMsg);

      // Update UI state with confirmed message ID
      setMessages((prev) =>
        prev.map((m) => (m.id === tempId ? confirmedMsg : m))
      );

      // Update security info metrics
      const secInfo = await CryptoEngineService.getSessionSecurityInfo(
        currentUser.username,
        activeContact.id
      );
      setSecurityInfo(secInfo);

      // Update contacts list immediately: bump activeContact to top with latest preview
      setContacts((prev) => {
        const existing = prev.find((c) => c.id === activeContact.id);
        const updatedContact: Contact = existing
          ? {
              ...existing,
              last_message: text,
              last_activity: now,
              latest_message_is_outgoing: true,
              unread_count: 0,
            }
          : {
              ...activeContact,
              last_message: text,
              last_activity: now,
              latest_message_is_outgoing: true,
              unread_count: 0,
            };

        const filtered = prev.filter((c) => c.id !== activeContact.id);
        const newList = [updatedContact, ...filtered];
        LocalStoreService.saveContacts(newList);
        return newList;
      });

      loadContacts(false);
      return true;
    } catch (err: any) {
      console.error('Failed to send message:', err);
      if (String(err?.message || '').toLowerCase().includes('vault is locked')) {
        setMessages((prev) => prev.filter((m) => m.id !== tempId));
        setIsVaultLocked(true);
        return false;
      } else {
        setMessages((prev) =>
          prev.map((m) => (m.id === tempId ? { ...m, delivery_status: 'failed' } : m))
        );
        alert('Failed to send message: ' + (err.message || 'Encryption error'));
        return true;
      }
    } finally {
      setIsSending(false);
    }
  };

  // 7. Search Users
  const handleSearch = async (query: string) => {
    setIsSearching(true);
    setSearchError(null);
    try {
      const res = await ApiService.searchUsers(query);
      setSearchResults(res.users || []);
    } catch (err: any) {
      console.error('Search error:', err);
      setSearchResults([]);
      setSearchError(err?.message || 'Failed to search registered users');
    } finally {
      setIsSearching(false);
    }
  };

  // 8. Add Contact / Start Conversation
  const handleAddContact = async (user: User) => {
    try {
      const res = await ApiService.addContact(user.id);
      const newContact: Contact = {
        ...user,
        conversationId: res.contact?.conversationId || LocalStoreService.getConversationId(currentUser!.id, user.id),
        last_activity: Date.now(),
        unread_count: 0,
        last_message: 'Started conversation',
      };

      setContacts((prev) => {
        const filtered = prev.filter((c) => c.id !== user.id);
        const updated = [newContact, ...filtered];
        LocalStoreService.saveContacts(updated);
        return updated;
      });

      await handleSelectContact(newContact);
      loadContacts(false);
    } catch (err) {
      console.error('Failed to add contact', err);
    }
  };

  const handleOpenSecurity = async () => {
    setShowSecurityDrawer(true);
    if (currentUser && activeContact && !isVaultLocked) {
      const fresh = await CryptoEngineService.getSessionSecurityInfo(
        currentUser.username,
        activeContact.id
      );
      setSecurityInfo(fresh);
    }
  };

  // 9. Logout
  const handleLogout = async () => {
    if (currentUser) {
      try {
        await CryptoEngineService.lockVault(currentUser.username);
      } catch (e) {
        console.warn('Error locking vault on logout:', e);
      }
    }
    wsClient.disconnect();
    localStorage.removeItem('signal_jwt_token');
    await LocalStoreService.clearForUser();
    setCurrentUser(null);
    setIsVaultLocked(false);
    setSecurityInfo(null);
    setActiveContact(null);
    setContacts([]);
    setMessages([]);
  };

  const isContactVerified = activeContact ? !!verifiedContacts[activeContact.id] : false;

  const toggleVerifyContact = () => {
    if (!activeContact) return;
    setVerifiedContacts((prev) => ({
      ...prev,
      [activeContact.id]: !prev[activeContact.id],
    }));
  };

  return (
    <div className="flex flex-col h-screen w-screen overflow-hidden bg-slate-950 font-sans">
      <Navbar
        user={currentUser}
        onLogout={handleLogout}
        onOpenSecurity={handleOpenSecurity}
        engineOnline={engineOnline}
      />

      {!currentUser ? (
        <AuthModal
          onSuccess={(user) => {
            setIsVaultLocked(false);
            setCurrentUser(user);
            const token = localStorage.getItem('signal_jwt_token');
            if (token) wsClient.connect(token);
          }}
        />
      ) : (
        <div className="flex-1 flex overflow-hidden">
          <div className={`${activeContact ? 'hidden md:flex' : 'flex'} w-full md:w-96 flex-col shrink-0 h-full`}>
            <Sidebar
              currentUser={currentUser}
              contacts={contacts}
              activeContact={activeContact}
              onSelectContact={handleSelectContact}
              onAddContact={handleAddContact}
              searchResults={searchResults}
              onSearch={handleSearch}
              isSearching={isSearching}
              searchError={searchError}
              onOpenSecurity={handleOpenSecurity}
              onLogout={handleLogout}
            />
          </div>

          {activeContact ? (
            <div className="flex-1 flex flex-col min-w-0 h-full">
              <ChatArea
                currentUser={currentUser}
                contact={activeContact}
                messages={messages}
                onSendMessage={handleSendMessage}
                onOpenSecurity={handleOpenSecurity}
                onBack={() => setActiveContact(null)}
                isSending={isSending}
                engineOnline={engineOnline}
                safetyNumber={securityInfo?.safety_number}
              />
            </div>
          ) : (
            <div className="hidden md:flex flex-1 flex-col items-center justify-center p-8 text-center bg-slate-950">
              <div className="w-16 h-16 rounded-3xl bg-slate-900 border border-slate-800 flex items-center justify-center text-signal-500 shadow-xl mb-4">
                <ShieldCheck className="w-9 h-9" />
              </div>
              <h2 className="text-xl font-bold text-white mb-2">Signal Quantum-Secure Chat</h2>
              <p className="max-w-md text-xs text-slate-400 leading-relaxed mb-6">
                Welcome! Start a new conversation by finding someone.
              </p>
              <div className="flex items-center space-x-2 text-xs text-slate-500 font-mono">
                <span className={`w-2 h-2 rounded-full ${engineOnline ? 'bg-emerald-400 animate-pulse' : 'bg-amber-400'}`} />
                <span>
                  {engineOnline
                    ? 'End-to-End Encrypted • Post-Quantum Triple Ratchet'
                    : 'Local C Crypto Engine (port 5005) offline — start start-daemon.bat'}
                </span>
              </div>
            </div>
          )}
        </div>
      )}

      {currentUser && isVaultLocked && (
        <VaultUnlockModal
          user={currentUser}
          onUnlocked={async () => {
            setIsVaultLocked(false);
            if (activeContact) {
              await handleSelectContact(activeContact);
            }
          }}
          onLogout={handleLogout}
        />
      )}

      {showSecurityDrawer && (
        <SecurityDrawer
          contact={activeContact}
          securityInfo={securityInfo}
          isVaultLocked={isVaultLocked}
          onClose={() => setShowSecurityDrawer(false)}
          isVerified={isContactVerified}
          onToggleVerify={toggleVerifyContact}
        />
      )}
    </div>
  );
};

export default App;

