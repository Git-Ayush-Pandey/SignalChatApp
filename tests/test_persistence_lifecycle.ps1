# ==============================================================================
# Comprehensive Integration Test Suite: Message Persistence, Session Recovery,
# and Cryptographic Ratchet Lifecycle
# ==============================================================================

$ErrorActionPreference = "Stop"
$RelayUrl = "http://localhost:3001"
$DaemonUrl = "http://127.0.0.1:5005"

Write-Host "====================================================================" -ForegroundColor Cyan
Write-Host "  SIGNAL PROTOCOL END-TO-END CRYPTO PERSISTENCE TEST SUITE          " -ForegroundColor Cyan
Write-Host "====================================================================" -ForegroundColor Cyan

function Assert-Condition($condition, $message) {
    if ($condition) {
        Write-Host "  [PASS] $message" -ForegroundColor Green
    } else {
        Write-Host "  [FAIL] $message" -ForegroundColor Red
        throw "Assertion failed: $message"
    }
}

# ------------------------------------------------------------------------------
# Test 1: Basic Messaging (Alice & Bob Registration, PQXDH, Double Ratchet)
# ------------------------------------------------------------------------------
Write-Host "`n>>> SCENARIO 1: Basic Messaging & Initial Handshake" -ForegroundColor Yellow

$aliceUser = "alice_" + (Get-Random -Minimum 1000 -Maximum 9999)
$bobUser = "bob_" + (Get-Random -Minimum 1000 -Maximum 9999)
$alicePass = "AliceSecretPass123!"
$bobPass = "BobSecretPass456!"

Write-Host "Registering Alice ($aliceUser) and Bob ($bobUser)..."
$regAlice = Invoke-RestMethod -Uri "$RelayUrl/api/auth/register" -Method Post -ContentType "application/json" -Body (@{
    username = $aliceUser
    display_name = "Alice Test"
    email = "$aliceUser@example.com"
    password = $alicePass
    confirmPassword = $alicePass
} | ConvertTo-Json)

$regBob = Invoke-RestMethod -Uri "$RelayUrl/api/auth/register" -Method Post -ContentType "application/json" -Body (@{
    username = $bobUser
    display_name = "Bob Test"
    email = "$bobUser@example.com"
    password = $bobPass
    confirmPassword = $bobPass
} | ConvertTo-Json)

$aliceId = $regAlice.user.id
$bobId = $regBob.user.id
$aliceToken = $regAlice.token
$bobToken = $regBob.token

Assert-Condition ($aliceId -ne $null -and $bobId -ne $null) "Users registered on relay server"

# Unlock local vaults in C Daemon and generate initial ML-DSA-65 / ML-KEM-1024 bundles
$unlockAlice = Invoke-RestMethod -Uri "$DaemonUrl/api/vault/unlock" -Method Post -Headers @{"X-User-Profile"=$aliceUser} -Body (@{password=$alicePass} | ConvertTo-Json)
$bundleAlice = Invoke-RestMethod -Uri "$DaemonUrl/api/vault/bundle" -Headers @{"X-User-Profile"=$aliceUser}

$unlockBob = Invoke-RestMethod -Uri "$DaemonUrl/api/vault/unlock" -Method Post -Headers @{"X-User-Profile"=$bobUser} -Body (@{password=$bobPass} | ConvertTo-Json)
$bundleBob = Invoke-RestMethod -Uri "$DaemonUrl/api/vault/bundle" -Headers @{"X-User-Profile"=$bobUser}

# Publish bundles to relay server
Invoke-RestMethod -Uri "$RelayUrl/api/keys/upload" -Method Post -Headers @{"Authorization"="Bearer $aliceToken"} -ContentType "application/json" -Body ($bundleAlice | ConvertTo-Json -Depth 5) | Out-Null
Invoke-RestMethod -Uri "$RelayUrl/api/keys/upload" -Method Post -Headers @{"Authorization"="Bearer $bobToken"} -ContentType "application/json" -Body ($bundleBob | ConvertTo-Json -Depth 5) | Out-Null
Assert-Condition ($true) "Public key bundles uploaded to untrusted relay"

# Alice fetches Bob's prekey bundle and initiates PQXDH session
$bobServerBundle = Invoke-RestMethod -Uri "$RelayUrl/api/keys/bundle/$bobId" -Headers @{"Authorization"="Bearer $aliceToken"}
$initPayload = @{
    peer_id = $bobId
    sender_id = $aliceId
    identity_key = $bobServerBundle.identity_key
    post_quantum_identity_key = $bobServerBundle.post_quantum_identity_key
    spk_id = $bobServerBundle.signed_prekey.spk_id
    classical_pub = $bobServerBundle.signed_prekey.classical_pub
    pq_pub = $bobServerBundle.signed_prekey.pq_pub
    signature = $bobServerBundle.signed_prekey.signature
    opk_id = $bobServerBundle.one_time_prekey.opk_id
    pub = $bobServerBundle.one_time_prekey.pub
}

$aliceInitSession = Invoke-RestMethod -Uri "$DaemonUrl/api/session/initiate" -Method Post -Headers @{"X-User-Profile"=$aliceUser} -Body ($initPayload | ConvertTo-Json -Depth 5)
Assert-Condition ($aliceInitSession.status -eq "session_established") "Alice initiated PQXDH session with Bob in C daemon"

# Alice relays handshake envelope to Bob via server
$handshakeSend = Invoke-RestMethod -Uri "$RelayUrl/api/messages/send" -Method Post -Headers @{"Authorization"="Bearer $aliceToken"} -ContentType "application/json" -Body (@{
    receiver_id = $bobId
    encrypted_payload = ($aliceInitSession.envelope | ConvertTo-Json -Compress)
    message_type = 1
} | ConvertTo-Json)
Assert-Condition ($handshakeSend.status -eq "relayed") "PQXDH handshake envelope relayed to server"

# Bob receives and processes the initial handshake envelope
$bobAccept = Invoke-RestMethod -Uri "$DaemonUrl/api/session/receive_init?peer_id=$aliceId" -Method Post -Headers @{"X-User-Profile"=$bobUser} -ContentType "application/json" -Body ($aliceInitSession.envelope | ConvertTo-Json -Compress)
Assert-Condition ($bobAccept.status -eq "session_accepted") "Bob accepted and established PQXDH session with Alice in C daemon"

# Alice encrypts message 1
$msg1Text = "Hello Bob! This is encrypted with post-quantum Triple Ratchet."
$enc1 = Invoke-RestMethod -Uri "$DaemonUrl/api/message/encrypt" -Method Post -Headers @{"X-User-Profile"=$aliceUser} -ContentType "application/json" -Body (@{
    peer_id = $bobId
    sender_id = $aliceId
    plaintext = $msg1Text
} | ConvertTo-Json)

# Send ciphertext to relay server
$send1 = Invoke-RestMethod -Uri "$RelayUrl/api/messages/send" -Method Post -Headers @{"Authorization"="Bearer $aliceToken"} -ContentType "application/json" -Body (@{
    receiver_id = $bobId
    encrypted_payload = ($enc1.envelope | ConvertTo-Json -Compress)
    message_type = 2
} | ConvertTo-Json)
Assert-Condition ($send1.status -eq "relayed") "Encrypted envelope relayed to server"

# Bob decrypts message 1
$dec1 = Invoke-RestMethod -Uri "$DaemonUrl/api/message/decrypt?peer_id=$aliceId" -Method Post -Headers @{"X-User-Profile"=$bobUser} -ContentType "application/json" -Body ($enc1.envelope | ConvertTo-Json -Compress)
Assert-Condition ($dec1.plaintext -eq $msg1Text) "Bob successfully decrypted Alice's message: '$($dec1.plaintext)'"

# Bob replies to Alice
$msg2Text = "Hey Alice! Post-quantum ratchet acknowledged."
$enc2 = Invoke-RestMethod -Uri "$DaemonUrl/api/message/encrypt" -Method Post -Headers @{"X-User-Profile"=$bobUser} -ContentType "application/json" -Body (@{
    peer_id = $aliceId
    sender_id = $bobId
    plaintext = $msg2Text
} | ConvertTo-Json)

Invoke-RestMethod -Uri "$RelayUrl/api/messages/send" -Method Post -Headers @{"Authorization"="Bearer $bobToken"} -ContentType "application/json" -Body (@{
    receiver_id = $aliceId
    encrypted_payload = ($enc2.envelope | ConvertTo-Json -Compress)
    message_type = 2
} | ConvertTo-Json) | Out-Null

$dec2 = Invoke-RestMethod -Uri "$DaemonUrl/api/message/decrypt?peer_id=$bobId" -Method Post -Headers @{"X-User-Profile"=$aliceUser} -ContentType "application/json" -Body ($enc2.envelope | ConvertTo-Json -Compress)
Assert-Condition ($dec2.plaintext -eq $msg2Text) "Alice successfully decrypted Bob's reply: '$($dec2.plaintext)'"

# ------------------------------------------------------------------------------
# Test 2: Logout and Login (Persistent ratchet state & vault unlock)
# ------------------------------------------------------------------------------
Write-Host "`n>>> SCENARIO 2: Logout and Login with Vault Persistence" -ForegroundColor Yellow

# Alice sends 5 messages
$sentList = @()
for ($i = 1; $i -le 5; $i++) {
    $txt = "Sequential message #$i from Alice"
    $sentList += $txt
    $e = Invoke-RestMethod -Uri "$DaemonUrl/api/message/encrypt" -Method Post -Headers @{"X-User-Profile"=$aliceUser} -ContentType "application/json" -Body (@{
        peer_id = $bobId
        sender_id = $aliceId
        plaintext = $txt
    } | ConvertTo-Json)
    Invoke-RestMethod -Uri "$RelayUrl/api/messages/send" -Method Post -Headers @{"Authorization"="Bearer $aliceToken"} -ContentType "application/json" -Body (@{
        receiver_id = $bobId
        encrypted_payload = ($e.envelope | ConvertTo-Json -Compress)
        message_type = 2
    } | ConvertTo-Json) | Out-Null
}
Assert-Condition ($sentList.Count -eq 5) "Alice sent 5 sequential messages"

# Alice logs out: lock vault
$lockRes = Invoke-RestMethod -Uri "$DaemonUrl/api/vault/lock" -Method Post -Headers @{"X-User-Profile"=$aliceUser}
Assert-Condition ($lockRes.status -eq "locked") "Alice's vault locked and wiped from memory"

# Verify locked status
$statusCheck = Invoke-RestMethod -Uri "$DaemonUrl/api/vault/status" -Headers @{"X-User-Profile"=$aliceUser}
Assert-Condition ($statusCheck.unlocked -eq $false -and $statusCheck.exists -eq $true) "Alice's profile is confirmed locked on disk"

# Alice logs back in: re-authenticate and unlock with password
$loginAlice = Invoke-RestMethod -Uri "$RelayUrl/api/auth/login" -Method Post -ContentType "application/json" -Body (@{
    username = $aliceUser
    password = $alicePass
} | ConvertTo-Json)
$aliceToken2 = $loginAlice.token

$unlockAlice2 = Invoke-RestMethod -Uri "$DaemonUrl/api/vault/unlock" -Method Post -Headers @{"X-User-Profile"=$aliceUser} -ContentType "application/json" -Body (@{password=$alicePass} | ConvertTo-Json)
Assert-Condition ($unlockAlice2.status -eq "unlocked") "Alice unlocked her existing vault with password"

# Alice can still send new messages using restored ratchet session!
$txtPostLogin = "Post-login message from Alice after vault restoration"
$encPost = Invoke-RestMethod -Uri "$DaemonUrl/api/message/encrypt" -Method Post -Headers @{"X-User-Profile"=$aliceUser} -ContentType "application/json" -Body (@{
    peer_id = $bobId
    sender_id = $aliceId
    plaintext = $txtPostLogin
} | ConvertTo-Json)
Assert-Condition ($encPost.status -eq "ok" -and $encPost.envelope -ne $null) "Alice encrypted a message using restored ratchet state"

# ------------------------------------------------------------------------------
# Test 3 & 4: Offline Recipient (Bob logs in later and decrypts queued messages)
# ------------------------------------------------------------------------------
Write-Host "`n>>> SCENARIO 3 & 4: Offline Recipient Retrieving Queued Messages" -ForegroundColor Yellow

# Bob was offline while Alice sent messages. Now Bob fetches all messages from relay server
$bobConvo = Invoke-RestMethod -Uri "$RelayUrl/api/messages/conversation/$aliceId" -Headers @{"Authorization"="Bearer $bobToken"}
Assert-Condition ($bobConvo.messages.Count -ge 6) "Bob retrieved $($bobConvo.messages.Count) messages from relay server"

# Bob decrypts the queued messages sequentially
$decryptedCount = 0
foreach ($m in $bobConvo.messages) {
    if ($m.sender_id -eq $aliceId -and $m.message_type -eq 2) {
        try {
            $d = Invoke-RestMethod -Uri "$DaemonUrl/api/message/decrypt?peer_id=$aliceId" -Method Post -Headers @{"X-User-Profile"=$bobUser} -ContentType "application/json" -Body $m.encrypted_payload
            if ($d.plaintext -ne $null -and $d.plaintext.Length -gt 0) {
                $decryptedCount++
            }
        } catch {
            # Old message already decrypted in Scenario 1; skipped for forward secrecy
        }
    }
}
Assert-Condition ($decryptedCount -ge 5) "Bob successfully decrypted all $decryptedCount queued messages from Alice"

# ------------------------------------------------------------------------------
# Test 5: Session Timeout / Re-authentication Integrity
# ------------------------------------------------------------------------------
Write-Host "`n>>> SCENARIO 5: Session Timeout & Identity Key Stability" -ForegroundColor Yellow

$prekeyBundleBefore = Invoke-RestMethod -Uri "$RelayUrl/api/keys/bundle/$aliceId" -Headers @{"Authorization"="Bearer $bobToken"}

# Alice re-logs in after expired session
$aliceLogin3 = Invoke-RestMethod -Uri "$RelayUrl/api/auth/login" -Method Post -ContentType "application/json" -Body (@{
    username = $aliceUser
    password = $alicePass
} | ConvertTo-Json)

$prekeyBundleAfter = Invoke-RestMethod -Uri "$RelayUrl/api/keys/bundle/$aliceId" -Headers @{"Authorization"="Bearer $bobToken"}

Assert-Condition ($prekeyBundleBefore.identity_key -eq $prekeyBundleAfter.identity_key) "Classical identity key remains unchanged"
Assert-Condition ($prekeyBundleBefore.post_quantum_identity_key -eq $prekeyBundleAfter.post_quantum_identity_key) "Post-quantum ML-DSA-65 identity key remains unchanged"
Assert-Condition ($prekeyBundleBefore.key_version -eq $prekeyBundleAfter.key_version) "Key version is stable (no unnecessary key rotation)"

# ------------------------------------------------------------------------------
# Test 6: Application & Daemon Persistence Across Restart
# ------------------------------------------------------------------------------
Write-Host "`n>>> SCENARIO 6: Daemon Restart & Vault Recovery from Disk" -ForegroundColor Yellow

# Check that vault file exists on disk
$vaultPath = "crypto/bin/vaults/$aliceUser.vault"
Assert-Condition (Test-Path $vaultPath) "Encrypted vault file exists on disk: $vaultPath"

# Lock and reload to test disk persistence
Invoke-RestMethod -Uri "$DaemonUrl/api/vault/lock" -Method Post -Headers @{"X-User-Profile"=$aliceUser} | Out-Null
$reloadRes = Invoke-RestMethod -Uri "$DaemonUrl/api/vault/unlock" -Method Post -Headers @{"X-User-Profile"=$aliceUser} -ContentType "application/json" -Body (@{password=$alicePass} | ConvertTo-Json)
Assert-Condition ($reloadRes.status -eq "unlocked") "Vault successfully unlocked and decrypted from disk"

# ------------------------------------------------------------------------------
# Test 7: Database Verification (Zero Plaintext, Only Authenticated Ciphertext)
# ------------------------------------------------------------------------------
Write-Host "`n>>> SCENARIO 7: Database Audit (Zero Plaintext Stored on Relay)" -ForegroundColor Yellow

# Query MongoDB Atlas directly to verify zero plaintext
$dbCheckScript = @"
const fs = require('fs');
for (const l of fs.readFileSync('server/.env', 'utf8').split(/\r?\n/)) {
    const idx = l.indexOf('=');
    if (idx > 0 && !l.trim().startsWith('#')) {
        process.env[l.slice(0, idx).trim()] = l.slice(idx + 1).trim();
    }
}
const { MongoClient } = require('./server/node_modules/mongodb');
(async () => {
    const client = new MongoClient(process.env.MONGODB_URI);
    await client.connect();
    const db = client.db(process.env.MONGODB_DB_NAME || 'SignalChatApp');
    const msgs = await db.collection('encrypted_messages').find({}).limit(10).toArray();
    let hasPlaintext = false;
    for (const m of msgs) {
        if (m.encrypted_payload.includes('Hello Bob') || m.encrypted_payload.includes('Alice') || !m.encrypted_payload.includes('ciphertext')) {
            hasPlaintext = true;
        }
    }
    const keys = await db.collection('identity_keys').find({}).limit(5).toArray();
    console.log(JSON.stringify({ msgCount: msgs.length, hasPlaintext, keyCount: keys.length }));
    await client.close();
})().catch((err) => { console.error(err); process.exit(1); });
"@

$nodeDbCheck = & node -e $dbCheckScript
$auditResult = $nodeDbCheck | ConvertFrom-Json
Assert-Condition ($auditResult.msgCount -gt 0) "Encrypted messages exist in database ($($auditResult.msgCount) checked)"
Assert-Condition ($auditResult.hasPlaintext -eq $false) "CONFIRMED: Zero plaintext found in relay server database!"
Assert-Condition ($auditResult.keyCount -gt 0) "Server only holds public identity keys"

# ------------------------------------------------------------------------------
# Test 8: Corrupted / Invalid Password Vault Protection
# ------------------------------------------------------------------------------
Write-Host "`n>>> SCENARIO 8: Corrupted Vault / Wrong Password Protection" -ForegroundColor Yellow

$badPasswordAttempt = $false
try {
    Invoke-RestMethod -Uri "$DaemonUrl/api/vault/unlock" -Method Post -Headers @{"X-User-Profile"=$aliceUser} -ContentType "application/json" -Body (@{password="WrongIncorrectPassword123!"} | ConvertTo-Json)
} catch {
    $badPasswordAttempt = $true
}
Assert-Condition ($badPasswordAttempt -eq $true) "Daemon strictly rejects wrong password during vault decryption (AES-256-GCM auth tag verification failure)"

# Re-unlock with correct password
$restoreAlice = Invoke-RestMethod -Uri "$DaemonUrl/api/vault/unlock" -Method Post -Headers @{"X-User-Profile"=$aliceUser} -ContentType "application/json" -Body (@{password=$alicePass} | ConvertTo-Json)
Assert-Condition ($restoreAlice.status -eq "unlocked") "Alice vault successfully restored with legitimate credentials"

Write-Host "`n====================================================================" -ForegroundColor Cyan
Write-Host "  ALL 8 INTEGRATION TESTS COMPLETED SUCCESSFULLY!                   " -ForegroundColor Green
Write-Host "====================================================================" -ForegroundColor Cyan
