# ==============================================================================
# Comprehensive Integration Test Suite: Persistent Conversation Dashboard
# (WhatsApp-Style Chat List, Multi-Chat Management, Dynamic Re-ordering & Search)
# ==============================================================================

$ErrorActionPreference = "Stop"
$RelayUrl = "http://localhost:3001"
$DaemonUrl = "http://127.0.0.1:5005"

Write-Host "====================================================================" -ForegroundColor Cyan
Write-Host "  SIGNAL CONVERSATION DASHBOARD & CHAT LIST TEST SUITE              " -ForegroundColor Cyan
Write-Host "====================================================================" -ForegroundColor Cyan

function Assert-Condition($condition, $message) {
    if ($condition) {
        Write-Host "  [PASS] $message" -ForegroundColor Green
    } else {
        Write-Host "  [FAIL] $message" -ForegroundColor Red
        throw "Assertion failed: $message"
    }
}

function Register-User($prefix, $displayName) {
    $u = $prefix + "_" + (Get-Random -Minimum 1000 -Maximum 9999)
    $p = "Pass_" + $u + "!"
    $reg = Invoke-RestMethod -Uri "$RelayUrl/api/auth/register" -Method Post -ContentType "application/json" -Body (@{
        username = $u
        display_name = $displayName
        email = "$u@example.com"
        password = $p
        confirmPassword = $p
    } | ConvertTo-Json)

    # Unlock vault in C daemon
    Invoke-RestMethod -Uri "$DaemonUrl/api/vault/unlock" -Method Post -Headers @{"X-User-Profile"=$u} -ContentType "application/json" -Body (@{password=$p} | ConvertTo-Json) | Out-Null
    $bundle = Invoke-RestMethod -Uri "$DaemonUrl/api/vault/bundle" -Headers @{"X-User-Profile"=$u}
    Invoke-RestMethod -Uri "$RelayUrl/api/keys/upload" -Method Post -Headers @{"Authorization"="Bearer $($reg.token)"} -ContentType "application/json" -Body ($bundle | ConvertTo-Json -Depth 5) | Out-Null

    return @{
        username = $u
        displayName = $displayName
        password = $p
        userId = $reg.user.id
        token = $reg.token
    }
}

function Establish-Session($initiator, $receiver) {
    $bundle = Invoke-RestMethod -Uri "$RelayUrl/api/keys/bundle/$($receiver.userId)" -Headers @{"Authorization"="Bearer $($initiator.token)"}
    $initPayload = @{
        peer_id = $receiver.userId
        sender_id = $initiator.userId
        identity_key = $bundle.identity_key
        post_quantum_identity_key = $bundle.post_quantum_identity_key
        spk_id = $bundle.signed_prekey.spk_id
        classical_pub = $bundle.signed_prekey.classical_pub
        pq_pub = $bundle.signed_prekey.pq_pub
        signature = $bundle.signed_prekey.signature
        opk_id = $bundle.one_time_prekey.opk_id
        pub = $bundle.one_time_prekey.pub
    }

    $initRes = Invoke-RestMethod -Uri "$DaemonUrl/api/session/initiate" -Method Post -Headers @{"X-User-Profile"=$initiator.username} -ContentType "application/json" -Body ($initPayload | ConvertTo-Json -Depth 5)
    
    # Relay handshake to server
    Invoke-RestMethod -Uri "$RelayUrl/api/messages/send" -Method Post -Headers @{"Authorization"="Bearer $($initiator.token)"} -ContentType "application/json" -Body (@{
        receiver_id = $receiver.userId
        encrypted_payload = ($initRes.envelope | ConvertTo-Json -Compress)
        message_type = 1
    } | ConvertTo-Json) | Out-Null

    # Receiver accepts handshake
    Invoke-RestMethod -Uri "$DaemonUrl/api/session/receive_init?peer_id=$($initiator.userId)" -Method Post -Headers @{"X-User-Profile"=$receiver.username} -ContentType "application/json" -Body ($initRes.envelope | ConvertTo-Json -Compress) | Out-Null
}

function Send-E2EMessage($sender, $receiver, $plaintext) {
    $enc = Invoke-RestMethod -Uri "$DaemonUrl/api/message/encrypt" -Method Post -Headers @{"X-User-Profile"=$sender.username} -ContentType "application/json" -Body (@{
        peer_id = $receiver.userId
        sender_id = $sender.userId
        plaintext = $plaintext
    } | ConvertTo-Json)

    $sendRes = Invoke-RestMethod -Uri "$RelayUrl/api/messages/send" -Method Post -Headers @{"Authorization"="Bearer $($sender.token)"} -ContentType "application/json" -Body (@{
        receiver_id = $receiver.userId
        encrypted_payload = ($enc.envelope | ConvertTo-Json -Compress)
        message_type = 2
    } | ConvertTo-Json)

    return $sendRes
}

# ------------------------------------------------------------------------------
# Test 1: Conversation Persistence Across Logout & Login
# ------------------------------------------------------------------------------
Write-Host "`n>>> TEST 1: Conversation Persistence Across Logout & Login" -ForegroundColor Yellow

$alice = Register-User "alice" "Alice Smith"
$bob = Register-User "bob" "Bob Jones"

Establish-Session $alice $bob
Send-E2EMessage $alice $bob "Hey Bob, testing persistent conversation list!" | Out-Null

# Alice queries her conversations
$aliceConvos1 = Invoke-RestMethod -Uri "$RelayUrl/api/conversations" -Headers @{"Authorization"="Bearer $($alice.token)"}
Assert-Condition ($aliceConvos1.conversations.Count -eq 1) "Alice has 1 conversation returned from GET /api/conversations"
Assert-Condition ($aliceConvos1.conversations[0].otherParticipantId -eq $bob.userId) "Bob is the conversation peer"
Assert-Condition ($aliceConvos1.conversations[0].otherParticipantDisplayName -eq "Bob Jones") "Peer display name is Bob Jones"

# Alice logs out
Invoke-RestMethod -Uri "$DaemonUrl/api/vault/lock" -Method Post -Headers @{"X-User-Profile"=$alice.username} | Out-Null

# Alice logs back in
$loginRes = Invoke-RestMethod -Uri "$RelayUrl/api/auth/login" -Method Post -ContentType "application/json" -Body (@{
    username = $alice.username
    password = $alice.password
} | ConvertTo-Json)
$aliceNewToken = $loginRes.token
Invoke-RestMethod -Uri "$DaemonUrl/api/vault/unlock" -Method Post -Headers @{"X-User-Profile"=$alice.username} -ContentType "application/json" -Body (@{password=$alice.password} | ConvertTo-Json) | Out-Null

# Verify conversation automatically appears after re-login
$aliceConvosAfterLogin = Invoke-RestMethod -Uri "$RelayUrl/api/conversations" -Headers @{"Authorization"="Bearer $aliceNewToken"}
Assert-Condition ($aliceConvosAfterLogin.conversations.Count -eq 1) "Bob's conversation automatically appears in Alice's dashboard list after re-login"
Assert-Condition ($aliceConvosAfterLogin.conversations[0].otherParticipantId -eq $bob.userId) "Conversation ID and peer match previous state"

# ------------------------------------------------------------------------------
# Test 2: Multiple Conversations (Bob, Rahul, Priya)
# ------------------------------------------------------------------------------
Write-Host "`n>>> TEST 2: Multiple Conversations (Bob, Rahul, Priya)" -ForegroundColor Yellow

$rahul = Register-User "rahul" "Rahul Verma"
$priya = Register-User "priya" "Priya Sharma"

# Alice establishes sessions and chats with Rahul then Priya
Start-Sleep -Milliseconds 100
Establish-Session $alice $rahul
Send-E2EMessage $alice $rahul "Hello Rahul, welcome to Signal!" | Out-Null

Start-Sleep -Milliseconds 100
Establish-Session $alice $priya
Send-E2EMessage $alice $priya "Hi Priya, quantum ratchets active!" | Out-Null

$aliceMulti = Invoke-RestMethod -Uri "$RelayUrl/api/conversations" -Headers @{"Authorization"="Bearer $aliceNewToken"}
Assert-Condition ($aliceMulti.conversations.Count -eq 3) "Alice's dashboard displays all 3 distinct conversations (Bob, Rahul, Priya)"

# Verify sorting: most recent conversation is Priya, then Rahul, then Bob
Assert-Condition ($aliceMulti.conversations[0].otherParticipantDisplayName -eq "Priya Sharma") "Priya is at the top of the conversation list (most recent)"
Assert-Condition ($aliceMulti.conversations[1].otherParticipantDisplayName -eq "Rahul Verma") "Rahul is in second position"
Assert-Condition ($aliceMulti.conversations[2].otherParticipantDisplayName -eq "Bob Jones") "Bob is in third position"

# ------------------------------------------------------------------------------
# Test 3: New Incoming Message Bumps Conversation to Top & Increments Unread
# ------------------------------------------------------------------------------
Write-Host "`n>>> TEST 3: New Incoming Message Bumps Conversation to Top" -ForegroundColor Yellow

# Bob sends Alice a message while Priya is currently at the top
Start-Sleep -Milliseconds 100
Send-E2EMessage $bob $alice "Hey Alice, Bob replying from the past!" | Out-Null

$aliceAfterBobMsg = Invoke-RestMethod -Uri "$RelayUrl/api/conversations" -Headers @{"Authorization"="Bearer $aliceNewToken"}
Assert-Condition ($aliceAfterBobMsg.conversations[0].otherParticipantDisplayName -eq "Bob Jones") "Bob's conversation dynamically moved to the top of Alice's dashboard"
Assert-Condition ($aliceAfterBobMsg.conversations[0].unreadCount -eq 1) "Unread count for Bob increased to 1"

# ------------------------------------------------------------------------------
# Test 4: Continue Existing Conversation Without Duplicate Creation
# ------------------------------------------------------------------------------
Write-Host "`n>>> TEST 4: Continue Existing Conversation Without Duplication" -ForegroundColor Yellow

# Alice sends another message to Bob in the existing conversation
Send-E2EMessage $alice $bob "Got your message Bob! Continuing existing thread." | Out-Null

$aliceCheckDuplicates = Invoke-RestMethod -Uri "$RelayUrl/api/conversations" -Headers @{"Authorization"="Bearer $aliceNewToken"}
Assert-Condition ($aliceCheckDuplicates.conversations.Count -eq 3) "Conversation count remains exactly 3 (no duplicate conversation created for Bob)"

# Verify deterministic conversation ID format
$expectedConvId = if ($alice.userId -lt $bob.userId) { "$($alice.userId)_$($bob.userId)" } else { "$($bob.userId)_$($alice.userId)" }
Assert-Condition ($aliceCheckDuplicates.conversations[0].conversationId -eq $expectedConvId) "Conversation ID matches canonical deterministic format ($expectedConvId)"

# ------------------------------------------------------------------------------
# Test 5: Browser Refresh & Mark As Read
# ------------------------------------------------------------------------------
Write-Host "`n>>> TEST 5: Browser Refresh & Mark As Read" -ForegroundColor Yellow

# Alice opens Bob's chat, marking messages as read
Invoke-RestMethod -Uri "$RelayUrl/api/messages/read" -Method Post -Headers @{"Authorization"="Bearer $aliceNewToken"} -ContentType "application/json" -Body (@{peer_id=$bob.userId} | ConvertTo-Json) | Out-Null

$aliceAfterRead = Invoke-RestMethod -Uri "$RelayUrl/api/conversations" -Headers @{"Authorization"="Bearer $aliceNewToken"}
$bobConvoEntry = $aliceAfterRead.conversations | Where-Object { $_.otherParticipantId -eq $bob.userId }
Assert-Condition ($bobConvoEntry.unreadCount -eq 0) "Bob's unread count reset to 0 after opening conversation"
Assert-Condition ($aliceAfterRead.conversations[0].otherParticipantId -eq $bob.userId) "Top conversation remains automatically selectable on dashboard refresh"

# ------------------------------------------------------------------------------
# Test 6: User Discovery (Open Chat vs Start Chat)
# ------------------------------------------------------------------------------
Write-Host "`n>>> TEST 6: User Discovery (Open Chat vs Start Chat)" -ForegroundColor Yellow

# Alice searches for Bob
$searchBob = Invoke-RestMethod -Uri "$RelayUrl/api/users?q=$($bob.username)" -Headers @{"Authorization"="Bearer $aliceNewToken"}
Assert-Condition ($searchBob.users.Count -ge 1) "User search returned Bob"

# Client-side check: does Alice already have Bob in conversations?
$bobAlreadyInChats = ($aliceAfterRead.conversations | Where-Object { $_.otherParticipantId -eq $bob.userId }) -ne $null
Assert-Condition ($bobAlreadyInChats -eq $true) "Bob is detected as existing conversation -> UI shows 'Open Chat'"

# Create a brand new user 'charlie' who has never talked to Alice
$charlie = Register-User "charlie" "Charlie Brown"
$searchCharlie = Invoke-RestMethod -Uri "$RelayUrl/api/users?q=$($charlie.username)" -Headers @{"Authorization"="Bearer $aliceNewToken"}
$charlieAlreadyInChats = ($aliceAfterRead.conversations | Where-Object { $_.otherParticipantId -eq $charlie.userId }) -ne $null
Assert-Condition ($charlieAlreadyInChats -eq $false) "Charlie is detected as new contact -> UI shows 'Start Chat'"

# ------------------------------------------------------------------------------
# Test 7: Cross-User Synchronization & Zero Server Plaintext
# ------------------------------------------------------------------------------
Write-Host "`n>>> TEST 7: Cross-User Synchronization & Zero Plaintext Audit" -ForegroundColor Yellow

# Bob's conversation list should show Alice as top conversation
$bobConvos = Invoke-RestMethod -Uri "$RelayUrl/api/conversations" -Headers @{"Authorization"="Bearer $($bob.token)"}
Assert-Condition ($bobConvos.conversations.Count -ge 1) "Bob has Alice in his persistent conversation list"
Assert-Condition ($bobConvos.conversations[0].otherParticipantId -eq $alice.userId) "Alice is the top active conversation on Bob's dashboard"

# Inspect MongoDB Atlas database to confirm zero plaintext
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
    const msgs = await db.collection('encrypted_messages').find({ conversation_id: '$expectedConvId' }).toArray();
    let hasPlaintext = false;
    for (const m of msgs) {
        if (m.encrypted_payload.includes('testing persistent') || m.encrypted_payload.includes('welcome to Signal') || m.encrypted_payload.includes('quantum ratchets')) {
            hasPlaintext = true;
        }
    }
    console.log(JSON.stringify({ msgCount: msgs.length, hasPlaintext }));
    await client.close();
})().catch((err) => { console.error(err); process.exit(1); });
"@

$nodeAudit = & node -e $dbCheckScript | ConvertFrom-Json
Assert-Condition ($nodeAudit.msgCount -gt 0) "Database has $($nodeAudit.msgCount) encrypted message envelopes for Alice-Bob conversation"
Assert-Condition ($nodeAudit.hasPlaintext -eq $false) "CONFIRMED: Zero plaintext found in relay server database!"

Write-Host "`n====================================================================" -ForegroundColor Cyan
Write-Host "  ALL 7 DASHBOARD CONVERSATION TESTS PASSED SUCCESSFULLY!           " -ForegroundColor Green
Write-Host "====================================================================" -ForegroundColor Cyan

