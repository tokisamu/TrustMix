package github.leavesczy.wifip2p.aware

import android.R
import android.net.wifi.aware.PeerHandle
import android.os.Build
import android.util.Log
import androidx.annotation.RequiresApi
import github.leavesczy.wifip2p.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import java.math.BigInteger
import java.security.SecureRandom
import kotlin.random.Random

class MeshCryptoProtocol(
    private val wifiAwareHelper: WifiAwareHelper,
    private val directCommHandler: DirectCommunicationHandler,
    private val scope: CoroutineScope
) {
    companion object {
        private const val TAG = "MeshCryptoProtocol"
    }
    
    private val _protocolEvents = MutableSharedFlow<ProtocolEvent>()
    val protocolEvents: SharedFlow<ProtocolEvent> = _protocolEvents
    
    private val _decryptedResults = MutableSharedFlow<DecryptedMessage>()
    val decryptedResults: SharedFlow<DecryptedMessage> = _decryptedResults
    
    // Protocol state
    private var protocolPhase = ProtocolPhase.INITIALIZATION
    private val participantKeys = mutableMapOf<PeerHandle, ParticipantKeys>()
    private val groupPublicKeys = mutableListOf<Point>()
    private val myPartialSecretKeys = mutableListOf<BigInteger>()
    private val mySecretShares = mutableListOf<Array<SecretShare>>()
    private val collectedShares = mutableMapOf<PeerHandle, List<Array<BigInteger>>>()
    private val mixingQueues = mutableMapOf<PeerHandle, MutableList<Array<Point>>>()
    
    // Ring-based protocol state
    private var myPeerIndex: Int = -1
    private var myJoinTimestamp: Long = 0L
    private val peerIndexMapping = mutableMapOf<PeerHandle, Int>()
    private val peerTimestamps = mutableMapOf<PeerHandle, Long>()
    private val orderedPeers = mutableListOf<PeerHandle>()
    private var totalPeers: Int = 0
    
    // Crypto parameters (reusing from existing code)
    private val p256 = BigInteger("115792089210356248762697446949407573530086143415290314195533631308867097853951")
    private val z256 = FinitePrimeField(p256)
    private val b256 = BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
    private val E256 = PrimeCurve(z256, BigInteger.valueOf(-3), b256, 256)
    private val B256: Point = E256.getPoint(BigInteger("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16))
    private val n256 = BigInteger("115792089210356248762697446949407573529996955224135760342422259061068512044369")
    private val h = E256.getH()?.toLong()?.let { BigInteger.valueOf(it) }
    private val maxM: BigInteger = E256.getP().getP().divide(h).subtract(BigInteger.ONE)
    
    enum class ProtocolPhase {
        INITIALIZATION,
        KEY_SETUP,
        KEY_DISTRIBUTION,
        READY_FOR_MIXING,
        MIXING_PHASE,
        DECRYPTION_PHASE,
        COMPLETED
    }
    
    sealed class ProtocolEvent {
        object Initialized : ProtocolEvent()
        data class ParticipantJoined(val peerHandle: PeerHandle) : ProtocolEvent()
        data class ParticipantLeft(val peerHandle: PeerHandle) : ProtocolEvent()
        data class PhaseChanged(val newPhase: ProtocolPhase) : ProtocolEvent()
        data class Error(val message: String, val cause: Throwable? = null) : ProtocolEvent()
    }
    
    data class ParticipantKeys(
        val peerHandle: PeerHandle,
        val publicKeys: MutableList<Point> = mutableListOf(),
        val secretShares: MutableList<Array<BigInteger>> = mutableListOf(),
        var isReady: Boolean = false
    )
    
    data class DecryptedMessage(
        val originalMessage: BigInteger,
        val messageIndex: Int,
        val mixingRound: Int,
        val decryptorPeerIndex: Int
    )
    
    data class IndexedMessage(
        val messageIndex: Int,
        val targetPeerIndex: Int,
        var encryptedContent: Array<Point>,
        val encryptedInverse: Array<Point>,
        val currentRound: Int = 0
    )
    
    data class RingMessage(
        val messages: List<IndexedMessage>,
        val currentPhase: String, // "SHUFFLE" or "DECRYPT"
        val processedBy: List<Int> = emptyList()
    )
    
    @RequiresApi(Build.VERSION_CODES.Q)
    fun initializeProtocol() {
        scope.launch {
            try {
                protocolPhase = ProtocolPhase.INITIALIZATION
                _protocolEvents.emit(ProtocolEvent.Initialized)
                
                // Pre-warm the random number pool for better performance
                ECC.preWarmRandomPool()
                Log.d(TAG, "Pre-warmed random pool: ${ECC.getRandomPoolStats()}")
                
                // Record our join timestamp for deterministic ordering
                myJoinTimestamp = System.currentTimeMillis()
                Log.d(TAG, "Initialized protocol with timestamp: $myJoinTimestamp")
                
                // Listen for peer discovery and direct messages
                collectPeerEvents()
                collectDirectMessages()
                
                // Start key setup phase
                startKeySetupPhase()
                
            } catch (e: Exception) {
                Log.e(TAG, "Failed to initialize protocol", e)
                _protocolEvents.emit(ProtocolEvent.Error("Initialization failed", e))
            }
        }
    }
    
    @RequiresApi(Build.VERSION_CODES.Q)
    private fun collectPeerEvents() {
        scope.launch {
            wifiAwareHelper.peers.collect { peer ->
                handleNewParticipant(peer.peerHandle)
            }
        }
        
        scope.launch {
            directCommHandler.peerConnections.collect { event ->
                when (event) {
                    is DirectCommunicationHandler.PeerConnectionEvent.Connected -> {
                        Log.d(TAG, "Direct connection established with ${event.peerHandle}")
                    }
                    is DirectCommunicationHandler.PeerConnectionEvent.Disconnected -> {
                        handleParticipantLeft(event.peerHandle)
                    }
                    is DirectCommunicationHandler.PeerConnectionEvent.Failed -> {
                        Log.w(TAG, "Direct connection failed: ${event.error}")
                    }
                }
            }
        }
    }
    
    @RequiresApi(Build.VERSION_CODES.Q)
    private fun collectDirectMessages() {
        scope.launch {
            directCommHandler.directMessages.collect { message ->
                handleDirectMessage(message)
            }
        }
    }
    
    private suspend fun handleNewParticipant(peerHandle: PeerHandle) {
        if (!participantKeys.containsKey(peerHandle)) {
            participantKeys[peerHandle] = ParticipantKeys(peerHandle)
            
            // Assign peer index and maintain ordered list
            assignPeerIndex(peerHandle)
            
            _protocolEvents.emit(ProtocolEvent.ParticipantJoined(peerHandle))
            
            if (protocolPhase == ProtocolPhase.KEY_SETUP) {
                // Send our keys to the new participant
                sendKeyExchange(peerHandle)
            }
        }
    }
    
    private fun assignPeerIndex(peerHandle: PeerHandle) {
        if (!peerIndexMapping.containsKey(peerHandle)) {
            val index = orderedPeers.size
            peerIndexMapping[peerHandle] = index
            orderedPeers.add(peerHandle)
            totalPeers = orderedPeers.size
            
            Log.d(TAG, "Assigned peer $peerHandle index: $index (total peers: $totalPeers)")
        }
    }
    
    
    private suspend fun handleParticipantLeft(peerHandle: PeerHandle) {
        participantKeys.remove(peerHandle)
        collectedShares.remove(peerHandle)
        mixingQueues.remove(peerHandle)
        _protocolEvents.emit(ProtocolEvent.ParticipantLeft(peerHandle))
    }
    
    private suspend fun startKeySetupPhase() {
        protocolPhase = ProtocolPhase.KEY_SETUP
        _protocolEvents.emit(ProtocolEvent.PhaseChanged(protocolPhase))
        
        // Generate our keys and secret shares
        generateOwnKeys()
        
        // Broadcast key exchange to all connected peers
        delay(1000) // Allow connections to stabilize
        broadcastKeyExchange()
        
        // Move to distribution phase
        protocolPhase = ProtocolPhase.KEY_DISTRIBUTION
        _protocolEvents.emit(ProtocolEvent.PhaseChanged(protocolPhase))
    }
    
    private fun generateOwnKeys() {
        val numKeys = 5 // Generate 5 keys for group operations
        val random = SecureRandom()
        
        for (i in 0 until numKeys) {
            // Generate ECDH key pair
            val keyPair = ECC.ECDHPhase1(E256, B256, n256)
            groupPublicKeys.add(keyPair.publicKey)
            
            // Keep the private key directly for simplified approach
            // Each user will use their sk_i directly for partial decryption
            myPartialSecretKeys.add(keyPair.privateKey)
            
            // Still create shares structure for future usage (but not used in current simplified approach)
            val shares = ECC.split(keyPair.privateKey, 5, 5, n256, random)
            mySecretShares.add(shares)
        }
        
        Log.d(TAG, "Generated ${groupPublicKeys.size} key pairs with direct secret keys")
    }
    
    private suspend fun sendKeyExchange(targetPeer: PeerHandle) {
        try {
            val keyData = KeyExchangeData(
                publicKeys = groupPublicKeys, 
                secretShares = mySecretShares.map { shares ->
                    shares.map { it.share }.toTypedArray()
                },
                joinTimestamp = myJoinTimestamp
            )
            
            val serializedData = serializeKeyExchange(keyData)
            
            directCommHandler.sendDirectMessage(
                targetPeer,
                DirectCommunicationHandler.MessageType.KEY_EXCHANGE,
                serializedData
            )
            
            Log.d(TAG, "Sent key exchange to peer: $targetPeer")
            
        } catch (e: Exception) {
            Log.e(TAG, "Failed to send key exchange", e)
        }
    }
    
    private suspend fun broadcastKeyExchange() {
        val connectedPeers = directCommHandler.getConnectedPeers()
        connectedPeers.forEach { peerHandle ->
            sendKeyExchange(peerHandle)
        }
    }
    
    private suspend fun handleDirectMessage(message: DirectCommunicationHandler.DirectMessage) {
        when (message.messageType) {
            DirectCommunicationHandler.MessageType.KEY_EXCHANGE -> {
                handleKeyExchange(message.fromPeer, message.payload)
            }
            DirectCommunicationHandler.MessageType.PROTOCOL_MESSAGE -> {
                handleRingMessage(message.fromPeer, message.payload)
            }
            // Legacy handlers (kept for compatibility)
            DirectCommunicationHandler.MessageType.SHUFFLE_REQUEST -> {
                Log.d(TAG, "Received legacy shuffle request - ignoring in ring protocol")
            }
            DirectCommunicationHandler.MessageType.SHUFFLE_RESPONSE -> {
                Log.d(TAG, "Received legacy shuffle response - ignoring in ring protocol")
            }
            DirectCommunicationHandler.MessageType.DECRYPT_REQUEST -> {
                Log.d(TAG, "Received legacy decrypt request - ignoring in ring protocol")
            }
            DirectCommunicationHandler.MessageType.DECRYPT_RESPONSE -> {
                Log.d(TAG, "Received legacy decrypt response - ignoring in ring protocol")
            }
            else -> {
                Log.d(TAG, "Received unhandled message type: ${message.messageType}")
            }
        }
    }
    
    private suspend fun handleRingMessage(fromPeer: PeerHandle, payload: ByteArray) {
        try {
            val ringMessage = deserializeRingMessage(payload)
            Log.d(TAG, "Received ring message from peer $fromPeer (phase: ${ringMessage.currentPhase})")
            
            // Process the ring message
            processRingMessages(ringMessage.messages, ringMessage.currentPhase)
            
        } catch (e: Exception) {
            Log.e(TAG, "Failed to handle ring message from peer: $fromPeer", e)
        }
    }

    //potential issues, the public key of i-th user is the sum of keys with index i received from  others and i-th self key
    private suspend fun handleKeyExchange(fromPeer: PeerHandle, payload: ByteArray) {
        try {
            val keyData = deserializeKeyExchange(payload)
            val participant = participantKeys[fromPeer] ?: ParticipantKeys(fromPeer)
            
            participant.publicKeys.addAll(keyData.publicKeys)
            participant.secretShares.addAll(keyData.secretShares)
            participant.isReady = true
            
            participantKeys[fromPeer] = participant
            collectedShares[fromPeer] = keyData.secretShares
            
            // Store peer timestamp for ordering
            peerTimestamps[fromPeer] = keyData.joinTimestamp
            
            Log.d(TAG, "Received key exchange from peer: $fromPeer (timestamp: ${keyData.joinTimestamp})")
            
            // Recompute peer indices based on timestamps
            recomputePeerIndices()
            
            // Check if all participants are ready
            checkIfReadyForMixing()
            
        } catch (e: Exception) {
            Log.e(TAG, "Failed to handle key exchange", e)
        }
    }
    
    private fun recomputePeerIndices() {
        // Create a list of all peers (including ourselves) with their timestamps
        val allPeersWithTimestamps = mutableListOf<Pair<PeerHandle?, Long>>()
        
        // Add ourselves with a special null handle and our timestamp
        allPeersWithTimestamps.add(Pair(null, myJoinTimestamp))
        
        // Add other peers with their timestamps
        peerTimestamps.forEach { (peerHandle, timestamp) ->
            allPeersWithTimestamps.add(Pair(peerHandle, timestamp))
        }
        
        // Sort by timestamp (earliest first gets lowest index)
        allPeersWithTimestamps.sortBy { it.second }
        
        // Clear current mappings
        peerIndexMapping.clear()
        orderedPeers.clear()
        
        // Reassign indices based on sorted order
        allPeersWithTimestamps.forEachIndexed { index, (peerHandle, timestamp) ->
            if (peerHandle == null) {
                // This is ourselves
                myPeerIndex = index
                Log.d(TAG, "Assigned myself peer index: $myPeerIndex (timestamp: $timestamp)")
            } else {
                // This is another peer
                peerIndexMapping[peerHandle] = index
                orderedPeers.add(peerHandle)
                Log.d(TAG, "Assigned peer $peerHandle index: $index (timestamp: $timestamp)")
            }
        }
        
        totalPeers = allPeersWithTimestamps.size
        Log.d(TAG, "Recomputed peer indices - Total peers: $totalPeers, My index: $myPeerIndex")
    }
    
    private suspend fun checkIfReadyForMixing() {
        val allReady = participantKeys.values.all { it.isReady }
        
        if (allReady && protocolPhase == ProtocolPhase.KEY_DISTRIBUTION) {
            // Compute group public keys
            computeGroupPublicKeys()
            
            protocolPhase = ProtocolPhase.READY_FOR_MIXING
            _protocolEvents.emit(ProtocolEvent.PhaseChanged(protocolPhase))
            
            Log.d(TAG, "All participants ready. Protocol ready for mixing.")
        }
    }
    
    private fun computeGroupPublicKeys() {
        // Compute group public keys correctly: 
        // For each key index i, group_key[i] = sum of all participants' public_key[i]
        val allParticipants = participantKeys.values.toList()
        
        // Clear and rebuild group public keys from scratch
        val newGroupPublicKeys = mutableListOf<Point>()
        
        for (keyIndex in 0 until 5) {
            // Start with our own public key for this index
            var groupKey = if (keyIndex < groupPublicKeys.size) {
                groupPublicKeys[keyIndex]
            } else {
                // If we don't have enough keys, skip this index
                continue
            }
            
            // Add each other participant's public key with the same index
            for (participant in allParticipants) {
                if (participant.publicKeys.size > keyIndex) {
                    groupKey = E256.sum(groupKey, participant.publicKeys[keyIndex])
                }
            }
            
            newGroupPublicKeys.add(groupKey)
        }
        
        // Replace the old group public keys with the new ones
        groupPublicKeys.clear()
        groupPublicKeys.addAll(newGroupPublicKeys)
        
        // Now compute partial secret keys for each group public key
        computePartialSecretKeys()
        
        Log.d(TAG, "Computed ${groupPublicKeys.size} group public keys from ${allParticipants.size + 1} participants")
    }

    private fun computePartialSecretKeys() {
        // Simplified approach: Each user uses their individual private keys directly
        // The partial secret keys are already set in generateOwnKeys()
        // This function is kept for compatibility but no longer performs complex share reconstruction
        
        Log.d(TAG, "Using simplified approach: partial secret keys = individual private keys")
        Log.d(TAG, "Total partial secret keys available: ${myPartialSecretKeys.size}")
        
        // Ensure we have the right number of keys
        if (myPartialSecretKeys.size != groupPublicKeys.size) {
            Log.w(TAG, "Mismatch: ${myPartialSecretKeys.size} partial keys vs ${groupPublicKeys.size} group keys")
        }
        
        // The mathematical property now holds:
        // For group_key_i = user1_pk_i + user2_pk_i + ... + userN_pk_i
        // The corresponding group_private_key_i = user1_sk_i + user2_sk_i + ... + userN_sk_i
        // Each user applies their sk_i during decryption
        // Sum of all partial decryptions = group_private_key_i decryption
    }
    
    // Ring-based mixing protocol implementation
    fun startMixingRound(messages: List<BigInteger>) {
        scope.launch {
            try {
                protocolPhase = ProtocolPhase.MIXING_PHASE
                _protocolEvents.emit(ProtocolEvent.PhaseChanged(protocolPhase))
                
                // Pre-warm random pool and use batch optimizations for better performance
                ECC.preWarmRandomPool()
                
                // Pre-generate all random values in batch for optimal performance
                val totalRandomsNeeded = messages.size * 5 // 5 rounds
                val batchRandoms = ECC.generateRandomBatch(totalRandomsNeeded, n256)
                var randomIndex = 0
                
                // Use batch Koblitz encoding for all messages and their inverses
                val messageArray = messages.toTypedArray()
                val encodedPoints = ECC.KoblitzEncBatch(E256, messageArray)
                
                // Compute inverses of all messages
                val inverseArray = messages.map { message ->
                    message.modInverse(n256) // Compute modular inverse
                }.toTypedArray()
                val encodedInversePoints = ECC.KoblitzEncBatch(E256, inverseArray)
                
                // Create indexed messages with target peer assignments
                for(currentIndex in 0..4) {
                    val indexedMessages = messages.mapIndexed { messageIndex, message ->
                        val targetPeerIndex = messageIndex % totalPeers
                        val publicKey = groupPublicKeys[targetPeerIndex % groupPublicKeys.size]
                        
                        // Use same pre-generated random for both message and inverse
                        val r = batchRandoms[randomIndex++]
                        val V = E256.mul(B256, r)
                        val rPd = E256.mul(publicKey, r)
                        
                        // Encrypt original message
                        val pm = encodedPoints[messageIndex]
                        val W = E256.sum(pm, rPd)
                        val encryptedContent = arrayOf(V, W)
                        
                        // Encrypt inverse message with same random r
                        val pmInverse = encodedInversePoints[messageIndex]
                        val WInverse = E256.sum(pmInverse, rPd)
                        val encryptedInverse = arrayOf(V, WInverse)

                        IndexedMessage(
                            messageIndex = currentIndex,
                            targetPeerIndex = targetPeerIndex,
                            encryptedContent = encryptedContent,
                            encryptedInverse = encryptedInverse
                        )
                    }

                    Log.d(TAG, "Starting ring-based mixing with ${indexedMessages.size} messages")

                    // If I'm peer 0, start the ring protocol
                    if (myPeerIndex == currentIndex) {
                        processRingMessages(indexedMessages, "SHUFFLE")
                    }
                    else
                    {
                        passRingToIndexedPeer(indexedMessages, "SHUFFLE", currentIndex)
                    }
                }
                
            } catch (e: Exception) {
                Log.e(TAG, "Failed to start ring mixing", e)
                _protocolEvents.emit(ProtocolEvent.Error("Ring mixing failed", e))
            }
        }
    }
    
    // Main ring processing logic
    private suspend fun processRingMessages(messages: List<IndexedMessage>, phase: String) {
        Log.d(TAG, "Processing ring messages - Phase: $phase, Peer: $myPeerIndex")
        
        when (phase) {
            "SHUFFLE" -> {
                // Shuffle all messages and pass to next peer
                val shuffledMessages = shuffleMessages(messages)
                passRingToNextPeer(shuffledMessages, "SHUFFLE")
            }
            "DECRYPT" -> {
                // Decrypt messages assigned to me and pass to next peer
                val processedMessages = decryptMyMessages(messages)
                passRingToNextPeer(processedMessages, "DECRYPT")
            }
        }
    }
    
    private fun shuffleMessages(messages: List<IndexedMessage>): List<IndexedMessage> {
        Log.d(TAG, "Shuffling ${messages.size} messages at peer $myPeerIndex")
        var currentMessageIndex = messages[0].messageIndex
        // Convert to ElGamal format for shuffling - both message and inverse
        val elGamalMessages = messages.map { it.encryptedContent }
        val elGamalInverses = messages.map { it.encryptedInverse }
        val messagesArrayList = ArrayList(elGamalMessages)
        val inversesArrayList = ArrayList(elGamalInverses)
        
        // Use first group public key for shuffling
        val publicKey = if (groupPublicKeys.isNotEmpty()) groupPublicKeys[currentMessageIndex] else B256
        
        // Apply same shuffle to both messages and inverses using same random values
        val shuffledElGamal = ECC.ElGamalShuffle(E256, B256, messagesArrayList, publicKey)
        val shuffledInverses = ECC.ElGamalShuffle(E256, B256, inversesArrayList, publicKey)
        
        // Convert back to IndexedMessage format (preserve message index and target)
        return messages.mapIndexed { index, originalMessage ->
            originalMessage.copy(
                encryptedContent = shuffledElGamal[index],
                encryptedInverse = shuffledInverses[index],
                currentRound = originalMessage.currentRound + 1
            )
        }.shuffled() // Additional randomization of order
    }
    
    private suspend fun decryptMyMessages(messages: List<IndexedMessage>): List<IndexedMessage> {
        Log.d(TAG, "Applying optimized batch partial decryption at peer $myPeerIndex for ${messages.size} messages")
        
        return if (messages.size > 50) {
            // Use optimized batch processing for large message sets
            batchPartialDecryption(messages)
        } else {
            // Use sequential processing for small message sets
            sequentialPartialDecryption(messages)
        }
    }
    
    private suspend fun batchPartialDecryption(messages: List<IndexedMessage>): List<IndexedMessage> {
        try {
            if (messages.isEmpty()) return messages
            
            // Since all messages in a batch have the same index, compute the partial key once
            val keyIndex = messages[0].messageIndex % myPartialSecretKeys.size
            val partialPrivateKey = if (keyIndex < myPartialSecretKeys.size) {
                myPartialSecretKeys[keyIndex]
            } else {
                BigInteger.ONE // Fallback
            }
            
            // Batch process all messages using the same partial key
            val processedMessages = batchProcessPartialDecryption(messages, partialPrivateKey)
            
            // Check if this is the last user and handle final decryption
            val isLastUser = myPeerIndex == (messages[0].messageIndex + 1) % totalPeers
            
            if (isLastUser) {
                return handleFinalDecryption(processedMessages)
            } else {
                Log.d(TAG, "Applied batch partial decryption at peer $myPeerIndex")
                return processedMessages
            }
            
        } catch (e: Exception) {
            Log.e(TAG, "Failed batch partial decryption at peer $myPeerIndex", e)
            // Fallback to sequential processing
            return sequentialPartialDecryption(messages)
        }
    }
    
    private fun batchProcessPartialDecryption(messages: List<IndexedMessage>, partialPrivateKey: BigInteger): List<IndexedMessage> {
        // Since all messages in this batch have the same index, they use the same partial key
        // We can optimize by processing them as a true batch
        
        if (messages.isEmpty()) return messages
        
        return if (messages.size > 10) {
            // Use parallel processing for larger batches with same partial key
            messages.parallelStream().map { message ->
                val partiallyDecryptedContent = ECC.ElPartDec(E256, B256, message.encryptedContent, partialPrivateKey)
                message.copy(encryptedContent = partiallyDecryptedContent)
            }.toList()
        } else {
            // Sequential processing for smaller batches - still efficient since same key
            messages.map { message ->
                val partiallyDecryptedContent = ECC.ElPartDec(E256, B256, message.encryptedContent, partialPrivateKey)
                message.copy(encryptedContent = partiallyDecryptedContent)
            }
        }
    }
    
    private suspend fun handleFinalDecryption(messages: List<IndexedMessage>): List<IndexedMessage> {
        Log.d(TAG, "Performing final decryption at last peer $myPeerIndex")
        
        return messages.map { message ->
            try {
                val finalDecryptedValue = ECC.ElGamalDec(E256, B256, message.encryptedContent, BigInteger.ONE)
                
                // Emit decryption result only from the last user
                _decryptedResults.tryEmit(DecryptedMessage(
                    originalMessage = finalDecryptedValue,
                    messageIndex = message.messageIndex,
                    mixingRound = message.currentRound,
                    decryptorPeerIndex = myPeerIndex
                ))
                
                // Return message marked as fully decrypted
                message.copy(
                    encryptedContent = arrayOf(),
                    encryptedInverse = arrayOf()
                )
            } catch (e: Exception) {
                Log.e(TAG, "Failed final decryption for message ${message.messageIndex}", e)
                message
            }
        }
    }
    
    private suspend fun sequentialPartialDecryption(messages: List<IndexedMessage>): List<IndexedMessage> {
        return messages.map { message ->
            // Every user applies their partial secret key to every message
            try {
                val partialPrivateKey = computePartialPrivateKeyForMessage(message.messageIndex)
                
                // Apply partial decryption to the message using optimized ECC function
                val partiallyDecryptedContent = ECC.ElPartDec(E256, B256, message.encryptedContent, partialPrivateKey)
                
                // Create updated message with partial decryption applied
                val updatedMessage = message.copy(encryptedContent = partiallyDecryptedContent)
                
                // Check if this is the last user in the ring (highest index)
                val isLastUser = myPeerIndex == (messages[0].messageIndex + 1) % totalPeers
                
                if (isLastUser) {
                    // Last user: attempt full decryption and emit results
                    try {
                        val finalDecryptedValue = ECC.ElGamalDec(E256, B256, partiallyDecryptedContent, BigInteger.ONE)
                        
                        // Emit decryption result only from the last user
                        _decryptedResults.tryEmit(DecryptedMessage(
                            originalMessage = finalDecryptedValue,
                            messageIndex = message.messageIndex,
                            mixingRound = message.currentRound,
                            decryptorPeerIndex = myPeerIndex
                        ))
                        
                        Log.d(TAG, "Final decryption completed at last peer $myPeerIndex for message ${message.messageIndex}")
                        
                        // Return message marked as fully decrypted
                        updatedMessage.copy(
                            encryptedContent = arrayOf(),
                            encryptedInverse = arrayOf()
                        )
                    } catch (e: Exception) {
                        Log.e(TAG, "Failed final decryption at peer $myPeerIndex for message ${message.messageIndex}", e)
                        updatedMessage
                    }
                } else {
                    // Intermediate user: just pass the partially decrypted message
                    Log.d(TAG, "Applied partial decryption at peer $myPeerIndex for message ${message.messageIndex}")
                    updatedMessage
                }
                
            } catch (e: Exception) {
                Log.e(TAG, "Failed to apply partial decryption at peer $myPeerIndex for message ${message.messageIndex}", e)
                message // Return unchanged if partial decryption fails
            }
        }
    }
    
    private fun computePartialPrivateKeyForMessage(messageIndex: Int): BigInteger {
        // Use this peer's partial secret key for the given message
        val keyIndex = messageIndex % myPartialSecretKeys.size
        
        return if (keyIndex < myPartialSecretKeys.size) {
            myPartialSecretKeys[keyIndex]
        } else {
            // Fallback to combining secret shares if partial keys not available
            val shareKeyIndex = messageIndex % mySecretShares.size
            if (shareKeyIndex < mySecretShares.size) {
                val shares = mySecretShares[shareKeyIndex]
                ECC.combine(shares, n256)
            } else {
                BigInteger.ONE // Use identity for missing keys
            }
        }
    }
    
    private fun applyPartialDecryption(encryptedContent: Array<Point>, partialPrivateKey: BigInteger): Array<Point> {
        // Apply this peer's partial decryption to the encrypted content
        if (encryptedContent.size < 2) return encryptedContent
        
        val V = encryptedContent[0] // First component (unchanged)
        val W = encryptedContent[1] // Second component (to be partially decrypted)
        
        // Compute partial decryption: W' = W - (partialPrivateKey * V)
        val partialDecryption = E256.mul(V, partialPrivateKey)
        val newW = E256.sub(W, partialDecryption)
        
        return arrayOf(V, newW)
    }
    
    private suspend fun passRingToNextPeer(messages: List<IndexedMessage>, phase: String) {
        val nextPeerIndex = (myPeerIndex + 1) % totalPeers
        var firstMessageIndex = messages[0].messageIndex
        if (nextPeerIndex == firstMessageIndex && phase == "SHUFFLE") {
            // Completed full shuffle ring, start decryption phase
            Log.d(TAG, "Shuffle phase complete, starting decryption phase")
            for (i in 0..messages.size)
            {
                messages[i].encryptedContent[0] = E256.sum(messages[i].encryptedContent[0],messages[i].encryptedInverse[0])
                messages[i].encryptedContent[1] = E256.sum(messages[i].encryptedContent[1],messages[i].encryptedInverse[1])
                messages[i].encryptedInverse[0] = Point(BigInteger("0"),BigInteger("0"),0)
                messages[i].encryptedInverse[1] = Point(BigInteger("0"),BigInteger("0"),0)
            }
            passRingToNextPeer(messages, "DECRYPT")
        } else if (nextPeerIndex == firstMessageIndex && phase == "DECRYPT") {
            // Completed full decryption ring, protocol finished
            Log.d(TAG, "Ring protocol completed")
            protocolPhase = ProtocolPhase.COMPLETED
            _protocolEvents.emit(ProtocolEvent.PhaseChanged(protocolPhase))
        } else {
            // Pass to next peer in ring
            val nextPeer = orderedPeers[nextPeerIndex]
            sendRingMessage(nextPeer, messages, phase)
        }
    }

    private suspend fun passRingToIndexedPeer(messages: List<IndexedMessage>, phase: String,indexedPeer: Int) {
        val nextPeerIndex = indexedPeer

        if (nextPeerIndex == 0 && phase == "SHUFFLE") {
            // Completed full shuffle ring, start decryption phase
            Log.d(TAG, "Shuffle phase complete, starting decryption phase")
            processRingMessages(messages, "DECRYPT")
        } else if (nextPeerIndex == 0 && phase == "DECRYPT") {
            // Completed full decryption ring, protocol finished
            Log.d(TAG, "Ring protocol completed")
            protocolPhase = ProtocolPhase.COMPLETED
            _protocolEvents.emit(ProtocolEvent.PhaseChanged(protocolPhase))
        } else {
            // Pass to next peer in ring
            val nextPeer = orderedPeers[nextPeerIndex]
            sendRingMessage(nextPeer, messages, phase)
        }
    }
    
    private suspend fun sendRingMessage(targetPeer: PeerHandle, messages: List<IndexedMessage>, phase: String) {
        try {
            val ringMessage = RingMessage(
                messages = messages,
                currentPhase = phase,
                processedBy = listOf(myPeerIndex)
            )
            
            val serializedData = serializeRingMessage(ringMessage)
            
            directCommHandler.sendDirectMessage(
                targetPeer,
                DirectCommunicationHandler.MessageType.PROTOCOL_MESSAGE,
                serializedData
            )
            
            Log.d(TAG, "Sent ring message to peer $targetPeer (phase: $phase)")
            
        } catch (e: Exception) {
            Log.e(TAG, "Failed to send ring message to peer: $targetPeer", e)
        }
    }
    
    private suspend fun handleShuffleRequest(fromPeer: PeerHandle, payload: ByteArray) {
        try {
            val messages = deserializeEncryptedMessages(payload)
            val shuffledMessages = performShuffle(messages)
            
            // Send back shuffled result
            val responseData = serializeEncryptedMessages(shuffledMessages)
            directCommHandler.sendDirectMessage(
                fromPeer,
                DirectCommunicationHandler.MessageType.SHUFFLE_RESPONSE,
                responseData
            )
            
            Log.d(TAG, "Handled shuffle request from peer: $fromPeer")
            
        } catch (e: Exception) {
            Log.e(TAG, "Failed to handle shuffle request", e)
        }
    }
    
    private suspend fun handleShuffleResponse(fromPeer: PeerHandle, payload: ByteArray) {
        try {
            val shuffledMessages = deserializeEncryptedMessages(payload)
            
            // Store shuffled messages for decryption phase
            mixingQueues[fromPeer] = shuffledMessages.toMutableList()
            
            Log.d(TAG, "Received shuffle response from peer: $fromPeer")
            
            // Check if we can proceed to decryption
            checkIfReadyForDecryption()
            
        } catch (e: Exception) {
            Log.e(TAG, "Failed to handle shuffle response", e)
        }
    }
    
    private fun performShuffle(messages: List<Array<Point>>): List<Array<Point>> {
        // Use the existing ElGamal shuffle implementation
        val messagesArrayList = ArrayList(messages)
        
        // For now, use first group public key for shuffling
        val publicKey = if (groupPublicKeys.isNotEmpty()) groupPublicKeys[0] else B256
        
        return ECC.ElGamalShuffle(E256, B256, messagesArrayList, publicKey)
    }
    
    
    private suspend fun checkIfReadyForDecryption() {
        // For simplicity, start decryption when we have at least one shuffle result
        if (mixingQueues.isNotEmpty()) {
            val allMessages = mixingQueues.values.flatten()
            startDecryptionPhase(allMessages)
        }
    }
    
    private suspend fun startDecryptionPhase(messages: List<Array<Point>>) {
        protocolPhase = ProtocolPhase.DECRYPTION_PHASE
        _protocolEvents.emit(ProtocolEvent.PhaseChanged(protocolPhase))
        
        // Perform threshold decryption
        performThresholdDecryption(messages)
        
        protocolPhase = ProtocolPhase.COMPLETED
        _protocolEvents.emit(ProtocolEvent.PhaseChanged(protocolPhase))
    }
    
    private suspend fun performThresholdDecryption(messages: List<Array<Point>>) {
        try {
            messages.forEachIndexed { index, encryptedMessage ->
                // Use combined private key shares for decryption
                val privateKey = computePrivateKeyForIndex(index)
                val decryptedMessage = ECC.ElGamalDec(E256, B256, encryptedMessage, privateKey)
                
                //_decryptedResults.emit(DecryptedMessage(decryptedMessage, index, 0))
            }
            
            Log.d(TAG, "Decrypted ${messages.size} messages")
            
        } catch (e: Exception) {
            Log.e(TAG, "Failed to perform threshold decryption", e)
        }
    }
    
    private fun computePrivateKeyForIndex(messageIndex: Int): BigInteger {
        // Use the precomputed partial secret keys for decryption
        // Each partial secret key corresponds to a group public key
        val keyIndex = messageIndex % myPartialSecretKeys.size
        
        return if (keyIndex < myPartialSecretKeys.size) {
            myPartialSecretKeys[keyIndex]
        } else {
            // Fallback to combining secret shares if partial keys not available
            val shareKeyIndex = messageIndex % mySecretShares.size
            if (shareKeyIndex < mySecretShares.size) {
                val shares = mySecretShares[shareKeyIndex]
                ECC.combine(shares, n256)
            } else {
                BigInteger.ZERO
            }
        }
    }
    
    private suspend fun handleDecryptRequest(fromPeer: PeerHandle, payload: ByteArray) {
        // Handle partial decryption requests from other peers
        Log.d(TAG, "Received decrypt request from peer: $fromPeer")
    }
    
    private suspend fun handleDecryptResponse(fromPeer: PeerHandle, payload: ByteArray) {
        // Handle partial decryption responses from other peers
        Log.d(TAG, "Received decrypt response from peer: $fromPeer")
    }
    
    // Serialization helpers
    private fun serializeRingMessage(ringMessage: RingMessage): ByteArray {
        val messagesStr = ringMessage.messages.joinToString("|") { message ->
            val pointsStr = message.encryptedContent.joinToString(",") { "${it.x};${it.y}" }
            val inversePointsStr = message.encryptedInverse.joinToString(",") { "${it.x};${it.y}" }
            "${message.messageIndex}:${message.targetPeerIndex}:${message.currentRound}:$pointsStr:$inversePointsStr"
        }
        val processedByStr = ringMessage.processedBy.joinToString(",")
        return "RING:${ringMessage.currentPhase}:$processedByStr:$messagesStr".toByteArray()
    }
    
    private fun deserializeRingMessage(payload: ByteArray): RingMessage {
        val data = String(payload)
        val parts = data.split(":", limit = 4)
        
        val currentPhase = parts[1]
        val processedBy = if (parts[2].isNotEmpty()) {
            parts[2].split(",").map { it.toInt() }
        } else emptyList()
        
        val messages = if (parts[3].isNotEmpty()) {
            parts[3].split("|").map { messageStr ->
                val messageParts = messageStr.split(":", limit = 5)
                val messageIndex = messageParts[0].toInt()
                val targetPeerIndex = messageParts[1].toInt()
                val currentRound = messageParts[2].toInt()
                
                val encryptedContent = if (messageParts[3].isNotEmpty()) {
                    messageParts[3].split(",").map { pointStr ->
                        val coords = pointStr.split(";")
                        Point(BigInteger(coords[0]), BigInteger(coords[1]), 0)
                    }.toTypedArray()
                } else arrayOf()
                
                val encryptedInverse = if (messageParts.size > 4 && messageParts[4].isNotEmpty()) {
                    messageParts[4].split(",").map { pointStr ->
                        val coords = pointStr.split(";")
                        Point(BigInteger(coords[0]), BigInteger(coords[1]), 0)
                    }.toTypedArray()
                } else arrayOf()
                
                IndexedMessage(messageIndex, targetPeerIndex, encryptedContent, encryptedInverse, currentRound)
            }
        } else emptyList()
        
        return RingMessage(messages, currentPhase, processedBy)
    }
    
    private fun serializeKeyExchange(keyData: KeyExchangeData): ByteArray {
        // Simple serialization - in production, use proper serialization like protobuf
        val publicKeysStr = keyData.publicKeys.joinToString(";") { "${it.x},${it.y}" }
        val sharesStr = keyData.secretShares.joinToString("|") { shareArray ->
            shareArray.joinToString(",") { it.toString() }
        }
        return "KEY_EXCHANGE:$publicKeysStr:$sharesStr:${keyData.joinTimestamp}".toByteArray()
    }
    
    private fun deserializeKeyExchange(payload: ByteArray): KeyExchangeData {
        val data = String(payload)
        val parts = data.split(":", limit = 4)
        
        val publicKeys = if (parts[1].isNotEmpty()) {
            parts[1].split(";").map { keyStr ->
                val coords = keyStr.split(",")
                Point(BigInteger(coords[0]), BigInteger(coords[1]), 0)
            }
        } else emptyList()
        
        val secretShares = if (parts[2].isNotEmpty()) {
            parts[2].split("|").map { shareArrayStr ->
                shareArrayStr.split(",").map { BigInteger(it) }.toTypedArray()
            }
        } else emptyList()
        
        val joinTimestamp = if (parts.size > 3) parts[3].toLong() else 0L
        
        return KeyExchangeData(publicKeys, secretShares, joinTimestamp)
    }
    
    private fun serializeEncryptedMessages(messages: List<Array<Point>>): ByteArray {
        val serialized = messages.joinToString("|") { pointArray ->
            pointArray.joinToString(",") { "${it.x};${it.y}" }
        }
        return serialized.toByteArray()
    }
    
    private fun deserializeEncryptedMessages(payload: ByteArray): List<Array<Point>> {
        val data = String(payload)
        return data.split("|").map { messageStr ->
            messageStr.split(",").map { pointStr ->
                val coords = pointStr.split(";")
                Point(BigInteger(coords[0]), BigInteger(coords[1]), 0)
            }.toTypedArray()
        }
    }
    
    data class KeyExchangeData(
        val publicKeys: List<Point>,
        val secretShares: List<Array<BigInteger>>,
        val joinTimestamp: Long
    )
    
    fun getProtocolStatus(): ProtocolPhase = protocolPhase
    fun getParticipantCount(): Int = participantKeys.size
    fun isReadyForMixing(): Boolean = protocolPhase == ProtocolPhase.READY_FOR_MIXING
    fun getMyPeerIndex(): Int = myPeerIndex
    fun getTotalPeers(): Int = totalPeers
    fun getPeerIndexMapping(): Map<PeerHandle, Int> = peerIndexMapping.toMap()
    fun getMyPartialSecretKeys(): List<BigInteger> = myPartialSecretKeys.toList()
}