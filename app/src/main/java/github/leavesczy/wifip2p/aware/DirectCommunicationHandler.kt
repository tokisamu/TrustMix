package github.leavesczy.wifip2p.aware

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.aware.PeerHandle
import android.os.Build
import android.util.Log
import androidx.annotation.RequiresApi
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import java.io.*
import java.net.*
import java.util.concurrent.ConcurrentHashMap

@RequiresApi(Build.VERSION_CODES.Q)
class DirectCommunicationHandler(
    private val connectivityManager: ConnectivityManager,
    private val scope: CoroutineScope
) {
    companion object {
        private const val TAG = "DirectCommHandler"
        private const val SERVER_PORT = 8888
        private const val CLIENT_PORT_RANGE_START = 8889
        private const val CONNECTION_TIMEOUT = 10000L
        private const val MAX_MESSAGE_SIZE = 1024 * 1024 // 1MB limit
        private const val CHUNK_SIZE = 8192 // 8KB chunks
        private const val MESSAGE_TIMEOUT_MS = 30000L // 30 seconds timeout for chunked messages
    }
    
    private val _directMessages = MutableSharedFlow<DirectMessage>()
    val directMessages: SharedFlow<DirectMessage> = _directMessages
    
    private val _peerConnections = MutableSharedFlow<PeerConnectionEvent>()
    val peerConnections: SharedFlow<PeerConnectionEvent> = _peerConnections
    
    private val networkCallbacks = ConcurrentHashMap<PeerHandle, ConnectivityManager.NetworkCallback>()
    private val peerNetworks = ConcurrentHashMap<PeerHandle, Network>()
    private val peerSockets = ConcurrentHashMap<PeerHandle, Socket>()
    private val serverSocket = ConcurrentHashMap<PeerHandle, ServerSocket>()
    
    // Message reassembly for chunked messages
    private val messageBuffer = ConcurrentHashMap<String, ChunkedMessage>()
    
    init {
        // Start cleanup task for stale chunked messages
        scope.launch {
            while (true) {
                delay(MESSAGE_TIMEOUT_MS)
                cleanupStaleMessages()
            }
        }
    }
    
    private fun cleanupStaleMessages() {
        val currentTime = System.currentTimeMillis()
        val staleMessages = messageBuffer.filter { (_, message) ->
            currentTime - message.timestamp > MESSAGE_TIMEOUT_MS
        }
        
        staleMessages.forEach { (messageId, _) ->
            messageBuffer.remove(messageId)
            Log.w(TAG, "Cleaned up stale chunked message: $messageId")
        }
    }
    
    data class ChunkedMessage(
        val messageId: String,
        val originalMessageType: MessageType,
        val totalSize: Int,
        val chunks: MutableMap<Int, ByteArray> = mutableMapOf(),
        val timestamp: Long = System.currentTimeMillis()
    )
    
    data class DirectMessage(
        val fromPeer: PeerHandle,
        val toPeer: PeerHandle?,
        val messageType: MessageType,
        val payload: ByteArray,
        val timestamp: Long = System.currentTimeMillis()
    )
    
    enum class MessageType {
        HANDSHAKE,
        KEY_EXCHANGE,
        ENCRYPTED_DATA,
        SHUFFLE_REQUEST,
        SHUFFLE_RESPONSE,
        DECRYPT_REQUEST,
        DECRYPT_RESPONSE,
        PROTOCOL_MESSAGE,
        CHUNK_START,
        CHUNK_DATA,
        CHUNK_END
    }
    
    sealed class PeerConnectionEvent {
        data class Connected(val peerHandle: PeerHandle, val network: Network) : PeerConnectionEvent()
        data class Disconnected(val peerHandle: PeerHandle) : PeerConnectionEvent()
        data class Failed(val peerHandle: PeerHandle, val error: String) : PeerConnectionEvent()
    }
    
    fun requestDirectConnection(
        peerHandle: PeerHandle, 
        networkSpecifier: android.net.NetworkSpecifier
    ) {
        val networkRequest = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI_AWARE)
            .setNetworkSpecifier(networkSpecifier)
            .build()
        
        val networkCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                Log.d(TAG, "Direct network available for peer: $peerHandle")
                peerNetworks[peerHandle] = network
                _peerConnections.tryEmit(PeerConnectionEvent.Connected(peerHandle, network))
                
                // Start both server and client connections
                startServerForPeer(peerHandle, network)
                attemptClientConnection(peerHandle, network)
            }
            
            override fun onLost(network: Network) {
                Log.d(TAG, "Direct network lost for peer: $peerHandle")
                peerNetworks.remove(peerHandle)
                peerSockets.remove(peerHandle)?.close()
                serverSocket.remove(peerHandle)?.close()
                _peerConnections.tryEmit(PeerConnectionEvent.Disconnected(peerHandle))
            }
            
            override fun onUnavailable() {
                Log.e(TAG, "Direct network unavailable for peer: $peerHandle")
                _peerConnections.tryEmit(PeerConnectionEvent.Failed(peerHandle, "Network unavailable"))
            }
        }
        
        networkCallbacks[peerHandle] = networkCallback
        connectivityManager.requestNetwork(networkRequest, networkCallback)
    }
    
    private fun startServerForPeer(peerHandle: PeerHandle, network: Network) {
        scope.launch(Dispatchers.IO) {
            try {
                val serverSock = ServerSocket()
                serverSock.bind(InetSocketAddress(SERVER_PORT))
                serverSocket[peerHandle] = serverSock
                
                Log.d(TAG, "Server started for peer: $peerHandle on port $SERVER_PORT")
                
                while (!serverSock.isClosed) {
                    try {
                        val clientSocket = serverSock.accept()
                        Log.d(TAG, "Client connected to server for peer: $peerHandle")
                        
                        handleClientConnection(peerHandle, clientSocket)
                    } catch (e: Exception) {
                        if (!serverSock.isClosed) {
                            Log.e(TAG, "Error accepting client connection", e)
                        }
                    }
                }
            } catch (e: Exception) {
                Log.e(TAG, "Failed to start server for peer: $peerHandle", e)
                _peerConnections.tryEmit(PeerConnectionEvent.Failed(peerHandle, "Server start failed: ${e.message}"))
            }
        }
    }
    
    private fun attemptClientConnection(peerHandle: PeerHandle, network: Network) {
        scope.launch(Dispatchers.IO) {
            delay(1000) // Give server time to start
            
            var connected = false
            var port = CLIENT_PORT_RANGE_START
            
            while (!connected && port < CLIENT_PORT_RANGE_START + 10) {
                try {
                    val clientSocket = Socket()
                    network.bindSocket(clientSocket)
                    
                    val peerAddress = getPeerIPv6Address(network)
                    if (peerAddress != null) {
                        clientSocket.connect(
                            InetSocketAddress(peerAddress, SERVER_PORT),
                            CONNECTION_TIMEOUT.toInt()
                        )
                        
                        peerSockets[peerHandle] = clientSocket
                        connected = true
                        
                        Log.d(TAG, "Client connected to peer: $peerHandle")
                        handleServerConnection(peerHandle, clientSocket)
                        
                    } else {
                        Log.w(TAG, "Could not determine peer IPv6 address")
                        delay(1000)
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "Client connection attempt failed on port $port: ${e.message}")
                    port++
                    delay(500)
                }
            }
            
            if (!connected) {
                _peerConnections.tryEmit(PeerConnectionEvent.Failed(peerHandle, "Client connection failed"))
            }
        }
    }
    
    private fun getPeerIPv6Address(network: Network): Inet6Address? {
        try {
            val networkInterfaces = NetworkInterface.getNetworkInterfaces()
            while (networkInterfaces.hasMoreElements()) {
                val networkInterface = networkInterfaces.nextElement()
                val addresses = networkInterface.inetAddresses
                
                while (addresses.hasMoreElements()) {
                    val address = addresses.nextElement()
                    if (address is Inet6Address && address.isLinkLocalAddress) {
                        return address
                    }
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error getting peer IPv6 address", e)
        }
        return null
    }
    
    private fun handleClientConnection(peerHandle: PeerHandle, socket: Socket) {
        scope.launch(Dispatchers.IO) {
            try {
                val input = BufferedReader(InputStreamReader(socket.getInputStream()))
                
                while (!socket.isClosed) {
                    val messageData = input.readLine()
                    if (messageData != null) {
                        parseAndEmitMessage(peerHandle, messageData)
                    }
                }
            } catch (e: Exception) {
                Log.e(TAG, "Error handling client connection", e)
            } finally {
                socket.close()
            }
        }
    }
    
    private fun handleServerConnection(peerHandle: PeerHandle, socket: Socket) {
        scope.launch(Dispatchers.IO) {
            try {
                val input = BufferedReader(InputStreamReader(socket.getInputStream()))
                
                while (!socket.isClosed) {
                    val messageData = input.readLine()
                    if (messageData != null) {
                        parseAndEmitMessage(peerHandle, messageData)
                    }
                }
            } catch (e: Exception) {
                Log.e(TAG, "Error handling server connection", e)
            } finally {
                socket.close()
            }
        }
    }
    
    private fun parseAndEmitMessage(peerHandle: PeerHandle, messageData: String) {
        try {
            val parts = messageData.split("|", limit = 3)
            if (parts.size >= 3) {
                val messageType = MessageType.valueOf(parts[0])
                val payload = parts[2]
                
                when (messageType) {
                    MessageType.CHUNK_START -> handleChunkStart(peerHandle, payload)
                    MessageType.CHUNK_DATA -> handleChunkData(peerHandle, payload)
                    MessageType.CHUNK_END -> handleChunkEnd(peerHandle, payload)
                    else -> {
                        // Regular message
                        val directMessage = DirectMessage(
                            fromPeer = peerHandle,
                            toPeer = null,
                            messageType = messageType,
                            payload = payload.toByteArray()
                        )
                        _directMessages.tryEmit(directMessage)
                    }
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error parsing message from peer: $peerHandle", e)
        }
    }
    
    private fun handleChunkStart(peerHandle: PeerHandle, payload: String) {
        try {
            val parts = payload.split("|")
            if (parts.size >= 4) {
                val messageId = parts[0]
                val originalMessageType = MessageType.valueOf(parts[1])
                val totalSize = parts[2].toInt()
                val totalChunks = parts[3].toInt()
                
                val chunkedMessage = ChunkedMessage(
                    messageId = messageId,
                    originalMessageType = originalMessageType,
                    totalSize = totalSize
                )
                
                messageBuffer[messageId] = chunkedMessage
                Log.d(TAG, "Started receiving chunked message: $messageId (${totalSize} bytes, ${totalChunks} chunks)")
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error handling chunk start from peer: $peerHandle", e)
        }
    }
    
    private fun handleChunkData(peerHandle: PeerHandle, payload: String) {
        try {
            val parts = payload.split("|", limit = 3)
            if (parts.size >= 3) {
                val messageId = parts[0]
                val chunkIndex = parts[1].toInt()
                val chunkData = parts[2].toByteArray()
                
                val chunkedMessage = messageBuffer[messageId]
                if (chunkedMessage != null) {
                    chunkedMessage.chunks[chunkIndex] = chunkData
                    Log.v(TAG, "Received chunk $chunkIndex for message: $messageId")
                } else {
                    Log.w(TAG, "Received chunk for unknown message: $messageId")
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error handling chunk data from peer: $peerHandle", e)
        }
    }
    
    private fun handleChunkEnd(peerHandle: PeerHandle, payload: String) {
        try {
            val parts = payload.split("|")
            if (parts.size >= 2) {
                val messageId = parts[0]
                val expectedChunks = parts[1].toInt()
                
                val chunkedMessage = messageBuffer.remove(messageId)
                if (chunkedMessage != null && chunkedMessage.chunks.size == expectedChunks) {
                    // Reassemble the complete message
                    val completePayload = ByteArray(chunkedMessage.totalSize)
                    var offset = 0
                    
                    for (chunkIndex in 0 until expectedChunks) {
                        val chunk = chunkedMessage.chunks[chunkIndex]
                        if (chunk != null) {
                            chunk.copyInto(completePayload, offset)
                            offset += chunk.size
                        }
                    }
                    
                    val directMessage = DirectMessage(
                        fromPeer = peerHandle,
                        toPeer = null,
                        messageType = chunkedMessage.originalMessageType,
                        payload = completePayload
                    )
                    
                    _directMessages.tryEmit(directMessage)
                    Log.d(TAG, "Successfully reassembled message: $messageId (${completePayload.size} bytes)")
                } else {
                    Log.w(TAG, "Failed to reassemble message: $messageId (missing chunks)")
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error handling chunk end from peer: $peerHandle", e)
        }
    }
    
    fun sendDirectMessage(toPeer: PeerHandle, messageType: MessageType, payload: ByteArray): Boolean {
        val socket = peerSockets[toPeer]
        if (socket == null || socket.isClosed) {
            Log.w(TAG, "No direct connection to peer: $toPeer")
            return false
        }
        
        return if (payload.size <= CHUNK_SIZE) {
            // Send small messages directly
            sendSingleMessage(socket, messageType, payload)
        } else {
            // Send large messages in chunks
            sendChunkedMessage(socket, messageType, payload)
        }
    }
    
    private fun sendSingleMessage(socket: Socket, messageType: MessageType, payload: ByteArray): Boolean {
        return try {
            val output = BufferedWriter(OutputStreamWriter(socket.getOutputStream()))
            val message = "${messageType.name}|${System.currentTimeMillis()}|${String(payload)}\n"
            output.write(message)
            output.flush()
            true
        } catch (e: Exception) {
            Log.e(TAG, "Failed to send single message", e)
            false
        }
    }
    
    private fun sendChunkedMessage(socket: Socket, messageType: MessageType, payload: ByteArray): Boolean {
        return try {
            val messageId = "${System.currentTimeMillis()}-${payload.hashCode()}"
            val totalChunks = (payload.size + CHUNK_SIZE - 1) / CHUNK_SIZE
            val output = BufferedWriter(OutputStreamWriter(socket.getOutputStream()))
            
            Log.d(TAG, "Sending large message: ${payload.size} bytes in $totalChunks chunks")
            
            // Send start chunk with metadata
            val startPayload = "$messageId|${messageType.name}|${payload.size}|$totalChunks"
            val startMessage = "${MessageType.CHUNK_START.name}|${System.currentTimeMillis()}|$startPayload\n"
            output.write(startMessage)
            output.flush()
            
            // Send data chunks
            for (chunkIndex in 0 until totalChunks) {
                val offset = chunkIndex * CHUNK_SIZE
                val chunkSize = minOf(CHUNK_SIZE, payload.size - offset)
                val chunk = payload.sliceArray(offset until offset + chunkSize)
                
                val chunkPayload = "$messageId|$chunkIndex|${String(chunk)}"
                val chunkMessage = "${MessageType.CHUNK_DATA.name}|${System.currentTimeMillis()}|$chunkPayload\n"
                output.write(chunkMessage)
                output.flush()
                
                // Small delay between chunks to prevent overwhelming the receiver
                //potential issues
                Thread.sleep(10)
            }
            
            // Send end chunk
            val endPayload = "$messageId|$totalChunks"
            val endMessage = "${MessageType.CHUNK_END.name}|${System.currentTimeMillis()}|$endPayload\n"
            output.write(endMessage)
            output.flush()
            
            Log.d(TAG, "Completed sending chunked message: $messageId")
            true
        } catch (e: Exception) {
            Log.e(TAG, "Failed to send chunked message", e)
            false
        }
    }
    
    fun broadcastDirectMessage(messageType: MessageType, payload: ByteArray) {
        peerSockets.keys.forEach { peerHandle ->
            sendDirectMessage(peerHandle, messageType, payload)
        }
    }
    
    fun getConnectedPeers(): List<PeerHandle> {
        return peerSockets.keys.filter { peerHandle ->
            peerSockets[peerHandle]?.isConnected == true
        }
    }
    
    fun disconnectPeer(peerHandle: PeerHandle) {
        networkCallbacks[peerHandle]?.let { callback ->
            connectivityManager.unregisterNetworkCallback(callback)
        }
        
        peerSockets.remove(peerHandle)?.close()
        serverSocket.remove(peerHandle)?.close()
        peerNetworks.remove(peerHandle)
        networkCallbacks.remove(peerHandle)
        
        _peerConnections.tryEmit(PeerConnectionEvent.Disconnected(peerHandle))
    }
    
    fun disconnectAll() {
        networkCallbacks.values.forEach { callback ->
            connectivityManager.unregisterNetworkCallback(callback)
        }
        
        peerSockets.values.forEach { it.close() }
        serverSocket.values.forEach { it.close() }
        
        peerSockets.clear()
        serverSocket.clear()
        peerNetworks.clear()
        networkCallbacks.clear()
    }
}