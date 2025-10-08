package github.leavesczy.wifip2p.aware

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.NetworkSpecifier
import android.net.wifi.aware.*
import android.os.Build
import android.util.Log
import androidx.annotation.RequiresApi
import androidx.annotation.RequiresPermission
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow

@RequiresApi(Build.VERSION_CODES.O)
class WifiAwareHelper(private val context: Context) {
    
    companion object {
        private const val TAG = "WifiAwareManager"
        private const val SERVICE_NAME = "SecureMixNet"
        private const val CRYPTO_PROTOCOL_PORT = 8888
    }
    
    private var wifiAwareSession: WifiAwareSession? = null
    private var discoverySession: DiscoverySession? = null
    private var publishSession: PublishDiscoverySession? = null
    private var subscribeSession: SubscribeDiscoverySession? = null
    
    private val _peers = MutableSharedFlow<WifiAwarePeer>()
    val peers: SharedFlow<WifiAwarePeer> = _peers
    
    private val _messages = MutableSharedFlow<WifiAwareMessage>()
    val messages: SharedFlow<WifiAwareMessage> = _messages
    
    private val _connectionState = MutableSharedFlow<ConnectionState>()
    val connectionState: SharedFlow<ConnectionState> = _connectionState
    
    private val connectedPeers = mutableMapOf<PeerHandle, WifiAwarePeer>()
    
    sealed class ConnectionState {
        object Disconnected : ConnectionState()
        object Connecting : ConnectionState()
        object Connected : ConnectionState()
        data class Error(val message: String) : ConnectionState()
    }
    
    data class WifiAwarePeer(
        val peerHandle: PeerHandle,
        val serviceSpecificInfo: ByteArray? = null,
        val matchFilter: List<ByteArray>? = null,
        var networkSpecifier: NetworkSpecifier? = null,
        var isConnected: Boolean = false
    )
    
    data class WifiAwareMessage(
        val fromPeer: PeerHandle,
        val message: ByteArray,
        val messageId: Int
    )
    
    fun isWifiAwareSupported(): Boolean {
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
               context.packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI_AWARE) &&
               checkPermissions()
    }
    
    private fun checkPermissions(): Boolean {
        val permissions = arrayOf(
            Manifest.permission.ACCESS_WIFI_STATE,
            Manifest.permission.CHANGE_WIFI_STATE,
            Manifest.permission.ACCESS_FINE_LOCATION
        )
        
        return permissions.all { permission ->
            ContextCompat.checkSelfPermission(context, permission) == PackageManager.PERMISSION_GRANTED
        }
    }
    
    fun attachToWifiAware() {
        if (!isWifiAwareSupported()) {
            _connectionState.tryEmit(ConnectionState.Error("WiFi Aware not supported"))
            return
        }
        
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            _connectionState.tryEmit(ConnectionState.Error("WiFi Aware requires API 26+"))
            return
        }
        
        val wifiAwareManager = context.getSystemService(Context.WIFI_AWARE_SERVICE) as? WifiAwareManager
        if (wifiAwareManager == null) {
            _connectionState.tryEmit(ConnectionState.Error("WiFi Aware service not available"))
            return
        }
        
        _connectionState.tryEmit(ConnectionState.Connecting)
        
        val attachCallback = object : AttachCallback() {
            @RequiresPermission(allOf = [Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.NEARBY_WIFI_DEVICES])
            override fun onAttached(session: WifiAwareSession) {
                Log.d(TAG, "WiFi Aware attached successfully")
                wifiAwareSession = session
                _connectionState.tryEmit(ConnectionState.Connected)
                
                // Start both publishing and subscribing
                startPublishing()
                startSubscribing()
            }
            
            override fun onAttachFailed() {
                Log.e(TAG, "WiFi Aware attach failed")
                _connectionState.tryEmit(ConnectionState.Error("Failed to attach to WiFi Aware"))
            }
        }
        
        wifiAwareManager.attach(attachCallback, null)
    }

    @RequiresPermission(allOf = [Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.NEARBY_WIFI_DEVICES])
    private fun startPublishing() {
        val publishConfig = PublishConfig.Builder()
            .setServiceName(SERVICE_NAME)
            .setServiceSpecificInfo("CryptoNode".toByteArray())
            .setMatchFilter(listOf("version=1.0".toByteArray()))
            .build()
        
        val publishCallback = object : DiscoverySessionCallback() {
            override fun onPublishStarted(session: PublishDiscoverySession) {
                Log.d(TAG, "Publishing started")
                publishSession = session
                discoverySession = session
            }
            
            override fun onServiceDiscovered(peerHandle: PeerHandle, serviceSpecificInfo: ByteArray?, matchFilter: List<ByteArray>?) {
                Log.d(TAG, "Service discovered from peer: $peerHandle")
                
                val peer = WifiAwarePeer(peerHandle, serviceSpecificInfo, matchFilter)
                connectedPeers[peerHandle] = peer
                _peers.tryEmit(peer)
                
                // Send initial handshake message
                val handshakeMessage = createHandshakeMessage()
                publishSession?.sendMessage(peerHandle, 1, handshakeMessage)
            }
            
            override fun onMessageReceived(peerHandle: PeerHandle, message: ByteArray) {
                Log.d(TAG, "Message received from peer: $peerHandle")
                _messages.tryEmit(WifiAwareMessage(peerHandle, message, 0))
            }
            
            override fun onSessionConfigFailed() {
                Log.e(TAG, "Publishing session config failed")
            }
        }

        if (ActivityCompat.checkSelfPermission(
                context,
                Manifest.permission.ACCESS_FINE_LOCATION
            ) != PackageManager.PERMISSION_GRANTED || ActivityCompat.checkSelfPermission(
                context,
                Manifest.permission.NEARBY_WIFI_DEVICES
            ) != PackageManager.PERMISSION_GRANTED
        ) {
            // TODO: Consider calling
            //    ActivityCompat#requestPermissions
            // here to request the missing permissions, and then overriding
            //   public void onRequestPermissionsResult(int requestCode, String[] permissions,
            //                                          int[] grantResults)
            // to handle the case where the user grants the permission. See the documentation
            // for ActivityCompat#requestPermissions for more details.
            return
        }
        wifiAwareSession?.publish(publishConfig, publishCallback, null)
    }
    
    @RequiresPermission(allOf = [Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.NEARBY_WIFI_DEVICES])
    private fun startSubscribing() {
        val subscribeConfig = SubscribeConfig.Builder()
            .setServiceName(SERVICE_NAME)
            .setServiceSpecificInfo("CryptoNode".toByteArray())
            .setMatchFilter(listOf("version=1.0".toByteArray()))
            .build()
        
        val subscribeCallback = object : DiscoverySessionCallback() {
            override fun onSubscribeStarted(session: SubscribeDiscoverySession) {
                Log.d(TAG, "Subscribing started")
                subscribeSession = session
                if (discoverySession == null) {
                    discoverySession = session
                }
            }
            
            override fun onServiceDiscovered(peerHandle: PeerHandle, serviceSpecificInfo: ByteArray?, matchFilter: List<ByteArray>?) {
                Log.d(TAG, "Service discovered from peer: $peerHandle")
                
                val peer = WifiAwarePeer(peerHandle, serviceSpecificInfo, matchFilter)
                connectedPeers[peerHandle] = peer
                _peers.tryEmit(peer)
                
                // Send initial handshake message
                val handshakeMessage = createHandshakeMessage()
                subscribeSession?.sendMessage(peerHandle, 1, handshakeMessage)
            }
            
            override fun onMessageReceived(peerHandle: PeerHandle, message: ByteArray) {
                Log.d(TAG, "Message received from peer: $peerHandle")
                _messages.tryEmit(WifiAwareMessage(peerHandle, message, 0))
            }
            
            override fun onSessionConfigFailed() {
                Log.e(TAG, "Subscribing session config failed")
            }
        }

        if (ActivityCompat.checkSelfPermission(
                context,
                Manifest.permission.ACCESS_FINE_LOCATION
            ) != PackageManager.PERMISSION_GRANTED || ActivityCompat.checkSelfPermission(
                context,
                Manifest.permission.NEARBY_WIFI_DEVICES
            ) != PackageManager.PERMISSION_GRANTED
        ) {
            // TODO: Consider calling
            //    ActivityCompat#requestPermissions
            // here to request the missing permissions, and then overriding
            //   public void onRequestPermissionsResult(int requestCode, String[] permissions,
            //                                          int[] grantResults)
            // to handle the case where the user grants the permission. See the documentation
            // for ActivityCompat#requestPermissions for more details.
            return
        }
        wifiAwareSession?.subscribe(subscribeConfig, subscribeCallback, null)
    }
    
    fun sendMessage(peerHandle: PeerHandle, message: ByteArray): Boolean {
        return try {
            publishSession?.sendMessage(peerHandle, System.currentTimeMillis().toInt(), message)
                ?: subscribeSession?.sendMessage(peerHandle, System.currentTimeMillis().toInt(), message)
                ?: false
            true
        } catch (e: Exception) {
            Log.e(TAG, "Failed to send message", e)
            false
        }
    }
    
    fun broadcastMessage(message: ByteArray) {
        connectedPeers.keys.forEach { peerHandle ->
            sendMessage(peerHandle, message)
        }
    }
    
    fun requestNetworkConnection(peerHandle: PeerHandle) {
        val peer = connectedPeers[peerHandle] ?: return
        
        val networkSpecifier = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val session = discoverySession ?: publishSession ?: subscribeSession
            if (session != null) {
                WifiAwareNetworkSpecifier.Builder(session, peerHandle)
                    .setPskPassphrase("SecureMixNet2024")
                    .setPort(CRYPTO_PROTOCOL_PORT)
                    .build()
            } else {
                Log.e(TAG, "No active discovery session for network connection")
                return
            }
        } else {
            return // WiFi Aware data path requires API 29+
        }
        
        peer.networkSpecifier = networkSpecifier
        
        // Here you would use ConnectivityManager to request network
        // This enables direct IP communication between peers
        Log.d(TAG, "Network connection requested for peer: $peerHandle")
    }
    
    private fun createHandshakeMessage(): ByteArray {
        val deviceInfo = mapOf(
            "deviceId" to android.os.Build.MODEL,
            "protocolVersion" to "1.0",
            "cryptoCapabilities" to "ECC,ElGamal,SecretSharing"
        )
        
        return deviceInfo.toString().toByteArray()
    }
    
    fun getConnectedPeers(): List<WifiAwarePeer> {
        return connectedPeers.values.toList()
    }
    
    fun disconnect() {
        publishSession?.close()
        subscribeSession?.close()
        discoverySession?.close()
        wifiAwareSession?.close()
        
        publishSession = null
        subscribeSession = null
        discoverySession = null
        wifiAwareSession = null
        
        connectedPeers.clear()
        _connectionState.tryEmit(ConnectionState.Disconnected)
        
        Log.d(TAG, "WiFi Aware disconnected")
    }
}