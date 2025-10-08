package github.leavesczy.wifip2p.aware

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import github.leavesczy.wifip2p.BaseActivity
import github.leavesczy.wifip2p.R
import kotlinx.coroutines.launch
import java.math.BigInteger
import kotlin.random.Random

@RequiresApi(Build.VERSION_CODES.Q)
class WifiAwareActivity : BaseActivity() {
    
    private lateinit var wifiAwareHelper: WifiAwareHelper
    private lateinit var directCommHandler: DirectCommunicationHandler
    private lateinit var meshCryptoProtocol: MeshCryptoProtocol
    
    private val tvStatus by lazy { findViewById<TextView>(R.id.tvWifiAwareStatus) }
    private val tvPeers by lazy { findViewById<TextView>(R.id.tvPeers) }
    private val tvMessages by lazy { findViewById<TextView>(R.id.tvMessages) }
    private val btnConnect by lazy { findViewById<Button>(R.id.btnConnectWifiAware) }
    private val btnDisconnect by lazy { findViewById<Button>(R.id.btnDisconnectWifiAware) }
    private val btnStartMixing by lazy { findViewById<Button>(R.id.btnStartMixing) }
    private val btnSendMessage by lazy { findViewById<Button>(R.id.btnSendTestMessage) }
    
    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { permissions ->
        val allGranted = permissions.values.all { it }
        if (allGranted) {
            initializeWifiAware()
        } else {
            showToast("Permissions required for WiFi Aware")
        }
    }
    
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        
        supportActionBar?.title = "WiFi Aware Mesh"
        
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            tvStatus.text = "WiFi Aware requires Android 10+ (API 29+)"
            return
        }
        
        initializeComponents()
        setupEventListeners()
        checkPermissions()
    }
    
    private fun initializeComponents() {
        val connectivityManager = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        
        wifiAwareHelper = WifiAwareHelper(this)
        directCommHandler = DirectCommunicationHandler(connectivityManager, lifecycleScope)
        meshCryptoProtocol = MeshCryptoProtocol(wifiAwareHelper, directCommHandler, lifecycleScope)
    }
    
    private fun setupEventListeners() {
        btnConnect.setOnClickListener {
            if (wifiAwareHelper.isWifiAwareSupported()) {
                connectToWifiAware()
            } else {
                showToast("WiFi Aware not supported on this device")
            }
        }
        
        btnDisconnect.setOnClickListener {
            disconnectWifiAware()
        }
        
        btnStartMixing.setOnClickListener {
            startMixingDemo()
        }
        
        btnSendMessage.setOnClickListener {
            sendTestMessage()
        }
        
        // Collect WiFi Aware events
        lifecycleScope.launch {
            wifiAwareHelper.connectionState.collect { state ->
                updateConnectionStatus(state)
            }
        }
        
        lifecycleScope.launch {
            wifiAwareHelper.peers.collect { peer ->
                updatePeersList()
                
                // Request direct connection for new peers
                peer.networkSpecifier?.let { spec ->
                    directCommHandler.requestDirectConnection(peer.peerHandle, spec)
                }
            }
        }
        
        lifecycleScope.launch {
            wifiAwareHelper.messages.collect { message ->
                updateMessagesLog("WiFi Aware: ${String(message.message)}")
            }
        }
        
        lifecycleScope.launch {
            directCommHandler.directMessages.collect { message ->
                updateMessagesLog("Direct: ${message.messageType} from ${message.fromPeer}")
            }
        }
        
        lifecycleScope.launch {
            directCommHandler.peerConnections.collect { event ->
                when (event) {
                    is DirectCommunicationHandler.PeerConnectionEvent.Connected -> {
                        updateMessagesLog("Direct connection established with ${event.peerHandle}")
                        updatePeersList()
                    }
                    is DirectCommunicationHandler.PeerConnectionEvent.Disconnected -> {
                        updateMessagesLog("Direct connection lost with ${event.peerHandle}")
                        updatePeersList()
                    }
                    is DirectCommunicationHandler.PeerConnectionEvent.Failed -> {
                        updateMessagesLog("Direct connection failed: ${event.error}")
                    }
                }
            }
        }
        
        lifecycleScope.launch {
            meshCryptoProtocol.protocolEvents.collect { event ->
                when (event) {
                    is MeshCryptoProtocol.ProtocolEvent.Initialized -> {
                        updateMessagesLog("Cryptographic protocol initialized")
                    }
                    is MeshCryptoProtocol.ProtocolEvent.ParticipantJoined -> {
                        updateMessagesLog("Participant joined: ${event.peerHandle}")
                    }
                    is MeshCryptoProtocol.ProtocolEvent.PhaseChanged -> {
                        updateMessagesLog("Protocol phase: ${event.newPhase}")
                        updateMixingButtonState(event.newPhase)
                    }
                    is MeshCryptoProtocol.ProtocolEvent.Error -> {
                        updateMessagesLog("Protocol error: ${event.message}")
                    }
                    else -> {
                        updateMessagesLog("Protocol event: $event")
                    }
                }
            }
        }
        
        lifecycleScope.launch {
            meshCryptoProtocol.decryptedResults.collect { result ->
                updateMessagesLog("Decrypted: ${result.originalMessage} (index: ${result.messageIndex})")
            }
        }
    }
    
    private fun checkPermissions() {
        val requiredPermissions = mutableListOf<String>().apply {
            add(Manifest.permission.ACCESS_WIFI_STATE)
            add(Manifest.permission.CHANGE_WIFI_STATE)
            
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                add(Manifest.permission.NEARBY_WIFI_DEVICES)
            } else {
                add(Manifest.permission.ACCESS_FINE_LOCATION)
            }
        }
        
        val missingPermissions = requiredPermissions.filter { permission ->
            ContextCompat.checkSelfPermission(this, permission) != PackageManager.PERMISSION_GRANTED
        }
        
        if (missingPermissions.isNotEmpty()) {
            permissionLauncher.launch(missingPermissions.toTypedArray())
        } else {
            initializeWifiAware()
        }
    }
    
    private fun initializeWifiAware() {
        if (wifiAwareHelper.isWifiAwareSupported()) {
            tvStatus.text = "WiFi Aware supported - Ready to connect"
            btnConnect.isEnabled = true
        } else {
            tvStatus.text = "WiFi Aware not supported on this device"
            btnConnect.isEnabled = false
        }
    }
    
    private fun connectToWifiAware() {
        btnConnect.isEnabled = false
        tvStatus.text = "Connecting to WiFi Aware..."
        
        wifiAwareHelper.attachToWifiAware()
        meshCryptoProtocol.initializeProtocol()
    }
    
    private fun disconnectWifiAware() {
        wifiAwareHelper.disconnect()
        directCommHandler.disconnectAll()
        
        btnConnect.isEnabled = true
        btnDisconnect.isEnabled = false
        btnStartMixing.isEnabled = false
        btnSendMessage.isEnabled = false
        
        tvStatus.text = "Disconnected"
        tvPeers.text = "Peers: 0"
        tvMessages.text = "Messages:\n"
    }
    
    private fun updateConnectionStatus(state: WifiAwareHelper.ConnectionState) {
        when (state) {
            is WifiAwareHelper.ConnectionState.Connecting -> {
                tvStatus.text = "Connecting..."
                btnConnect.isEnabled = false
            }
            is WifiAwareHelper.ConnectionState.Connected -> {
                tvStatus.text = "Connected to WiFi Aware"
                btnConnect.isEnabled = false
                btnDisconnect.isEnabled = true
                btnSendMessage.isEnabled = true
            }
            is WifiAwareHelper.ConnectionState.Disconnected -> {
                tvStatus.text = "Disconnected"
                btnConnect.isEnabled = true
                btnDisconnect.isEnabled = false
                btnStartMixing.isEnabled = false
                btnSendMessage.isEnabled = false
            }
            is WifiAwareHelper.ConnectionState.Error -> {
                tvStatus.text = "Error: ${state.message}"
                btnConnect.isEnabled = true
                btnDisconnect.isEnabled = false
            }
        }
    }
    
    private fun updatePeersList() {
        val awarePeers = wifiAwareHelper.getConnectedPeers()
        val directPeers = directCommHandler.getConnectedPeers()
        
        val peerText = buildString {
            append("WiFi Aware Peers: ${awarePeers.size}\n")
            append("Direct Connections: ${directPeers.size}\n")
            append("Protocol Participants: ${meshCryptoProtocol.getParticipantCount()}")
        }
        
        tvPeers.text = peerText
    }
    
    private fun updateMessagesLog(message: String) {
        val currentText = tvMessages.text.toString()
        val newText = "$currentText\n$message"
        
        // Keep only last 20 lines
        val lines = newText.split("\n")
        val limitedLines = if (lines.size > 20) {
            listOf("Messages:") + lines.takeLast(19)
        } else {
            lines
        }
        
        tvMessages.text = limitedLines.joinToString("\n")
    }
    
    private fun updateMixingButtonState(phase: MeshCryptoProtocol.ProtocolPhase) {
        btnStartMixing.isEnabled = phase == MeshCryptoProtocol.ProtocolPhase.READY_FOR_MIXING
        
        btnStartMixing.text = when (phase) {
            MeshCryptoProtocol.ProtocolPhase.READY_FOR_MIXING -> "Start Mixing"
            MeshCryptoProtocol.ProtocolPhase.MIXING_PHASE -> "Mixing..."
            MeshCryptoProtocol.ProtocolPhase.DECRYPTION_PHASE -> "Decrypting..."
            MeshCryptoProtocol.ProtocolPhase.COMPLETED -> "Mix Complete"
            else -> "Not Ready"
        }
    }
    
    private fun startMixingDemo() {
        if (!meshCryptoProtocol.isReadyForMixing()) {
            showToast("Protocol not ready for mixing")
            return
        }
        
        // Generate test messages for mixing
        val testMessages = (1..1000).map {
            BigInteger.valueOf(Random.nextLong(1000, 9999))
        }
        
        updateMessagesLog("Starting mixing with ${testMessages.size} messages")
        meshCryptoProtocol.startMixingRound(testMessages)
    }
    
    private fun sendTestMessage() {
        val peers = wifiAwareHelper.getConnectedPeers()
        if (peers.isNotEmpty()) {
            val message = "Hello from WiFi Aware! ${System.currentTimeMillis()}"
            val success = wifiAwareHelper.sendMessage(peers.first().peerHandle, message.toByteArray())
            
            if (success) {
                updateMessagesLog("Sent: $message")
            } else {
                updateMessagesLog("Failed to send message")
            }
        } else {
            showToast("No peers connected")
        }
    }
    
    override fun onDestroy() {
        super.onDestroy()
        try {
            wifiAwareHelper.disconnect()
        } catch (e: UninitializedPropertyAccessException) {
            // wifiAwareHelper was not initialized, nothing to disconnect
        }
        try {
            directCommHandler.disconnectAll()
        } catch (e: UninitializedPropertyAccessException) {
            // directCommHandler was not initialized, nothing to disconnect
        }
    }
}