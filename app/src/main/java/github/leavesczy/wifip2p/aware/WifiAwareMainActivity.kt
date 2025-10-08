package github.leavesczy.wifip2p.aware

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.app.ActivityCompat
import github.leavesczy.wifip2p.BaseActivity
import github.leavesczy.wifip2p.R
import github.leavesczy.wifip2p.receiver.FileReceiverActivity
import github.leavesczy.wifip2p.sender.FileSenderActivity

class WifiAwareMainActivity : BaseActivity() {

    private val requestedPermissions = buildList {
        add(Manifest.permission.INTERNET)
        add(Manifest.permission.ACCESS_WIFI_STATE)
        add(Manifest.permission.CHANGE_WIFI_STATE)
        add(Manifest.permission.ACCESS_NETWORK_STATE)
        add(Manifest.permission.CHANGE_NETWORK_STATE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            add(Manifest.permission.NEARBY_WIFI_DEVICES)
        } else {
            add(Manifest.permission.ACCESS_COARSE_LOCATION)
            add(Manifest.permission.ACCESS_FINE_LOCATION)
        }
    }.toTypedArray()

    private val requestPermissionLaunch = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { permissions ->
        if (permissions.all { it.value }) {
            showToast(message = "All permissions granted")
        } else {
            onPermissionDenied()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_wifi_aware_main)
        
        supportActionBar?.title = "WiFi Communication Options"
        
        setupViews()
        checkWifiAwareSupport()
    }

    private fun setupViews() {
        findViewById<View>(R.id.btnCheckPermission).setOnClickListener {
            requestPermissionLaunch.launch(requestedPermissions)
        }
        
        findViewById<View>(R.id.btnSender).setOnClickListener {
            if (allPermissionGranted()) {
                startActivity(FileSenderActivity::class.java)
            } else {
                onPermissionDenied()
            }
        }
        
        findViewById<View>(R.id.btnReceiver).setOnClickListener {
            if (allPermissionGranted()) {
                startActivity(FileReceiverActivity::class.java)
            } else {
                onPermissionDenied()
            }
        }
        
        findViewById<View>(R.id.btnWifiAware).setOnClickListener {
            if (allPermissionGranted()) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    startActivity(WifiAwareActivity::class.java)
                } else {
                    showToast("WiFi Aware requires Android 10+ (API 29+)")
                }
            } else {
                onPermissionDenied()
            }
        }
    }
    
    private fun checkWifiAwareSupport() {
        val tvWifiAwareInfo = findViewById<TextView>(R.id.tvWifiAwareInfo)
        val btnWifiAware = findViewById<Button>(R.id.btnWifiAware)
        
        when {
            Build.VERSION.SDK_INT < Build.VERSION_CODES.Q -> {
                tvWifiAwareInfo.text = "WiFi Aware requires Android 10+ (API 29+)\nCurrent: API ${Build.VERSION.SDK_INT}"
                btnWifiAware.isEnabled = false
            }
            !packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI_AWARE) -> {
                tvWifiAwareInfo.text = "WiFi Aware hardware not supported on this device"
                btnWifiAware.isEnabled = false
            }
            else -> {
                tvWifiAwareInfo.text = "WiFi Aware supported! Enables direct peer-to-peer mesh communication without going through a central receiver."
                btnWifiAware.isEnabled = true
            }
        }
    }

    private fun onPermissionDenied() {
        showToast(message = "Missing permissions, please grant permissions first")
    }

    private fun allPermissionGranted(): Boolean {
        return requestedPermissions.all {
            ActivityCompat.checkSelfPermission(this, it) == PackageManager.PERMISSION_GRANTED
        }
    }
}