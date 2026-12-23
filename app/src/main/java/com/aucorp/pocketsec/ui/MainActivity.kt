package com.aucorp.pocketsec.ui

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import com.aucorp.pocketsec.PocketSecApp

/**
 * Entry activity hosting the pure Material 3 PocketSec application root.
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val container = (application as PocketSecApp).container
        setContent {
            PocketSecAppRoot(container = container)
        }
    }
}
