package com.aucorp.pocketsec

import android.app.Application

/**
 * Application entry point owning the lightweight manual [AppContainer].
 */
class PocketSecApp : Application() {

    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(applicationContext)
    }
}
