package com.prkshfitness.pshdiet

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.net.http.SslError
import android.os.Bundle
import android.provider.MediaStore
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.SslErrorHandler
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private lateinit var loadingOverlay: LinearLayout
    private var filePathCallback: ValueCallback<Array<Uri>>? = null
    private var cameraPhotoUri: Uri? = null
    private var pendingCaptureOnly: Boolean = false
    private val executor = Executors.newSingleThreadExecutor()

    private val targetUrl: String
        get() {
            val raw = BuildConfig.APP_URL.trim()
            return if (raw.startsWith("https://", ignoreCase = true)) {
                "https://" + raw.substring(8)
            } else {
                "https://psh-diet.onrender.com"
            }
        }

    private val cameraPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        launchImageChooser(includeCamera = granted, captureOnly = pendingCaptureOnly && granted)
    }

    private val fileChooserLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val callback = filePathCallback
        filePathCallback = null
        if (callback == null) return@registerForActivityResult

        if (result.resultCode == Activity.RESULT_OK) {
            val dataUri = result.data?.data
            val clipData = result.data?.clipData
            when {
                clipData != null && clipData.itemCount > 0 -> {
                    val uris = Array(clipData.itemCount) { idx -> clipData.getItemAt(idx).uri }
                    callback.onReceiveValue(uris)
                }
                dataUri != null -> callback.onReceiveValue(arrayOf(dataUri))
                cameraPhotoUri != null -> callback.onReceiveValue(arrayOf(cameraPhotoUri!!))
                else -> callback.onReceiveValue(null)
            }
        } else {
            callback.onReceiveValue(null)
        }
        cameraPhotoUri = null
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = FrameLayout(this).apply {
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            setBackgroundColor(Color.parseColor("#08080A"))
        }

        webView = WebView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
            setBackgroundColor(Color.parseColor("#08080A"))
        }

        loadingOverlay = LinearLayout(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setBackgroundColor(Color.parseColor("#08080A"))

            val spinner = ProgressBar(this@MainActivity).apply {
                isIndeterminate = true
            }
            val label = TextView(this@MainActivity).apply {
                text = "Loading PSH Diet..."
                setTextColor(Color.parseColor("#FAFAFA"))
                textSize = 15f
                setPadding(0, 28, 0, 0)
            }
            addView(spinner)
            addView(label)
        }

        root.addView(webView)
        root.addView(loadingOverlay)
        setContentView(root)

        configureWebView()
        setupBackNavigation()

        if (savedInstanceState != null) {
            webView.restoreState(savedInstanceState)
            loadingOverlay.visibility = View.GONE
        } else {
            webView.loadUrl(targetUrl)
        }

        checkForGitHubUpdate()
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun configureWebView() {
        val settings = webView.settings
        settings.javaScriptEnabled = true
        settings.domStorageEnabled = true
        settings.databaseEnabled = true
        settings.allowFileAccess = true
        settings.cacheMode = WebSettings.LOAD_DEFAULT
        settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
        settings.useWideViewPort = true
        settings.loadWithOverviewMode = true
        settings.mediaPlaybackRequiresUserGesture = false
        settings.javaScriptCanOpenWindowsAutomatically = true

        CookieManager.getInstance().setAcceptCookie(true)
        CookieManager.getInstance().setAcceptThirdPartyCookies(webView, true)

        val appHost = Uri.parse(targetUrl).host.orEmpty()

        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                val uri = request?.url ?: return false
                val host = uri.host.orEmpty()
                if (host.equals(appHost, ignoreCase = true)) {
                    return false
                }
                return try {
                    startActivity(Intent(Intent.ACTION_VIEW, uri))
                    true
                } catch (_: Exception) {
                    false
                }
            }

            override fun onPageFinished(view: WebView?, url: String?) {
                super.onPageFinished(view, url)
                loadingOverlay.visibility = View.GONE
            }

            override fun onReceivedError(
                view: WebView?,
                request: WebResourceRequest?,
                error: WebResourceError?
            ) {
                if (request?.isForMainFrame == true) {
                    loadingOverlay.visibility = View.GONE
                    val detail = "${error?.errorCode ?: ""}: ${error?.description ?: "Network error"}"
                    showErrorScreen("Connection Error", detail)
                }
            }

            override fun onReceivedHttpError(
                view: WebView?,
                request: WebResourceRequest?,
                errorResponse: WebResourceResponse?
            ) {
                if (request?.isForMainFrame == true) {
                    val code = errorResponse?.statusCode ?: 0
                    if (code >= 400) {
                        loadingOverlay.visibility = View.GONE
                        showErrorScreen("Server Error (HTTP $code)", errorResponse?.reasonPhrase ?: "Could not load page")
                    }
                }
            }

            override fun onReceivedSslError(
                view: WebView?,
                handler: SslErrorHandler?,
                error: SslError?
            ) {
                handler?.cancel()
                loadingOverlay.visibility = View.GONE
                showErrorScreen("Secure Connection Error", "SSL error code: ${error?.primaryError ?: "unknown"}")
            }
        }

        webView.webChromeClient = object : WebChromeClient() {
            override fun onProgressChanged(view: WebView?, newProgress: Int) {
                if (newProgress >= 85) {
                    loadingOverlay.visibility = View.GONE
                }
            }

            override fun onShowFileChooser(
                webView: WebView?,
                filePathCallback: ValueCallback<Array<Uri>>?,
                fileChooserParams: FileChooserParams?
            ): Boolean {
                this@MainActivity.filePathCallback?.onReceiveValue(null)
                this@MainActivity.filePathCallback = filePathCallback
                pendingCaptureOnly = fileChooserParams?.isCaptureEnabled == true

                val hasCamera = ContextCompat.checkSelfPermission(
                    this@MainActivity,
                    Manifest.permission.CAMERA
                ) == PackageManager.PERMISSION_GRANTED

                if (hasCamera) {
                    launchImageChooser(includeCamera = true, captureOnly = pendingCaptureOnly)
                } else {
                    cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
                }
                return true
            }
        }
    }

    private fun launchImageChooser(includeCamera: Boolean, captureOnly: Boolean) {
        try {
            var cameraIntent: Intent? = null
            if (includeCamera) {
                val cacheDir = File(cacheDir, "camera").apply { mkdirs() }
                val photoFile = File.createTempFile("psh_meal_", ".jpg", cacheDir)
                val photoUri = FileProvider.getUriForFile(
                    this,
                    "${BuildConfig.APPLICATION_ID}.fileprovider",
                    photoFile
                )
                cameraPhotoUri = photoUri
                cameraIntent = Intent(MediaStore.ACTION_IMAGE_CAPTURE).apply {
                    putExtra(MediaStore.EXTRA_OUTPUT, photoUri)
                    addFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION or Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
            }

            if (captureOnly && cameraIntent != null) {
                fileChooserLauncher.launch(cameraIntent)
                return
            }

            val galleryIntent = Intent(Intent.ACTION_GET_CONTENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "image/*"
            }

            val chooser = Intent(Intent.ACTION_CHOOSER).apply {
                putExtra(Intent.EXTRA_INTENT, galleryIntent)
                putExtra(Intent.EXTRA_TITLE, "Select or Capture Meal Photo")
                if (cameraIntent != null) {
                    putExtra(Intent.EXTRA_INITIAL_INTENTS, arrayOf(cameraIntent))
                }
            }
            fileChooserLauncher.launch(chooser)
        } catch (_: Exception) {
            filePathCallback?.onReceiveValue(null)
            filePathCallback = null
            cameraPhotoUri = null
        }
    }

    private fun checkForGitHubUpdate() {
        val urlStr = BuildConfig.UPDATE_JSON_URL
        if (urlStr.contains("YOUR_GITHUB_USERNAME")) return

        executor.execute {
            try {
                val conn = (URL("$urlStr?t=${System.currentTimeMillis()}").openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = 6000
                    readTimeout = 6000
                    useCaches = false
                }
                if (conn.responseCode != HttpURLConnection.HTTP_OK) {
                    conn.disconnect()
                    return@execute
                }
                val body = conn.inputStream.bufferedReader().use { it.readText() }
                conn.disconnect()

                val json = JSONObject(body)
                val latestCode = json.optInt("latestVersionCode", 0)
                val latestName = json.optString("latestVersionName", "")
                val message = json.optString(
                    "updateMessage",
                    "A new version of PSH Diet is available! Please update the app."
                )
                val updateUrl = json.optString("updateUrl", targetUrl)
                val forceUpdate = json.optBoolean("forceUpdate", false)

                if (latestCode > BuildConfig.VERSION_CODE) {
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) {
                            showUpdateDialog(latestName, message, updateUrl, forceUpdate)
                        }
                    }
                }
            } catch (_: Exception) {
                // Fail silently if offline or GitHub is unreachable
            }
        }
    }

    private fun showUpdateDialog(
        latestName: String,
        message: String,
        updateUrl: String,
        forceUpdate: Boolean
    ) {
        val title = if (latestName.isNotBlank()) "Update Available (v$latestName)" else "Update Available"
        val builder = MaterialAlertDialogBuilder(this)
            .setTitle(title)
            .setMessage(message)
            .setCancelable(!forceUpdate)
            .setPositiveButton("Update Now") { _, _ ->
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(updateUrl)))
                } catch (_: Exception) {}
            }

        if (!forceUpdate) {
            builder.setNegativeButton("Later", null)
        }
        builder.show()
    }

    private fun showErrorScreen(title: String, detail: String) {
        val safeDetail = detail.replace("<", "&lt;").replace(">", "&gt;")
        val html = """
            <!doctype html>
            <html><head><meta name="viewport" content="width=device-width,initial-scale=1">
            <style>
                body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
                background:#08080a;color:#fafafa;font-family:system-ui,sans-serif;padding:24px;text-align:center;}
                .card{max-width:340px;background:#141418;border:1px solid rgba(255,255,255,.1);
                border-radius:22px;padding:28px 22px;}
                h2{margin:0 0 8px;font-size:20px;}
                p{margin:0 0 12px;color:#a1a1aa;font-size:13px;line-height:1.5;word-break:break-word;}
                a{display:inline-block;margin-top:8px;background:#ef4444;color:#fff;text-decoration:none;
                font-weight:800;padding:12px 24px;border-radius:14px;}
            </style></head>
            <body><div class="card">
                <h2>$title</h2>
                <p>$safeDetail</p>
                <p style="font-size:11px;opacity:.7;">URL: $targetUrl</p>
                <a href="$targetUrl">Retry</a>
            </div></body></html>
        """.trimIndent()
        webView.loadDataWithBaseURL(null, html, "text/html", "utf-8", null)
    }

    private fun setupBackNavigation() {
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (webView.canGoBack()) {
                    webView.goBack()
                } else {
                    finish()
                }
            }
        })
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        webView.saveState(outState)
    }

    override fun onDestroy() {
        executor.shutdownNow()
        super.onDestroy()
    }
}