package com.xzs.oneclick

import android.app.Activity
import android.graphics.Typeface
import android.os.Bundle
import android.text.method.ScrollingMovementMethod
import android.util.Log
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException

class MainActivity : Activity() {
    companion object {
        private const val TAG = "XzsRoot"
        private const val EXPLOIT_BIN = "xzs-temproot-3.18.31"
        private const val ROOTD_BIN = "xzs-rootd"
        private const val ROOTD_PORT = 31337
    }

    private lateinit var statusView: TextView
    private lateinit var logView: TextView
    private lateinit var cmdEdit: EditText
    private lateinit var rootButton: Button
    private lateinit var runButton: Button
    private lateinit var appFilesDir: File

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        appFilesDir = filesDir

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 32, 32, 32)
        }

        val title = TextView(this).apply {
            text = "Xperia XZs 一键临时 Root\nSO-03J / 41.2.B.0.227 / 3.18.31"
            textSize = 18f
            typeface = Typeface.DEFAULT_BOLD
        }
        root.addView(title)

        statusView = TextView(this).apply {
            text = "状态：未提权"
            textSize = 15f
            setPadding(0, 16, 0, 16)
        }
        root.addView(statusView)

        rootButton = Button(this).apply {
            text = "一键提权"
            textSize = 16f
            isEnabled = false
            setOnClickListener { startExploit() }
        }
        root.addView(rootButton)

        cmdEdit = EditText(this).apply {
            hint = "root 命令，例如 id"
            setText("id")
            setSingleLine(true)
        }
        root.addView(cmdEdit)

        runButton = Button(this).apply {
            text = "以 root 执行"
            isEnabled = false
            setOnClickListener { runAsRoot(cmdEdit.text.toString()) }
        }
        root.addView(runButton)

        val scroll = ScrollView(this)
        logView = TextView(this).apply {
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
            movementMethod = ScrollingMovementMethod()
            setPadding(0, 16, 0, 0)
        }
        scroll.addView(logView)
        root.addView(
            scroll,
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1.0f)
        )

        setContentView(root)

        Thread {
            try {
                copyAsset(EXPLOIT_BIN)
                copyAsset(ROOTD_BIN)
                runOnUiThread {
                    rootButton.isEnabled = true
                    if (intent.getBooleanExtra("auto_run", false)) {
                        startExploit()
                    }
                }
            } catch (e: Exception) {
                appendLog("[!] prepare failed: $e")
                runOnUiThread { statusView.text = "状态：准备失败" }
            }
        }.start()
    }

    @Throws(Exception::class)
    private fun copyAsset(name: String) {
        val out = File(appFilesDir, name)
        getAssets().open(name).use { input: InputStream ->
            FileOutputStream(out).use { output ->
                val buf = ByteArray(8192)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    output.write(buf, 0, n)
                }
            }
        }
        if (!out.setExecutable(true, false)) {
            Log.w(TAG, "setExecutable failed for $out")
        }
    }

    private fun setStatus(text: String) {
        Log.i(TAG, text)
        runOnUiThread { statusView.text = text }
    }

    private fun appendLog(line: String) {
        Log.i(TAG, line)
        runOnUiThread {
            logView.append(line)
            logView.append("\n")
        }
    }

    private fun startExploit() {
        rootButton.isEnabled = false
        runButton.isEnabled = false
        logView.text = ""
        setStatus("状态：正在提权，请勿操作...")

        Thread {
            try {
                val bin = File(appFilesDir, EXPLOIT_BIN).absolutePath
                val pb = ProcessBuilder(bin, "--dir", appFilesDir.absolutePath)
                pb.redirectErrorStream(true)
                val p = pb.start()
                p.inputStream.bufferedReader(Charsets.UTF_8).use { br ->
                    while (true) {
                        val line = br.readLine() ?: break
                        appendLog(line)
                    }
                }
                val rc = p.waitFor()
                appendLog("[*] exploit exit code: $rc")
            } catch (e: Exception) {
                appendLog("[!] exploit launch failed: $e")
                Log.e(TAG, "exploit launch failed", e)
            }

            // Wait for xzs-rootd to come up and verify root through it.
            val verify = runViaRootd("id", 5000)
            appendLog("[*] rootd verify: ${verify.trim()}")
            val rootOk = verify.contains("uid=0(root)")

            runOnUiThread {
                statusView.text = if (rootOk)
                    "状态：临时 Root 已就绪（重启后失效）"
                else
                    "状态：提权失败，请查看日志"
                rootButton.isEnabled = true
                runButton.isEnabled = rootOk
            }
        }.start()
    }

    private fun runAsRoot(command: String) {
        val cmd = command.trim()
        if (cmd.isEmpty()) return
        runButton.isEnabled = false
        Thread {
            val out = runViaRootd(cmd, 5000)
            appendLog("$ $cmd")
            appendLog(out.trim())
            runOnUiThread { runButton.isEnabled = true }
        }.start()
    }

    private fun runViaRootd(command: String, timeoutMs: Int): String {
        val out = StringBuilder()
        var s: Socket? = null
        try {
            val deadline = System.currentTimeMillis() + timeoutMs
            var last: Exception? = null
            while (System.currentTimeMillis() < deadline) {
                try {
                    s = Socket()
                    s.connect(InetSocketAddress("127.0.0.1", ROOTD_PORT), 1000)
                    break
                } catch (e: Exception) {
                    last = e
                    try { s?.close() } catch (_: Exception) {}
                    s = null
                    Thread.sleep(250)
                }
            }
            if (s == null) {
                return "[rootd not reachable: $last]"
            }
            s.soTimeout = 4000
            val os = s.getOutputStream()
            os.write((command + "\nexit\n").toByteArray(Charsets.UTF_8))
            os.flush()
            val input = s.getInputStream()
            val buf = ByteArray(4096)
            while (true) {
                val n = try {
                    input.read(buf)
                } catch (_: SocketTimeoutException) {
                    break
                }
                if (n <= 0) break
                out.append(String(buf, 0, n, Charsets.UTF_8))
            }
        } catch (e: Exception) {
            out.append("[rootd error: ").append(e).append("]")
        } finally {
            try { s?.close() } catch (_: Exception) {}
        }
        return out.toString()
    }
}
