package com.sesame.app.data

import android.content.Context
import java.io.File

/**
 * Bundled EYL5 `ksud` builds compiled with the Samsung `android14-6.1_kernelsu.ko`
 * (`CONFIG_KSU_SAMSUNG_DEFEX=y`, empty `__versions`) embedded.
 */
enum class BundledKsudVariant(
    val id: String,
    val label: String,
    val assetPath: String?,
    val managerPackage: String?,
) {
    AUTO(
        id = "auto",
        label = "Installed manager (default)",
        assetPath = null,
        managerPackage = null,
    ),
    KERNELSU_3_3_2(
        id = "kernelsu-v3.3.2",
        label = "KernelSU v3.3.2 (EYL5)",
        assetPath = "ksud/ksud-kernelsu-v3.3.2",
        managerPackage = "me.weishu.kernelsu",
    ),
    KERNELSU_NEXT_3_4_2(
        id = "kernelsu-next-v3.4.2",
        label = "KernelSU-Next v3.4.2 (EYL5)",
        assetPath = "ksud/ksud-kernelsu-next-v3.4.2",
        managerPackage = "com.rifsxd.ksunext",
    ),
    BAKASU_1_0_0(
        id = "bakasu-v1.0.0",
        label = "BakaSU v1.0.0 (EYL5)",
        assetPath = "ksud/ksud-bakasu-v1.0.0",
        managerPackage = "org.bakasu.bakasu",
    ),
    CUSTOM(
        id = "custom",
        label = "Custom file (from device)",
        assetPath = null,
        managerPackage = null,
    ),
    ;

    companion object {
        const val CUSTOM_FILENAME = "custom_ksud"

        fun fromId(id: String?): BundledKsudVariant =
            when {
                id != null && id.startsWith("custom:") -> CUSTOM
                else -> entries.firstOrNull { it.id == id } ?: AUTO
            }

        fun customPathOf(id: String?): String? =
            if (id != null && id.startsWith("custom:")) id.removePrefix("custom:").takeIf { it.isNotBlank() } else null

        fun customFile(context: Context): File =
            File(context.getExternalFilesDir(null) ?: context.filesDir, CUSTOM_FILENAME)

        fun copyTo(context: Context, variant: BundledKsudVariant, dest: File): Boolean {
            val path = variant.assetPath ?: return false
            return runCatching {
                context.assets.open(path).use { input ->
                    dest.outputStream().use { output -> input.copyTo(output) }
                }
                true
            }.getOrDefault(false)
        }
    }
}
