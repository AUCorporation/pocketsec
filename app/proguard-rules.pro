# PocketSec R8 / ProGuard rules for minified and resource-shrunk release builds.

# Keep attributes required for Kotlin reflection, kotlinx.serialization, and readable stack traces.
-keepattributes *Annotation*, InnerClasses, Signature, SourceFile, LineNumberTable
-keep class kotlin.Metadata { *; }

# Keep Android entry points and FileProvider.
-keep class com.aucorp.pocketsec.PocketSecApp { *; }
-keep class com.aucorp.pocketsec.ui.MainActivity { *; }
-keep class androidx.core.content.FileProvider { *; }

# Keep first-party JNI POSIX PTY bridge and all native method signatures.
-keep class com.aucorp.pocketsec.core.execution.NativePtyBridge { *; }
-keepclasseswithmembers,includedescriptorclasses class * {
    native <methods>;
}

# Preserve enum values() / valueOf(String) used by kotlinx.serialization and SettingsRepository.
-keepclassmembers enum com.aucorp.pocketsec.** {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

# Preserve kotlinx.serialization models, generated $$serializer classes, and Companion serializer accessors.
-keep @kotlinx.serialization.Serializable class com.aucorp.pocketsec.domain.** { *; }
-keep @kotlinx.serialization.Serializable class com.aucorp.pocketsec.data.** { *; }
-keep,includedescriptorclasses class com.aucorp.pocketsec.domain.**$$serializer { *; }
-keep,includedescriptorclasses class com.aucorp.pocketsec.data.**$$serializer { *; }
-keepclassmembers class com.aucorp.pocketsec.domain.** {
    *** Companion;
}
-keepclassmembers class com.aucorp.pocketsec.data.** {
    *** Companion;
}
-keepclasseswithmembers class com.aucorp.pocketsec.domain.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keepclasseswithmembers class com.aucorp.pocketsec.data.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keepclassmembers class * implements kotlinx.serialization.KSerializer {
    public *;
}

# Suppress R8 warnings for optional Apache Commons Compress codecs/OSGi hooks not bundled on Android.
-dontwarn org.tukaani.xz.**
-dontwarn org.brotli.**
-dontwarn com.github.luben.zstd.**
-dontwarn org.objectweb.asm.**
-dontwarn javax.annotation.**
-dontwarn org.osgi.framework.**
