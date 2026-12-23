# Add project-specific ProGuard / R8 keep rules here.
# By default, the flags in this file are appended to the flags specified
# in the Android SDK default proguard-android-optimize.txt configuration.
#
# For more details, see:
# https://developer.android.com/studio/build/shrink-code

# Keep source file and line numbers for readable crash stack traces when minification is enabled.
-keepattributes SourceFile,LineNumberTable
