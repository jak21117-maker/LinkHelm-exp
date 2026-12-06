# LinkHelm-exp R8 rules (v0.6.7, review 05/06).
# Baseline: default android optimize rules; only VERIFIED reflective/JNI
# entry points are kept below. Never keep the whole com.linkhelm.exp tree
# or whole androidx packages - R8 must be free to strip the framework.

# hev-socks5-tunnel AAR: TProxyService methods are registered/invoked from
# native code (lwIP JNI). Verify against the AAR's consumer rules before
# narrowing this further.
-keep class hev.htproxy.TProxyService { *; }

# Native libraries loaded by name from the AAR.
-keepclasseswithmembernames class * {
    native <methods>;
}

# Keep crash report line numbers readable (mapping.txt is archived locally).
-keepattributes SourceFile,LineNumberTable
