# Classes that must live in the primary dex (classes.dex).
#
# attachBaseContext runs before secondary dex files are guaranteed to be loaded,
# so anything the Application touches there has to be in the main dex. Without
# this the native crash handler's install call threw NoClassDefFoundError, the
# handler never registered, and a DNSTT SIGSEGV/SIGABRT left no crash file — the
# bug this build fixes. Verified after each build with:
#   python3 -c "import zipfile;z=zipfile.ZipFile('app.apk');print([n for n in z.namelist() if n.endswith('.dex') and b'NativeCrashLogger' in z.read(n)])"
# and classes.dex must be in that list.

-keep class net.hydra.tunnel.SlipNetApp { *; }
-keep class net.hydra.tunnel.util.NativeCrashLogger { *; }
-keep class net.hydra.tunnel.util.CrashHandler { *; }
-keep class net.hydra.tunnel.util.AppLog { *; }
-keep class net.hydra.tunnel.util.SessionDetails { *; }
-keep class net.hydra.tunnel.util.SessionDetails$* { *; }
-keep class net.hydra.tunnel.util.NetState { *; }
