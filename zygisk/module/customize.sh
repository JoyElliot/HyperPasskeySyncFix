SKIPUNZIP=0

if [ "$BOOTMODE" != "true" ]; then
  abort "! Please install from Magisk, KernelSU, FinaSU, or APatch."
fi

ui_print "- Installing HyperPasskey Sync Fix (Zygisk)"
ui_print "- Requires Zygisk (Zygisk Next / ReZygisk / Magisk Zygisk)."
ui_print "- Targets com.miui.cloudservice and com.miui.passwords across HyperOS ports."
ui_print "- If the LSPosed APK edition is also installed, disable one of them."
