SKIPUNZIP=0

if [ "$BOOTMODE" != "true" ]; then
  abort "! Please install from Magisk, KernelSU, FinaSU, or APatch."
fi

DEVICE="$(getprop ro.product.device)"
if [ "$DEVICE" != "marble" ]; then
  ui_print "! Warning: HyperPasskey Sync Fix currently targets marble (detected: ${DEVICE:-unknown})."
  ui_print "! Hooks remain inactive on unsupported devices."
fi

ui_print "- Installing HyperPasskey Sync Fix (Zygisk)"
ui_print "- Requires Zygisk (Zygisk Next / ReZygisk / Magisk Zygisk)."
ui_print "- If the LSPosed APK edition is also installed, disable one of them."
