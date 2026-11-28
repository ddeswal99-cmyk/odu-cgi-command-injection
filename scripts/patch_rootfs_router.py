#!/usr/bin/env python3
"""Make Router mode the default in the target rootfs.

The web UI's Router/Bridge/EoGRE selector is cosmetic for the data plane.
`/foxusr/mobileap_cfg.xml` (`EoGREEnabled`, `EoGRETunnelEnable`,
`MobileAPSTABridgeEnable`) and the IPA defaults decide the boot mode.

This patches:
  * etc/data/mobileap_cfg.xml and factory_mobileap_cfg.xml
  * etc/data/ipa/IPACM_cfg.xml and etc/data/ipa_config.txt
  * etc/initscripts/pre_mount_foxusr.sh (before it reads EoGREEnabled)
  * etc/broker/brokerinit (after it copies the persistent XML)

The boot scripts also enforce Router mode on an existing `/foxusr`, so a
previous EoGRE setting does not survive a reboot.

Usage:
    python3 patch_rootfs_router.py --rootfs work/rootfs
"""

import argparse
import pathlib


MARKER = "This build defaults to Router mode, never EoGRE."


def enforce_xml(path: pathlib.Path) -> bool:
    text = path.read_text()
    orig = text
    replacements = [
        ("<EoGREEnabled>1</EoGREEnabled>", "<EoGREEnabled>0</EoGREEnabled>"),
        ("<EoGRETunnelEnable>1</EoGRETunnelEnable>", "<EoGRETunnelEnable>0</EoGRETunnelEnable>"),
        ("<PacketStatsCfg>0</PacketStatsCfg>", "<PacketStatsCfg>1</PacketStatsCfg>"),
        ("<MobileAPSTABridgeEnable>1</MobileAPSTABridgeEnable>", "<MobileAPSTABridgeEnable>0</MobileAPSTABridgeEnable>"),
    ]
    for old, new in replacements:
        text = text.replace(old, new)
    if text != orig:
        path.write_text(text)
        return True
    return False


def patch_pre_mount(path: pathlib.Path) -> bool:
    text = path.read_text()
    if MARKER in text:
        return False
    old = '''get_device_mode()
{
    echo "get_device_mode ==>" > /dev/kmsg
    if [ -f "/foxusr/mobileap_cfg.xml" ] ; then        
'''
    new = '''get_device_mode()
{
    echo "get_device_mode ==>" > /dev/kmsg
    # This build defaults to Router mode, never EoGRE.
    if [ -f "/foxusr/mobileap_cfg.xml" ] ; then
        sed -i 's#<EoGREEnabled>[01]</EoGREEnabled>#<EoGREEnabled>0</EoGREEnabled>#' /foxusr/mobileap_cfg.xml
        sed -i 's#<EoGRETunnelEnable>[01]</EoGRETunnelEnable>#<EoGRETunnelEnable>0</EoGRETunnelEnable>#' /foxusr/mobileap_cfg.xml
        sed -i 's#<MobileAPSTABridgeEnable>[01]</MobileAPSTABridgeEnable>#<MobileAPSTABridgeEnable>0</MobileAPSTABridgeEnable>#' /foxusr/mobileap_cfg.xml
        sync
    fi
    if [ -f "/foxusr/mobileap_cfg.xml" ] ; then        
'''
    if old not in text:
        raise SystemExit(f"{path}: get_device_mode block not found")
    path.write_text(text.replace(old, new))
    return True


def patch_brokerinit(path: pathlib.Path) -> bool:
    text = path.read_text()
    if MARKER in text:
        return False
    old = '''if [ ! -f "/foxusr/web_ui_block.conf" ]; then
	if [ -f "/data/web_ui_block.conf" ]; then
		cp /data/web_ui_block.conf /foxusr/web_ui_block.conf
		fsync -d /foxusr/web_ui_block.conf
	fi
fi

exit 0
'''
    new = '''if [ ! -f "/foxusr/web_ui_block.conf" ]; then
	if [ -f "/data/web_ui_block.conf" ]; then
		cp /data/web_ui_block.conf /foxusr/web_ui_block.conf
		fsync -d /foxusr/web_ui_block.conf
	fi
fi

# This build defaults to Router mode, never EoGRE.
if [ -f "/foxusr/mobileap_cfg.xml" ]; then
	sed -i 's#<EoGREEnabled>[01]</EoGREEnabled>#<EoGREEnabled>0</EoGREEnabled>#' /foxusr/mobileap_cfg.xml
	sed -i 's#<EoGRETunnelEnable>[01]</EoGRETunnelEnable>#<EoGRETunnelEnable>0</EoGRETunnelEnable>#' /foxusr/mobileap_cfg.xml
	sed -i 's#<MobileAPSTABridgeEnable>[01]</MobileAPSTABridgeEnable>#<MobileAPSTABridgeEnable>0</MobileAPSTABridgeEnable>#' /foxusr/mobileap_cfg.xml
	sed -i 's#<PacketStatsCfg>[01]</PacketStatsCfg>#<PacketStatsCfg>1</PacketStatsCfg>#' /foxusr/mobileap_cfg.xml
fi
if [ -f "/foxusr/wlan_cfg.xml" ]; then
	sed -i 's#<MobileAPSTABridgeEnable>[01]</MobileAPSTABridgeEnable>#<MobileAPSTABridgeEnable>0</MobileAPSTABridgeEnable>#' /foxusr/wlan_cfg.xml
fi
if [ -s "/etc/data/ipa_config.txt" ]; then
	echo -n > /etc/data/ipa_config.txt
fi
if [ -s "/etc/data/ipa/IPACM_cfg.xml" ]; then
	sed -i 's#<EnableLANStats>0</EnableLANStats>#<EnableLANStats>1</EnableLANStats>#' /etc/data/ipa/IPACM_cfg.xml
fi
sync

exit 0
'''
    if old not in text:
        raise SystemExit(f"{path}: brokerinit tail block not found")
    path.write_text(text.replace(old, new))
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rootfs", default="work/rootfs")
    args = ap.parse_args()
    root = pathlib.Path(args.rootfs)
    if not root.is_dir():
        print(f"missing rootfs: {root}")
        return 1

    changed = []
    for name in ("mobileap_cfg.xml", "factory_mobileap_cfg.xml"):
        if enforce_xml(root / "etc/data" / name):
            changed.append(name)
    if enforce_xml(root / "etc/data/wlan_cfg.xml"):
        changed.append("wlan_cfg.xml")
    if enforce_xml(root / "etc/data/factory_wlan_cfg.xml"):
        changed.append("factory_wlan_cfg.xml")

    ipacm = root / "etc/data/ipa/IPACM_cfg.xml"
    text = ipacm.read_text()
    if "<EnableLANStats>0</EnableLANStats>" in text:
        ipacm.write_text(text.replace("<EnableLANStats>0</EnableLANStats>", "<EnableLANStats>1</EnableLANStats>"))
        changed.append("IPACM_cfg.xml")

    ipa_cfg = root / "etc/data/ipa_config.txt"
    if ipa_cfg.stat().st_size:
        ipa_cfg.write_bytes(b"")
        changed.append("ipa_config.txt")

    if patch_pre_mount(root / "etc/initscripts/pre_mount_foxusr.sh"):
        changed.append("pre_mount_foxusr.sh")
    if patch_brokerinit(root / "etc/broker/brokerinit"):
        changed.append("brokerinit")

    print("router patches:", ", ".join(changed) if changed else "already applied")
    print("mobileap EoGREEnabled:",
          "<EoGREEnabled>0</EoGREEnabled>" in (root / "etc/data/mobileap_cfg.xml").read_text())
    print("pre_mount enforcement:", MARKER in (root / "etc/initscripts/pre_mount_foxusr.sh").read_text())
    print("brokerinit enforcement:", MARKER in (root / "etc/broker/brokerinit").read_text())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
