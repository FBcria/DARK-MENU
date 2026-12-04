#!/usr/bin/env python3
# inject.py — chèn ConCuHub.dylib vào IPA đã decrypt → .tipa cài bằng TrollStore
#
#   python3 inject.py <app.ipa> [bundle_id_moi] [ten_hien_thi] [ten_file_ra]
#
# Ví dụ:
#   python3 inject.py FreeFire.ipa                       # chỉ chèn dylib, giữ nguyên id/tên
#   python3 inject.py FreeFire.ipa com.tipa.vip ConCu    # đổi id + tên hiển thị
#
# Chạy được trên Linux/macOS/Windows, không cần theos, không cần macOS.

import os, sys, struct, zipfile, shutil, tempfile, plistlib

MH_MAGIC_64   = 0xFEEDFACF
FAT_MAGIC     = 0xCAFEBABE
FAT_MAGIC_64  = 0xCAFEBABF
LC_LOAD_DYLIB = 0x0C
DYLIB_NAME    = "DARK.dylib"


def _new_dylib_cmd(install_name: str) -> bytes:
    name = install_name.encode() + b"\x00"
    cmdsize = (24 + len(name) + 7) & ~7
    cmd = struct.pack("<IIIIII", LC_LOAD_DYLIB, cmdsize, 24, 0, 0x10000, 0x10000)
    return cmd + name + b"\x00" * (cmdsize - 24 - len(name))


def _patch_thin(buf: bytearray, base: int, install_name: str) -> int:
    """Chèn LC_LOAD_DYLIB vào 1 slice Mach-O 64. Trả 1 nếu thành công."""
    if struct.unpack_from("<I", buf, base)[0] != MH_MAGIC_64:
        return 0

    ncmds      = struct.unpack_from("<I", buf, base + 16)[0]
    sizeofcmds = struct.unpack_from("<I", buf, base + 20)[0]

    first_data_off = None
    off = base + 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", buf, off)
        if cmd in (0x19, 0x1):  # LC_SEGMENT_64 / LC_SEGMENT
            if cmd == 0x19:
                nsects = struct.unpack_from("<I", buf, off + 64)[0]
                sec = off + 72
                for _s in range(nsects):
                    soff = struct.unpack_from("<I", buf, sec + 48)[0]
                    if soff and (first_data_off is None or soff < first_data_off):
                        first_data_off = soff
                    sec += 80
        off += cmdsize

    if first_data_off is None:
        return 0

    cmdbytes = _new_dylib_cmd(install_name)
    free = first_data_off - (32 + sizeofcmds)
    if free < len(cmdbytes):
        print(f"  ! header không đủ chỗ (cần {len(cmdbytes)}, còn {free})")
        return 0

    pos = base + 32 + sizeofcmds
    buf[pos:pos + len(cmdbytes)] = cmdbytes
    struct.pack_into("<I", buf, base + 16, ncmds + 1)
    struct.pack_into("<I", buf, base + 20, sizeofcmds + len(cmdbytes))
    return 1


def add_load_command(path: str, install_name: str) -> bool:
    data = bytearray(open(path, "rb").read())
    magic_be = struct.unpack_from(">I", data, 0)[0]
    ok = 0
    if magic_be in (FAT_MAGIC, FAT_MAGIC_64):
        nfat = struct.unpack_from(">I", data, 4)[0]
        for i in range(nfat):
            if magic_be == FAT_MAGIC:
                o = struct.unpack_from(">I", data, 8 + i * 20 + 8)[0]
            else:
                o = struct.unpack_from(">Q", data, 8 + i * 32 + 8)[0]
            ok += _patch_thin(data, o, install_name)
    else:
        ok += _patch_thin(data, 0, install_name)

    if ok == 0:
        return False
    open(path, "wb").write(data)
    return True


def main():
    if len(sys.argv) < 2:
        print(__doc__ or "Dùng: python3 inject.py <app.ipa> [bundle_id] [ten] [ten_ra]")
        sys.exit(1)

    ipa = sys.argv[1]
    new_id  = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else None
    new_nm  = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else None
    base    = os.path.splitext(os.path.basename(ipa))[0]
    out     = sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] else (new_nm or base) + ".tipa"
    lib     = os.path.join(os.path.dirname(os.path.abspath(__file__)), DYLIB_NAME)

    if not os.path.isfile(ipa):
        print("!! không thấy IPA:", ipa); sys.exit(1)
    if not os.path.isfile(lib):
        print("!! không thấy dylib:", lib, "— chạy ./build-linux.sh trước"); sys.exit(1)

    work = tempfile.mkdtemp(prefix="concuhub-")
    try:
        print("[1/5] giải nén IPA ...")
        with zipfile.ZipFile(ipa) as z:
            z.extractall(work)

        payload = os.path.join(work, "Payload")
        appdir = None
        if os.path.isdir(payload):
            for d in os.listdir(payload):
                if d.endswith(".app"):
                    appdir = os.path.join(payload, d)
                    break
        if not appdir:
            print("!! không thấy .app trong Payload"); sys.exit(1)
        print("    app:", os.path.basename(appdir))

        plist_path = os.path.join(appdir, "Info.plist")
        with open(plist_path, "rb") as f:
            info = plistlib.load(f)
        exe = info.get("CFBundleExecutable")
        if not exe:
            print("!! Info.plist không có CFBundleExecutable"); sys.exit(1)
        binpath = os.path.join(appdir, exe)
        print("    binary:", exe, "| id:", info.get("CFBundleIdentifier"))

        print("[2/5] copy %s vào app ..." % DYLIB_NAME)
        shutil.copy2(lib, os.path.join(appdir, DYLIB_NAME))

        print("[3/5] chèn LC_LOAD_DYLIB ...")
        if not add_load_command(binpath, "@executable_path/" + DYLIB_NAME):
            print("!! chèn thất bại"); sys.exit(1)

        if new_id or new_nm:
            print("[4/5] sửa Info.plist ...")
            if new_id:
                info["CFBundleIdentifier"] = new_id
                for sub in ("PlugIns", "Frameworks"):
                    root = os.path.join(appdir, sub)
                    for r, _d, fs in os.walk(root):
                        for fn in fs:
                            if fn.endswith(".appex") or fn.endswith(".app"):
                                p = os.path.join(r, fn, "Info.plist")
                                if os.path.isfile(p):
                                    try:
                                        with open(p, "rb") as f:
                                            d = plistlib.load(f)
                                        d["CFBundleIdentifier"] = new_id + "." + fn.rsplit(".", 1)[0]
                                        with open(p, "wb") as f:
                                            plistlib.dump(d, f)
                                    except Exception:
                                        pass
                # extension point: đổi luôn cho khớp (nếu có)
                eps = info.get("NSExtension", {}).get("NSExtensionAttributes", {})
                if eps:
                    info["NSExtension"] = info.get("NSExtension", {})
            if new_nm:
                info["CFBundleDisplayName"] = new_nm
                info["CFBundleName"] = new_nm
            with open(plist_path, "wb") as f:
                plistlib.dump(info, f)
        else:
            print("[4/5] giữ nguyên bundle id / tên")

        # xoá chữ ký cũ để TrollStore/ESign ký lại
        for p in (os.path.join(appdir, "_CodeSignature"),
                  os.path.join(work, "Payload", "_CodeSignature")):
            shutil.rmtree(p, ignore_errors=True)
        for r, ddirs, _fs in os.walk(appdir):
            for d in list(ddirs):
                if d == "_CodeSignature":
                    shutil.rmtree(os.path.join(r, d), ignore_errors=True)

        print("[5/5] đóng gói %s ..." % out)
        if os.path.exists(out):
            os.remove(out)
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for root, _d, files in os.walk(work):
                for fn in files:
                    full = os.path.join(root, fn)
                    z.write(full, os.path.relpath(full, work))

        print("\nXONG → %s (%.1f MB)" % (out, os.path.getsize(out) / 1048576))
        print("Cài bằng TrollStore (hoặc ký lại bằng ESign).")
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
