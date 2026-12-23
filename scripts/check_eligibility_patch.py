"""Independent check for the Antigravity location-gate signatures."""
import pathlib
import re
import struct
import tempfile


X64_ORIGINAL = re.compile(rb"\x80\x78\x08\x00\x74.\x48\x8b.\x24.\x48\x89.\x60", re.S)
X64_PATCHED = re.compile(rb"\xc6\x40\x08\x01\x90\x90\x48\x8b.\x24.\x48\x89.\x60", re.S)
X64_DISP32_ORIGINAL = re.compile(rb"\x80\x78\x08\x00\x74.\x48\x8b\x94\x24....\x48\x89\x50\x60", re.S)
X64_DISP32_PATCHED = re.compile(rb"\xc6\x40\x08\x01\x90\x90\x48\x8b\x94\x24....\x48\x89\x50\x60", re.S)
X64_FIX = b"\xc6\x40\x08\x01\x90\x90"
ARM_ORIGINAL = re.compile(rb"\x03\x20\x40\x39...\x36....\x03\x10\x06\xa9", re.S)
ARM_PATCHED = re.compile(rb"\x23\x00\x80\x52\x03\x20\x00\x39....\x03\x10\x06\xa9", re.S)
ARM_FIX = b"\x23\x00\x80\x52\x03\x20\x00\x39"
AGY_X64_ORIGINAL = re.compile(rb"\x48\x85\xc0\x0f\x84....\x80\x78\x08\x00\x0f\x85....", re.S)
AGY_X64_PATCHED = re.compile(rb"\x48\x85\xc0\x0f\x84....\x48\x85\xc0\x90\x0f\x85....", re.S)
AGY_X64_FIX = b"\x48\x85\xc0\x90"
AGY_HANDLE_AUTH_X64_ORIGINAL = re.compile(rb"\x48\x85\xc9\x0f\x84....\x80\x79\x08\x00\x0f\x85....", re.S)
AGY_HANDLE_AUTH_X64_PATCHED = re.compile(rb"\x48\x85\xc9\x0f\x84....\x48\x85\xc9\x90\x0f\x85....", re.S)
AGY_HANDLE_AUTH_X64_FIX = b"\x48\x85\xc9\x90"
AGY_ARM_W1_ORIGINAL = re.compile(rb"...\xb5...\xb4\x01\x20\x40\x39...\x37", re.S)
AGY_ARM_W1_PATCHED = re.compile(rb"...\xb5...\xb4\x21\x00\x80\x52...\x37", re.S)
AGY_ARM_W1_FIX = b"\x21\x00\x80\x52"
AGY_ARM_W4_ORIGINAL = re.compile(rb"...\xb4\x04\x20\x40\x39...\x37\x04\x94\x44\xa9", re.S)
AGY_ARM_W4_PATCHED = re.compile(rb"...\xb4\x24\x00\x80\x52...\x37\x04\x94\x44\xa9", re.S)
AGY_ARM_W4_FIX = b"\x24\x00\x80\x52"
AGY_ARM_W2_ORIGINAL = re.compile(rb"...\xb5...\xb4\x02\x20\x40\x39...\x37", re.S)
AGY_ARM_W2_PATCHED = re.compile(rb"...\xb5...\xb4\x22\x00\x80\x52...\x37", re.S)
AGY_ARM_W2_FIX = b"\x22\x00\x80\x52"
IDE_ORIGINAL = re.compile(rb"(resetIsTierGCPTos\(\)\s*,\s*)(?:this\.)?[A-Za-z_$0-9.]*isGoogleInternal\b")
IDE_PATCHED = re.compile(rb"resetIsTierGCPTos\(\)\s*,\s*true\b")
VSCODE_CLASSIC = re.compile(
    rb"const\s+isChannelChanged\s*=\s*manifestFetched\s*&&\s*lastInstalledUrl\s*!==\s*releaseBaseUrl;"
)
VSCODE_MINIFIED = re.compile(
    rb"let\s+([a-zA-Z0-9_$]+)\s*=\s*[^;\n]+;(\s*[a-zA-Z0-9_$]+\s*&&.{0,400}?\[INSTALL\]\s*Release channel change detected)"
)
VSCODE_DOWNLOAD_GUARD = re.compile(
    rb"(([a-zA-Z0-9_$]+)\.appendLine\(\s*['\"]\[INSTALL\]\s*Checking Antigravity releases\.\.\.['\"]\s*\);)"
)
ASAR_CONSOLE_TARGET = b"format: DEFAULT_FORMAT,\n    level: 'silly',"
ASAR_CONSOLE_PATCHED = b"format: DEFAULT_FORMAT,\n    level: false,  "
ASAR_WRITE_FN_TARGET = (
    b"    writeFn({ message }) {\n"
    b"      const consoleLogFn = consoleMethods[message.level] || consoleMethods.info;\n"
    b"      consoleLogFn(...message.data);\n"
    b"    },"
)
ASAR_WRITE_FN_PATCHED = (
    b"    writeFn({ message }) {\n"
    b"      try { (consoleMethods[message.level] || consoleMethods.info)(...message.data); } catch (_) {}\n"
    b"                      },"
)


def pe(code: bytes) -> bytes:
    data = bytearray(0x200)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = struct.pack("<I", 0x80)
    data[0x80:0x84] = b"PE\0\0"
    data[0x84:0x86] = struct.pack("<H", 0x8664)
    data[0x86:0x88] = struct.pack("<H", 1)
    data[0x94:0x96] = struct.pack("<H", 0x10)
    section = 0x80 + 24 + 0x10
    data[section + 16:section + 20] = struct.pack("<I", len(code))
    data[section + 20:section + 24] = struct.pack("<I", 0x200)
    data[section + 36:section + 40] = struct.pack("<I", 0x60000020)
    return bytes(data) + code


def executable_range(blob: bytes):
    pe_off = struct.unpack_from("<I", blob, 0x3C)[0]
    section = pe_off + 24 + struct.unpack_from("<H", blob, pe_off + 20)[0]
    raw_size, raw_off = struct.unpack_from("<II", blob, section + 16)
    return raw_off, raw_off + raw_size


def one(pattern, blob, span):
    hits = list(pattern.finditer(blob, span[0], span[1]))
    assert len(hits) == 1, hits
    return hits[0].start()


def check_binary():
    gate = b"\x80\x78\x08\x00\x74\x12\x48\x8b\x54\x24\x70\x48\x89\x50\x60"
    blob = pe(b"\x00" * 16 + gate)
    span = executable_range(blob)
    off = one(X64_ORIGINAL, blob, span)
    assert off == 0x210
    assert not X64_PATCHED.search(blob, *span)
    patched = bytearray(blob)
    patched[off:off + len(X64_FIX)] = X64_FIX
    assert one(X64_PATCHED, bytes(patched), span) == off
    assert not X64_ORIGINAL.search(bytes(patched), *span)

    gate_disp32 = b"\x80\x78\x08\x00\x74\x47\x48\x8b\x94\x24\x88\x00\x00\x00\x48\x89\x50\x60"
    blob_d32 = pe(b"\x00" * 16 + gate_disp32)
    span_d32 = executable_range(blob_d32)
    off_d32 = one(X64_DISP32_ORIGINAL, blob_d32, span_d32)
    assert off_d32 == 0x210
    patched_d32 = bytearray(blob_d32)
    patched_d32[off_d32:off_d32 + len(X64_FIX)] = X64_FIX
    assert one(X64_DISP32_PATCHED, bytes(patched_d32), span_d32) == off_d32
    assert not X64_DISP32_ORIGINAL.search(bytes(patched_d32), *span_d32)

    arm = bytes([0x03, 0x20, 0x40, 0x39, 0x43, 0x02, 0x03, 0x36, 0xE3, 0x13, 0x48, 0xA9, 0x03, 0x10, 0x06, 0xA9])
    assert ARM_ORIGINAL.fullmatch(arm)
    forced = bytearray(arm)
    forced[: len(ARM_FIX)] = ARM_FIX
    assert ARM_PATCHED.fullmatch(bytes(forced))

    agy_gate = b"\x48\x85\xc0\x0f\x84\x10\x00\x00\x00\x80\x78\x08\x00\x0f\x85\x20\x00\x00\x00"
    agy_blob = pe(agy_gate)
    agy_span = executable_range(agy_blob)
    agy_off = one(AGY_X64_ORIGINAL, agy_blob, agy_span)
    agy_patched = bytearray(agy_blob)
    agy_patched[agy_off + 9:agy_off + 9 + len(AGY_X64_FIX)] = AGY_X64_FIX
    assert one(AGY_X64_PATCHED, bytes(agy_patched), agy_span) == agy_off

    agy_ha_gate = b"\x48\x85\xc9\x0f\x84\x10\x00\x00\x00\x80\x79\x08\x00\x0f\x85\x20\x00\x00\x00"
    agy_ha_blob = pe(agy_ha_gate)
    agy_ha_span = executable_range(agy_ha_blob)
    agy_ha_off = one(AGY_HANDLE_AUTH_X64_ORIGINAL, agy_ha_blob, agy_ha_span)
    agy_ha_patched = bytearray(agy_ha_blob)
    agy_ha_patched[agy_ha_off + 9:agy_ha_off + 9 + len(AGY_HANDLE_AUTH_X64_FIX)] = AGY_HANDLE_AUTH_X64_FIX
    assert one(AGY_HANDLE_AUTH_X64_PATCHED, bytes(agy_ha_patched), agy_ha_span) == agy_ha_off

    assert len(ASAR_CONSOLE_TARGET) == len(ASAR_CONSOLE_PATCHED)
    assert len(ASAR_WRITE_FN_TARGET) == len(ASAR_WRITE_FN_PATCHED)

    w1 = bytearray(b"\x20\x01\x00\xb5\x40\x02\x00\xb4\x01\x20\x40\x39\x61\x00\x00\x37")
    assert AGY_ARM_W1_ORIGINAL.fullmatch(bytes(w1))
    w1[8:12] = AGY_ARM_W1_FIX
    assert AGY_ARM_W1_PATCHED.fullmatch(bytes(w1))

    w4 = bytearray(b"\x80\x00\x00\xb4\x04\x20\x40\x39\x44\x00\x00\x37\x04\x94\x44\xa9")
    assert AGY_ARM_W4_ORIGINAL.fullmatch(bytes(w4))
    w4[4:8] = AGY_ARM_W4_FIX
    assert AGY_ARM_W4_PATCHED.fullmatch(bytes(w4))

    w2 = bytearray(b"\x20\x01\x00\xb5\x40\x02\x00\xb4\x02\x20\x40\x39\x62\x00\x00\x37")
    assert AGY_ARM_W2_ORIGINAL.fullmatch(bytes(w2))
    w2[8:12] = AGY_ARM_W2_FIX
    assert AGY_ARM_W2_PATCHED.fullmatch(bytes(w2))

    ext_classic = (
        b"const isChannelChanged = manifestFetched && lastInstalledUrl !== releaseBaseUrl;\n"
        b"logCh.appendLine('[INSTALL] Checking Antigravity releases...');\n"
    )
    assert VSCODE_CLASSIC.search(ext_classic)
    m = VSCODE_DOWNLOAD_GUARD.search(ext_classic)
    assert m and m.group(2) == b"logCh"
    ext_v114 = (
        b"let rh=sa&&Ud&&a&&!Mi&&!g;rh&&(Ld&&ii&&m.appendLine(`[INSTALL] Custom release URL override "
        b"active ('${Cj}' -> '${kb}'); allowing downgrade from v${Ic} to v${ac}.`),"
        b"m.appendLine(`[INSTALL] Release channel change detected (last installed URL: '${Cj}', target URL: '${kb}').`));"
    )
    assert VSCODE_MINIFIED.search(ext_v114)


def check_files():
    with tempfile.TemporaryDirectory() as raw:
        root = pathlib.Path(raw)
        (root / "resources" / "bin").mkdir(parents=True)
        (root / "resources" / "app" / "out").mkdir(parents=True)
        server = root / "resources" / "bin" / "language_server.exe"
        gate = b"\x80\x78\x08\x00\x74\x21\x48\x8b\x54\x24\x70\x48\x89\x50\x60"
        server.write_bytes(pe(gate))
        span = executable_range(server.read_bytes())
        off = one(X64_ORIGINAL, server.read_bytes(), span)
        patched = bytearray(server.read_bytes())
        patched[off:off + len(X64_FIX)] = X64_FIX
        server.with_suffix(".exe.larbak").write_bytes(server.read_bytes())
        server.write_bytes(patched)
        assert one(X64_PATCHED, server.read_bytes(), span) == off
        server.write_bytes(server.with_suffix(".exe.larbak").read_bytes())
        assert one(X64_ORIGINAL, server.read_bytes(), span) == off

        main = root / "resources" / "app" / "out" / "main.js"
        original = b"keep resetIsTierGCPTos(),this.ab.isGoogleInternal tail"
        main.write_bytes(original)
        replaced, count = IDE_ORIGINAL.subn(rb"\1true", original, count=1)
        assert count == 1
        assert replaced == b"keep resetIsTierGCPTos(),true tail"
        assert IDE_PATCHED.search(replaced)


if __name__ == "__main__":
    check_binary()
    check_files()
    print("eligibility signature check passed")
