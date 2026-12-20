import base64
import io
import json
import os
import re
import secrets
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple

from PIL import Image

from engine.analyzer import IGNORED_DIRS, TEXT_EXTENSIONS, _is_vendor_path


def _decode_data_url(data_url: str) -> bytes:
    if not data_url:
        return b""
    if "," in data_url and data_url.startswith("data:"):
        _, b64 = data_url.split(",", 1)
        return base64.b64decode(b64)
    return base64.b64decode(data_url)


def _save_multi_res_ico(raw_bytes: bytes, dest_path: Path) -> bool:
    try:
        img = Image.open(io.BytesIO(raw_bytes)).convert("RGBA")
        sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        img.save(str(dest_path), format="ICO", sizes=sizes)
        return True
    except Exception:
        return False


def _save_png(raw_bytes: bytes, dest_path: Path, resize: Tuple[int, int] = None) -> bool:
    try:
        img = Image.open(io.BytesIO(raw_bytes)).convert("RGBA")
        if resize:
            img = img.resize(resize, Image.Resampling.LANCZOS)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        img.save(str(dest_path), format="PNG")
        return True
    except Exception:
        return False


def _escape_rc(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"')


def _escape_c_str(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "")


def _parse_version_quad(ver: str) -> str:
    parts = [re.sub(r"\D", "", p) for p in ver.split(".")]
    nums = [int(p) if p else 0 for p in parts[:4]]
    while len(nums) < 4:
        nums.append(0)
    return ",".join(str(min(max(n, 0), 65535)) for n in nums)


def _xor_c_array(secret_str: str, key: int) -> str:
    data = secret_str.encode("utf-8")
    enc = [b ^ key for b in data]
    return ", ".join(f"0x{b:02X}" for b in enc)


def _xor_cs_array(secret_str: str, key: int) -> str:
    data = secret_str.encode("utf-8")
    enc = [b ^ key for b in data]
    return ", ".join(f"0x{b:02X}" for b in enc)


def _generate_rc_content(branding: Dict[str, Any], ico_rel_path: Optional[str]) -> str:
    app_name = _escape_rc(branding["app_name"])
    product_name = _escape_rc(branding["product_name"])
    company_name = _escape_rc(branding["company_name"])
    developer_name = _escape_rc(branding["developer_name"])
    file_desc = _escape_rc(branding["file_description"])
    version_str = _escape_rc(branding["version"])
    ver_quad = _parse_version_quad(branding["version"])
    exe_filename = _escape_rc(branding["exe_filename"] + ".exe")
    legal_copy = _escape_rc(f"Copyright (c) 2026 {branding['developer_name']}")

    lines = ['#include <windows.h>', ""]
    if ico_rel_path:
        ico_escaped = ico_rel_path.replace("\\", "/")
        lines.append(f'IDI_ICON1 ICON "{ico_escaped}"')
        lines.append("")

    lines.extend([
        "VS_VERSION_INFO VERSIONINFO",
        f" FILEVERSION {ver_quad}",
        f" PRODUCTVERSION {ver_quad}",
        " FILEFLAGSMASK 0x3fL",
        " FILEFLAGS 0x0L",
        " FILEOS 0x40004L",
        " FILETYPE 0x1L",
        " FILESUBTYPE 0x0L",
        "BEGIN",
        '    BLOCK "StringFileInfo"',
        "    BEGIN",
        '        BLOCK "040904b0"',
        "        BEGIN",
        f'            VALUE "CompanyName", "{company_name}"',
        f'            VALUE "FileDescription", "{file_desc}"',
        f'            VALUE "FileVersion", "{version_str}"',
        f'            VALUE "InternalName", "{exe_filename}"',
        f'            VALUE "LegalCopyright", "{legal_copy}"',
        f'            VALUE "OriginalFilename", "{exe_filename}"',
        f'            VALUE "ProductName", "{product_name}"',
        f'            VALUE "ProductVersion", "{version_str}"',
        "        END",
        "    END",
        '    BLOCK "VarFileInfo"',
        "    BEGIN",
        '        VALUE "Translation", 0x409, 1200',
        "    END",
        "END",
        "",
    ])
    return "\n".join(lines)


def _patch_rc_file(rc_path: Path, branding: Dict[str, Any], ico_abs: Optional[Path]) -> None:
    text = rc_path.read_text(encoding="utf-8", errors="ignore")
    kv_map = {
        "CompanyName": branding["company_name"],
        "FileDescription": branding["file_description"],
        "FileVersion": branding["version"],
        "InternalName": branding["exe_filename"] + ".exe",
        "LegalCopyright": f"Copyright (c) 2026 {branding['developer_name']}",
        "OriginalFilename": branding["exe_filename"] + ".exe",
        "ProductName": branding["product_name"],
        "ProductVersion": branding["version"],
    }
    if "VS_VERSION_INFO" in text:
        for k, v in kv_map.items():
            esc = _escape_rc(v)
            text = re.sub(
                rf'(VALUE\s+"{k}"\s*,\s*)"[^"]*"',
                rf'\g<1>"{esc}"',
                text,
            )
        ver_quad = _parse_version_quad(branding["version"])
        text = re.sub(r"(FILEVERSION\s+)[0-9,\s]+", rf"\g<1>{ver_quad}\n", text)
        text = re.sub(r"(PRODUCTVERSION\s+)[0-9,\s]+", rf"\g<1>{ver_quad}\n", text)
        if ico_abs and ico_abs.exists():
            rel_ico = os.path.relpath(ico_abs, rc_path.parent).replace("\\", "/")
            if re.search(r'\bICON\s+"[^"]+"', text):
                text = re.sub(r'(\bICON\s+)"[^"]+"', rf'\g<1>"{rel_ico}"', text, count=1)
            else:
                text = f'IDI_ICON1 ICON "{rel_ico}"\n' + text
        rc_path.write_text(text, encoding="utf-8")
    else:
        rel_ico = os.path.relpath(ico_abs, rc_path.parent).replace("\\", "/") if (ico_abs and ico_abs.exists()) else None
        rc_path.write_text(text + "\n" + _generate_rc_content(branding, rel_ico), encoding="utf-8")


def _safe_source_string_replace(text: str, replacements: List[Tuple[str, str]]) -> str:
    """Replace old branding tokens in a single pass inside quoted string literals only."""
    valid = [(o, n) for o, n in replacements if o and n is not None and o != n and len(o) >= 3]
    if not valid:
        return text
    rep_map = dict(valid)
    tok_pat = re.compile("|".join(re.escape(o) for o, _ in valid))
    str_pat = re.compile(r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')')

    def _replace_in_literal(match: re.Match) -> str:
        lit = match.group(0)
        return tok_pat.sub(lambda m: rep_map[m.group(0)], lit)

    out_lines = []
    for line in text.splitlines(keepends=True):
        stripped = line.lstrip()
        if stripped.startswith(("#include", "using ", "import ", "from ", "package ", "namespace ")):
            out_lines.append(line)
            continue
        out_lines.append(str_pat.sub(_replace_in_literal, line))
    return "".join(out_lines)


def _split_brand_for_two_tone(app_name: str) -> Tuple[str, str]:
    clean = app_name.strip()
    if " " in clean:
        idx = clean.rfind(" ")
        return clean[: idx + 1], clean[idx + 1 :]
    return clean, ""


def _patch_split_brands(text: str, split_brands: List[List[str]], app_name: str) -> str:
    if not split_brands:
        return text
    new_p1, new_p2 = _split_brand_for_two_tone(app_name)
    esc_p1 = _escape_c_str(new_p1)
    esc_p2 = _escape_c_str(new_p2)
    for pair in split_brands:
        if len(pair) != 2:
            continue
        old_p1, old_p2 = pair[0], pair[1]
        pat_p1 = re.compile(r'(=\s*L?)"' + re.escape(old_p1) + r'"')
        pat_p2 = re.compile(r'(=\s*L?)"' + re.escape(old_p2) + r'"')
        if pat_p1.search(text) and pat_p2.search(text):
            text = pat_p1.sub(lambda m: f'{m.group(1)}"{esc_p1}"', text)
            text = pat_p2.sub(lambda m: f'{m.group(1)}"{esc_p2}"', text)
    return text


def _patch_keyauth_in_source(text: str, ext: str, keyauth: Dict[str, Any]) -> Tuple[str, bool]:
    """Patch existing KeyAuth v1.2 credential literals in C++, C#, or Python files."""
    if not keyauth.get("enabled"):
        return text, False

    name = _escape_c_str(keyauth.get("app_name", ""))
    ownerid = _escape_c_str(keyauth.get("owner_id", ""))
    secret = _escape_c_str(keyauth.get("app_secret", ""))
    ver = _escape_c_str(keyauth.get("app_version", "1.0"))
    url = _escape_c_str(keyauth.get("endpoint", "https://keyauth.win/api/1.2/"))
    if url and not url.endswith("/"):
        url += "/"

    modified = False

    if ext in (".cpp", ".c", ".h", ".hpp"):
        # Pattern 1: KeyAuth::api / api KeyAuthApp(name, ownerid, [secret,] version, url)
        # Preserves skCrypt(...).decrypt(), commas, and formatting automatically
        pat_ctor = re.compile(r'((?:KeyAuth::|keyauth::)?api\s+\w+\s*\()([^;]+)(\)\s*;)', re.DOTALL)

        def _patch_cpp_ctor(match: re.Match) -> str:
            nonlocal modified
            head, args_body, tail = match.group(1), match.group(2), match.group(3)
            str_lits = list(re.finditer(r'"([^"]*)"', args_body))
            if len(str_lits) >= 5:
                vals = [name, ownerid, secret, ver, url]
            elif len(str_lits) == 4:
                vals = [name, ownerid, ver, url]
            else:
                return match.group(0)
            parts = []
            cursor = 0
            for lit_m, new_v in zip(str_lits, vals):
                parts.append(args_body[cursor : lit_m.start()])
                parts.append(f'"{new_v}"')
                cursor = lit_m.end()
            parts.append(args_body[cursor:])
            modified = True
            return head + "".join(parts) + tail

        text = pat_ctor.sub(_patch_cpp_ctor, text)

        # Pattern 2: std::string ka_name = skCrypt("...").decrypt(); / name = "..."; / ownerid = "...";
        for field_names, val in [
            (["name", "app_name", "ka_name", "keyauth_name"], name),
            (["ownerid", "owner_id", "ka_ownerid", "keyauth_ownerid"], ownerid),
            (["secret", "app_secret", "ka_secret", "keyauth_secret"], secret),
            (["version", "ver", "ka_version", "keyauth_version"], ver),
            (["url", "api_url", "endpoint", "ka_url", "keyauth_url"], url),
        ]:
            if not val:
                continue
            joined = "|".join(field_names)
            pat_var = re.compile(
                rf'(\b(?:(?:inline|static|const)\s+)*(?:std::string|const\s+char\s*\*|auto)\s+(?:{joined})\s*=\s*(?:[A-Za-z_]\w*\s*\(\s*)?")([^"]*)("(?:\s*\)(?:\.[A-Za-z_]\w*\(\))*)?\s*;)',
                re.I,
            )
            if pat_var.search(text):
                text = pat_var.sub(lambda m, v=val: f"{m.group(1)}{v}{m.group(3)}", text)
                modified = True

            # Also match bare assignments to explicit ka_* / keyauth_* variables without type prefix
            ka_explicit = [fn for fn in field_names if fn.startswith(("ka_", "keyauth_"))]
            if ka_explicit:
                joined_ka = "|".join(ka_explicit)
                pat_bare = re.compile(
                    rf'(^[ \t]*(?:{joined_ka})\s*=\s*(?:[A-Za-z_]\w*\s*\(\s*)?")[^"\r\n]*("(?:\s*\)(?:\.[A-Za-z_]\w*\(\))*)?\s*;)',
                    re.I | re.M,
                )
                if pat_bare.search(text):
                    text = pat_bare.sub(lambda m, v=val: f"{m.group(1)}{v}{m.group(3)}", text)
                    modified = True

    elif ext == ".cs":
        # C# new api(...) — supports named args in ANY order (with or without secret/path) and positional args
        pat_cs_block = re.compile(r'new\s+(?:KeyAuth\.)?api\s*\([^;]+\)', re.DOTALL)

        def _patch_cs_api_block(match: re.Match) -> str:
            nonlocal modified
            blk = match.group(0)
            if re.search(r'\b(?:name|ownerid)\s*:', blk):
                orig_blk = blk
                for k_name, v_val in [("name", name), ("ownerid", ownerid), ("secret", secret), ("version", ver), ("url", url)]:
                    if v_val:
                        blk = re.sub(rf'(\b{k_name}\s*:\s*)"[^"]*"', lambda m, v=v_val: f'{m.group(1)}"{v}"', blk)
                if blk != orig_blk:
                    modified = True
                return blk
            # Positional 4-arg or 5-arg
            p5 = re.compile(r'(new\s+(?:KeyAuth\.)?api\s*\(\s*)"[^"]*"(\s*,\s*)"[^"]*"(\s*,\s*)"[^"]*"(\s*,\s*)"[^"]*"(\s*,\s*)"[^"]*"', re.DOTALL)
            if p5.search(blk):
                modified = True
                return p5.sub(lambda m: f'{m.group(1)}"{name}"{m.group(2)}"{ownerid}"{m.group(3)}"{secret}"{m.group(4)}"{ver}"{m.group(5)}"{url}"', blk)
            p4 = re.compile(r'(new\s+(?:KeyAuth\.)?api\s*\(\s*)"[^"]*"(\s*,\s*)"[^"]*"(\s*,\s*)"[^"]*"(\s*,\s*)"[^"]*"', re.DOTALL)
            if p4.search(blk):
                modified = True
                third = secret if secret else ver
                fourth = ver if secret else url
                return p4.sub(lambda m: f'{m.group(1)}"{name}"{m.group(2)}"{ownerid}"{m.group(3)}"{third}"{m.group(4)}"{fourth}"', blk)
            return blk

        text = pat_cs_block.sub(_patch_cs_api_block, text)

        for field_names, val in [
            (["name", "appName", "ka_name"], name),
            (["ownerid", "ownerId", "ka_ownerid"], ownerid),
            (["secret", "appSecret", "ka_secret"], secret),
            (["version", "appVersion", "ka_version"], ver),
        ]:
            if not val:
                continue
            joined = "|".join(field_names)
            pat_cs_var = re.compile(rf'(^[ \t]*(?:(?:public|private|internal|static|readonly|const)\s+)*string\s+(?:{joined})\s*=\s*")[^"\r\n]*(")', re.I | re.M)
            if pat_cs_var.search(text):
                text = pat_cs_var.sub(lambda m, v=val: f"{m.group(1)}{v}{m.group(2)}", text)
                modified = True

        # Update KeyAuth endpoint URL in KeyAuth.cs / auth files if present
        if url and re.search(r"https?://keyauth\.(?:win|cc)/api/[\d.]+/?", text, re.I):
            text = re.sub(r"https?://keyauth\.(?:win|cc)/api/[\d.]+/?", url, text, flags=re.I)
            modified = True

    elif ext in (".java", ".kt"):
        # Java / Kotlin KeyAuth fields & constructors
        pat_java_ctor = re.compile(
            r'(new\s+(?:KeyAuth|api)\s*\(\s*)"[^"\r\n]*"(\s*,\s*)"[^"\r\n]*"(\s*,\s*)"[^"\r\n]*"(\s*,\s*)"[^"\r\n]*"',
            re.DOTALL,
        )
        if pat_java_ctor.search(text):
            text = pat_java_ctor.sub(lambda m: f'{m.group(1)}"{name}"{m.group(2)}"{ownerid}"{m.group(3)}"{ver}"{m.group(4)}"{url}"', text)
            modified = True

        for field_names, val in [
            (["name", "appName", "app_name", "APP_NAME", "KA_NAME", "KEYAUTH_NAME"], name),
            (["ownerid", "ownerId", "owner_id", "OWNER_ID", "KA_OWNERID", "KA_OWNER_ID", "KEYAUTH_OWNER_ID"], ownerid),
            (["secret", "appSecret", "app_secret", "SECRET", "APP_SECRET", "KA_SECRET"], secret),
            (["version", "appVersion", "app_version", "ver", "VERSION", "APP_VERSION", "KA_VERSION"], ver),
            (["url", "apiUrl", "api_url", "endpoint", "URL", "API_URL", "KEYAUTH_URL", "BASE_URL", "KA_URL"], url),
        ]:
            if not val:
                continue
            joined = "|".join(field_names)
            pat_jvar = re.compile(
                rf'(^[ \t]*(?:(?:public|private|protected|static|final|val|var|String)\s+)*(?:{joined})\s*=\s*")[^"\r\n]*(")',
                re.I | re.M,
            )
            if pat_jvar.search(text):
                text = pat_jvar.sub(lambda m, v=val: f"{m.group(1)}{v}{m.group(2)}", text)
                modified = True

        if url and re.search(r"https?://keyauth\.(?:win|cc)/api/[\d.]+/?", text, re.I):
            text = re.sub(r"https?://keyauth\.(?:win|cc)/api/[\d.]+/?", url, text, flags=re.I)
            modified = True

    elif ext in (".py", ".pyw"):
        pat_py = re.compile(
            r'(api\s*\([^)]*?name\s*=\s*)["\'][^"\']*["\']([^)]*?ownerid\s*=\s*)["\'][^"\']*["\']([^)]*?secret\s*=\s*)["\'][^"\']*["\']([^)]*?version\s*=\s*)["\'][^"\']*["\']',
            re.DOTALL,
        )
        if pat_py.search(text):
            text = pat_py.sub(rf'\g<1>"{name}"\g<2>"{ownerid}"\g<3>"{secret}"\g<4>"{ver}"', text)
            modified = True

    return text, modified


def _write_cpp_helpers(ws_dir: Path, branding: Dict[str, Any], keyauth: Dict[str, Any]) -> List[str]:
    """Write C++ branding and encrypted KeyAuth config headers."""
    created = []
    xor_key = secrets.randbelow(200) + 33

    branding_h = ws_dir / "zyrex_branding.h"
    branding_h.write_text(
        "\n".join([
            "#pragma once",
            f'#define ZYREX_APP_NAME "{_escape_c_str(branding["app_name"])}"',
            f'#define ZYREX_PRODUCT_NAME "{_escape_c_str(branding["product_name"])}"',
            f'#define ZYREX_COMPANY_NAME "{_escape_c_str(branding["company_name"])}"',
            f'#define ZYREX_DEVELOPER_NAME "{_escape_c_str(branding["developer_name"])}"',
            f'#define ZYREX_VERSION "{_escape_c_str(branding["version"])}"',
            f'#define ZYREX_FILE_DESCRIPTION "{_escape_c_str(branding["file_description"])}"',
            "",
        ]),
        encoding="utf-8",
    )
    created.append("zyrex_branding.h")

    if keyauth.get("enabled"):
        ka_hpp = ws_dir / "zyrex_keyauth_config.hpp"
        ka_hpp.write_text(
            "\n".join([
                "#pragma once",
                "#include <string>",
                "#include <vector>",
                "",
                "namespace ZyrexKeyAuth {",
                f"    constexpr bool ENABLED = true;",
                f"    constexpr bool HWID_LOCK = {'true' if keyauth.get('hwid_lock', True) else 'false'};",
                f"    constexpr unsigned char XOR_KEY = 0x{xor_key:02X};",
                f"    inline std::string decode(const std::vector<unsigned char>& buf) {{",
                "        std::string out; out.reserve(buf.size());",
                "        for (auto b : buf) out.push_back(static_cast<char>(b ^ XOR_KEY));",
                "        return out;",
                "    }",
                f"    inline std::string app_name() {{ return decode({{{_xor_c_array(keyauth.get('app_name', ''), xor_key)}}}); }}",
                f"    inline std::string owner_id() {{ return decode({{{_xor_c_array(keyauth.get('owner_id', ''), xor_key)}}}); }}",
                f"    inline std::string app_secret() {{ return decode({{{_xor_c_array(keyauth.get('app_secret', ''), xor_key)}}}); }}",
                f"    inline std::string app_version() {{ return decode({{{_xor_c_array(keyauth.get('app_version', '1.0'), xor_key)}}}); }}",
                f"    inline std::string endpoint() {{ return decode({{{_xor_c_array(keyauth.get('endpoint', 'https://keyauth.win/api/1.2/'), xor_key)}}}); }}",
                "}",
                "",
            ]),
            encoding="utf-8",
        )
        created.append("zyrex_keyauth_config.hpp")
    return created


def _write_cs_helpers(ws_dir: Path, branding: Dict[str, Any], keyauth: Dict[str, Any]) -> List[str]:
    created = []
    xor_key = secrets.randbelow(200) + 33

    cs_brand = ws_dir / "ZyrexBranding.cs"
    cs_brand.write_text(
        "\n".join([
            "namespace ZyrexGenerated {",
            "    public static class ZyrexBranding {",
            f'        public const string AppName = "{_escape_c_str(branding["app_name"])}";',
            f'        public const string ProductName = "{_escape_c_str(branding["product_name"])}";',
            f'        public const string CompanyName = "{_escape_c_str(branding["company_name"])}";',
            f'        public const string DeveloperName = "{_escape_c_str(branding["developer_name"])}";',
            f'        public const string Version = "{_escape_c_str(branding["version"])}";',
            f'        public const string FileDescription = "{_escape_c_str(branding["file_description"])}";',
            "    }",
            "}",
            "",
        ]),
        encoding="utf-8",
    )
    created.append("ZyrexBranding.cs")

    if keyauth.get("enabled"):
        cs_ka = ws_dir / "ZyrexKeyAuthConfig.cs"
        cs_ka.write_text(
            "\n".join([
                "using System.Text;",
                "",
                "namespace ZyrexGenerated {",
                "    public static class ZyrexKeyAuthConfig {",
                "        public const bool Enabled = true;",
                f"        public static readonly bool HwidLock = {'true' if keyauth.get('hwid_lock', True) else 'false'};",
                f"        private const byte XorKey = 0x{xor_key:02X};",
                "        private static string Decode(byte[] data) {",
                "            var b = new byte[data.Length];",
                "            for (int i = 0; i < data.Length; i++) b[i] = (byte)(data[i] ^ XorKey);",
                "            return Encoding.UTF8.GetString(b);",
                "        }",
                f"        public static string AppName => Decode(new byte[] {{ {_xor_cs_array(keyauth.get('app_name', ''), xor_key)} }});",
                f"        public static string OwnerId => Decode(new byte[] {{ {_xor_cs_array(keyauth.get('owner_id', ''), xor_key)} }});",
                f"        public static string AppSecret => Decode(new byte[] {{ {_xor_cs_array(keyauth.get('app_secret', ''), xor_key)} }});",
                f"        public static string AppVersion => Decode(new byte[] {{ {_xor_cs_array(keyauth.get('app_version', '1.0'), xor_key)} }});",
                f"        public static string Endpoint => Decode(new byte[] {{ {_xor_cs_array(keyauth.get('endpoint', 'https://keyauth.win/api/1.2/'), xor_key)} }});",
                "    }",
                "}",
                "",
            ]),
            encoding="utf-8",
        )
        created.append("ZyrexKeyAuthConfig.cs")
    return created


def _patch_csproj(csproj_path: Path, branding: Dict[str, Any], ico_abs: Optional[Path]) -> None:
    text = csproj_path.read_text(encoding="utf-8", errors="ignore")
    tags = {
        "AssemblyName": branding["exe_filename"],
        "Product": branding["product_name"],
        "Company": branding["company_name"],
        "Authors": branding["developer_name"],
        "Title": branding["app_name"],
        "Description": branding["file_description"],
        "Version": branding["version"],
        "AssemblyVersion": branding["version"],
        "FileVersion": branding["version"],
        "Copyright": f"Copyright (c) 2026 {branding['developer_name']}",
    }
    if ico_abs and ico_abs.exists():
        tags["ApplicationIcon"] = os.path.relpath(ico_abs, csproj_path.parent).replace("\\", "/")

    for tag, val in tags.items():
        if re.search(rf"<{tag}>.*?</{tag}>", text, re.DOTALL):
            text = re.sub(rf"<{tag}>.*?</{tag}>", f"<{tag}>{val}</{tag}>", text, flags=re.DOTALL)
        else:
            # Insert into first PropertyGroup
            prop_block = f"    <{tag}>{val}</{tag}>\n  </PropertyGroup>"
            text = re.sub(r"</PropertyGroup>", prop_block, text, count=1)

    csproj_path.write_text(text, encoding="utf-8")


def _patch_assembly_info(ai_path: Path, branding: Dict[str, Any]) -> None:
    text = ai_path.read_text(encoding="utf-8", errors="ignore")
    attrs = {
        "AssemblyTitle": branding["app_name"],
        "AssemblyDescription": branding["file_description"],
        "AssemblyCompany": branding["company_name"],
        "AssemblyProduct": branding["product_name"],
        "AssemblyCopyright": f"Copyright (c) 2026 {branding['developer_name']}",
        "AssemblyVersion": branding["version"],
        "AssemblyFileVersion": branding["version"],
    }
    for attr, val in attrs.items():
        esc = _escape_c_str(val)
        text = re.sub(rf'(\[assembly:\s*{attr}\s*\(\s*)"[^"]*"(\s*\)\s*\])', rf'\g<1>"{esc}"\g<2>', text)
    ai_path.write_text(text, encoding="utf-8")


def _patch_vcxproj(vcxproj_path: Path, branding: Dict[str, Any], rc_abs: Path) -> None:
    text = vcxproj_path.read_text(encoding="utf-8", errors="ignore")
    target_name = branding["exe_filename"]
    if "<TargetName>" in text:
        text = re.sub(r"<TargetName>[^<]*</TargetName>", f"<TargetName>{target_name}</TargetName>", text)
    else:
        text = re.sub(
            r"(<PropertyGroup[^>]*Label=\"Configuration\"[^>]*>)",
            rf"\1\n    <TargetName>{target_name}</TargetName>",
            text,
            count=1,
        )
        if "<TargetName>" not in text:
            text = re.sub(
                r"(</PropertyGroup>)",
                f"    <TargetName>{target_name}</TargetName>\n  \\1",
                text,
                count=1,
            )

    rel_rc = os.path.relpath(rc_abs, vcxproj_path.parent).replace("\\", "\\")
    if "<ResourceCompile" not in text:
        rc_item = f'  <ItemGroup>\n    <ResourceCompile Include="{rel_rc}" />\n  </ItemGroup>\n</Project>'
        text = text.replace("</Project>", rc_item)

    vcxproj_path.write_text(text, encoding="utf-8")


def _patch_cmakelists(cmake_path: Path, branding: Dict[str, Any], rc_abs: Path) -> None:
    text = cmake_path.read_text(encoding="utf-8", errors="ignore")
    safe_proj = re.sub(r"[^A-Za-z0-9_]", "_", branding["app_name"]) or "ZyrexApp"
    text = re.sub(r"project\s*\(\s*[A-Za-z0-9_.-]+", f"project({safe_proj}", text, count=1, flags=re.I)

    rel_rc = os.path.relpath(rc_abs, cmake_path.parent).replace("\\", "/")
    if "zyrex_resources.rc" not in text:
        # Attach .rc and OUTPUT_NAME to detected target(s)
        targets = re.findall(r"add_executable\s*\(\s*([A-Za-z0-9_.-]+)", text, flags=re.I)
        for tgt in targets:
            text += f'\nif(WIN32)\n  target_sources({tgt} PRIVATE "{rel_rc}")\nendif()\n'
            text += f'set_target_properties({tgt} PROPERTIES OUTPUT_NAME "{branding["exe_filename"]}")\n'
    cmake_path.write_text(text, encoding="utf-8")


def _patch_android_files(
    ws_dir: Path,
    branding: Dict[str, Any],
    assets: Dict[str, Path],
    replacements: List[Tuple[str, str]] = None,
) -> List[str]:
    patched = []
    pkg = branding.get("package_name") or ""
    for dirpath, dirnames, filenames in os.walk(ws_dir):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            rel = str(fpath.relative_to(ws_dir)).replace("\\", "/")
            low = fname.lower()
            if low == "strings.xml":
                t = fpath.read_text(encoding="utf-8", errors="ignore")
                app_xml = re.sub(r"(?<!\\)'", r"\\'", branding["app_name"])
                dev_xml = re.sub(r"(?<!\\)'", r"\\'", branding["developer_name"])
                t2 = re.sub(r'(<string\s+name="app_name">)[^<]*(</string>)', lambda m: f"{m.group(1)}{app_xml}{m.group(2)}", t)
                t2 = re.sub(r'(<string\s+name="(?:developer|dev_name|author|brand_dev)">)[^<]*(</string>)', lambda m: f"{m.group(1)}{dev_xml}{m.group(2)}", t2, flags=re.I)
                if replacements:
                    for old_v, new_v in replacements:
                        if old_v and new_v and old_v != new_v and len(old_v) >= 3:
                            new_xml = re.sub(r"(?<!\\)'", r"\\'", new_v)
                            t2 = re.sub(rf'(>[^<]*){re.escape(old_v)}([^<]*</string>)', lambda m, nv=new_xml: m.group(1) + nv + m.group(2), t2)
                if t2 != t:
                    fpath.write_text(t2, encoding="utf-8")
                    patched.append(rel)
            elif fpath.suffix.lower() == ".xml" and "layout" in rel.lower() and replacements:
                t = fpath.read_text(encoding="utf-8", errors="ignore")
                t2 = t
                for old_v, new_v in replacements:
                    if old_v and new_v and old_v != new_v and len(old_v) >= 3:
                        t2 = re.sub(rf'(android:text\s*=\s*"[^"]*){re.escape(old_v)}([^"]*")', lambda m: m.group(1) + new_v + m.group(2), t2)
                if t2 != t:
                    fpath.write_text(t2, encoding="utf-8")
                    patched.append(rel)
            elif low == "androidmanifest.xml":
                t = fpath.read_text(encoding="utf-8", errors="ignore")
                t2 = re.sub(r'(android:label\s*=\s*")[^"@][^"]*(")', rf'\g<1>{branding["app_name"]}\g<2>', t)
                t2 = re.sub(r'(android:versionName\s*=\s*")[^"]+(")', rf'\g<1>{branding["version"]}\g<2>', t2)
                if pkg and "." in pkg and pkg != "com.zyrex.app":
                    t2 = re.sub(r'(package\s*=\s*")[^"]+(")', rf'\g<1>{pkg}\g<2>', t2)
                if t2 != t:
                    fpath.write_text(t2, encoding="utf-8")
                    patched.append(rel)
            elif low in ("build.gradle", "build.gradle.kts"):
                t = fpath.read_text(encoding="utf-8", errors="ignore")
                t2 = re.sub(r'(versionName\s*=?\s*["\'])[^"\']+(["\'])', rf'\g<1>{branding["version"]}\g<2>', t)
                if pkg and "." in pkg and pkg != "com.zyrex.app":
                    t2 = re.sub(r'(applicationId\s*=?\s*["\'])[^"\']+(["\'])', rf'\g<1>{pkg}\g<2>', t2)
                if t2 != t:
                    fpath.write_text(t2, encoding="utf-8")
                    patched.append(rel)

    # Fast in-memory image cache: decode & encode each uploaded image ONCE (critical for low-CPU hosts)
    _png_cache: Dict[Tuple[str, Optional[Tuple[int, int]]], bytes] = {}

    def _get_cached_png(key: str, resize: Optional[Tuple[int, int]] = None) -> Optional[bytes]:
        ck = (key, resize)
        if ck in _png_cache:
            return _png_cache[ck]
        src_p = assets.get(key)
        if not src_p or not src_p.exists():
            return None
        try:
            img = Image.open(io.BytesIO(src_p.read_bytes())).convert("RGBA")
            if resize:
                img = img.resize(resize, Image.Resampling.BILINEAR)
            buf = io.BytesIO()
            img.save(buf, format="PNG", compress_level=1)
            data = buf.getvalue()
            _png_cache[ck] = data
            return data
        except Exception:
            return None

    def _write_cached_png(key: str, dest: Path, resize: Optional[Tuple[int, int]] = None) -> bool:
        data = _get_cached_png(key, resize)
        if not data:
            return False
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            return True
        except Exception:
            return False

    # Generate mipmap launcher icons & replace existing ic_launcher / drawable logos
    if assets.get("icon_png") and assets["icon_png"].exists():
        mipmaps = {"mipmap-mdpi": 48, "mipmap-hdpi": 72, "mipmap-xhdpi": 96, "mipmap-xxhdpi": 144, "mipmap-xxxhdpi": 192}
        res_dirs: List[Path] = []
        for dirpath, dirnames, _ in os.walk(ws_dir):
            dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
            if Path(dirpath).name == "res" and not _is_vendor_path(Path(dirpath), ws_dir):
                res_dirs.append(Path(dirpath))
        for res_dir in res_dirs[:2]:
            for folder, px in mipmaps.items():
                for ico_name in ("ic_launcher.png", "ic_launcher_round.png"):
                    dest = res_dir / folder / ico_name
                    if _write_cached_png("icon_png", dest, (px, px)):
                        patched.append(str(dest.relative_to(ws_dir)).replace("\\", "/"))
            # Replace any existing ic_launcher* or ic_launcher_foreground* images
            for dirpath, dirnames, filenames in os.walk(res_dir):
                dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
                for fname in filenames:
                    img_p = Path(dirpath) / fname
                    if img_p.suffix.lower() in (".png", ".webp") and "ic_launcher" in img_p.stem.lower():
                        if _write_cached_png("icon_png", img_p):
                            patched.append(str(img_p.relative_to(ws_dir)).replace("\\", "/"))

    # Replace drawable/asset logos if app_logo / login_logo / splash_logo uploaded (pruned os.walk)
    has_any_asset = any(k in assets for k in ("login_logo", "splash_logo", "app_logo", "icon_png"))
    if has_any_asset:
        for dirpath, dirnames, filenames in os.walk(ws_dir):
            dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
            for fname in filenames:
                img_p = Path(dirpath) / fname
                if img_p.suffix.lower() not in (".png", ".jpg", ".jpeg", ".webp"):
                    continue
                if _is_vendor_path(img_p, ws_dir):
                    continue
                low = fname.lower()
                rel = str(img_p.relative_to(ws_dir)).replace("\\", "/")
                if "login" in low and "login_logo" in assets:
                    if _write_cached_png("login_logo", img_p):
                        patched.append(rel)
                elif "splash" in low and "splash_logo" in assets:
                    if _write_cached_png("splash_logo", img_p):
                        patched.append(rel)
                elif any(k in low for k in ("logo", "banner", "brand")) and "app_logo" in assets:
                    if _write_cached_png("app_logo", img_p):
                        patched.append(rel)
                elif "icon" in low and "ic_launcher" not in low and ("icon_png" in assets or "app_logo" in assets):
                    key = "icon_png" if "icon_png" in assets else "app_logo"
                    if _write_cached_png(key, img_p):
                        patched.append(rel)

    return patched


def apply_rebranding(
    ws_dir: Path,
    analysis: Dict[str, Any],
    branding: Dict[str, Any],
    keyauth: Dict[str, Any],
    images: Dict[str, str],
) -> Dict[str, Any]:
    """Apply branding, icons/logos, resource metadata, and KeyAuth config into isolated workspace."""
    patched_targets: List[str] = []
    keyauth_targets: List[str] = []
    assets: Dict[str, Path] = {}

    # 1. Process uploaded icons/logos
    ico_path = ws_dir / "zyrex_icon.ico"
    if images.get("exe_icon"):
        raw = _decode_data_url(images["exe_icon"])
        if raw:
            if _save_multi_res_ico(raw, ico_path):
                assets["ico"] = ico_path
            png_icon = ws_dir / "zyrex_icon.png"
            if _save_png(raw, png_icon):
                assets["icon_png"] = png_icon
    for key, fname in [("app_logo", "zyrex_logo.png"), ("login_logo", "zyrex_login.png"), ("splash_logo", "zyrex_splash.png")]:
        if images.get(key):
            raw = _decode_data_url(images[key])
            if raw:
                dest = ws_dir / fname
                if _save_png(raw, dest):
                    assets[key] = dest

    # Replace existing .ico / logo / splash files inside workspace
    for dirpath, dirnames, filenames in os.walk(ws_dir):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.parent == ws_dir and fname.startswith("zyrex_"):
                continue
            low = fname.lower()
            ext = fpath.suffix.lower()
            rel = str(fpath.relative_to(ws_dir)).replace("\\", "/")
            if ext == ".ico" and "ico" in assets:
                fpath.write_bytes(assets["ico"].read_bytes())
                patched_targets.append(rel)
            elif ext in (".png", ".jpg", ".jpeg", ".webp"):
                if "login" in low and "login_logo" in assets:
                    _save_png(assets["login_logo"].read_bytes(), fpath)
                    patched_targets.append(rel)
                elif "splash" in low and "splash_logo" in assets:
                    _save_png(assets["splash_logo"].read_bytes(), fpath)
                    patched_targets.append(rel)
                elif "logo" in low and "app_logo" in assets:
                    _save_png(assets["app_logo"].read_bytes(), fpath)
                    patched_targets.append(rel)

    # 2. Write zyrex_branding.json (secrets omitted)
    safe_meta = {
        "branding": branding,
        "keyauth_enabled": bool(keyauth.get("enabled")),
        "keyauth_app_name": keyauth.get("app_name", "") if keyauth.get("enabled") else "",
        "keyauth_hwid_lock": bool(keyauth.get("hwid_lock", True)),
    }
    (ws_dir / "zyrex_branding.json").write_text(json.dumps(safe_meta, indent=2), encoding="utf-8")
    patched_targets.append("zyrex_branding.json")

    # 3. Generate Windows resource script (zyrex_resources.rc) only for Windows EXE/DLL projects
    rc_path = ws_dir / "zyrex_resources.rc"
    if not analysis.get("is_apk"):
        ico_rel = "zyrex_icon.ico" if "ico" in assets else None
        rc_path.write_text(_generate_rc_content(branding, ico_rel), encoding="utf-8")
        patched_targets.append("zyrex_resources.rc")

    # 4. Write language-specific helpers (placed next to .csproj if in subfolder)
    lang = analysis.get("language", "")
    if "C++" in lang or "C / C++" in lang:
        patched_targets.extend(_write_cpp_helpers(ws_dir, branding, keyauth))
    elif "C#" in lang:
        csprojs = list(ws_dir.rglob("*.csproj"))
        cs_helper_dir = csprojs[0].parent if csprojs else ws_dir
        patched_targets.extend(_write_cs_helpers(cs_helper_dir, branding, keyauth))

    # 5. Build replacement pairs from Discovery Report + standard template tokens
    disc = analysis.get("discovery", {})
    replacements: List[Tuple[str, str]] = [
        ("__BRAND_NAME__", branding["app_name"]),
        ("__APP_NAME__", branding["app_name"]),
        ("__PRODUCT_NAME__", branding["product_name"]),
        ("__COMPANY_NAME__", branding["company_name"]),
        ("__DEVELOPER_NAME__", branding["developer_name"]),
        ("__VERSION__", branding["version"]),
        ("__FILE_DESCRIPTION__", branding["file_description"]),
    ]
    if keyauth.get("enabled"):
        replacements.extend([
            ("__KEYAUTH_NAME__", keyauth.get("app_name", "")),
            ("__KEYAUTH_OWNERID__", keyauth.get("owner_id", "")),
            ("__KEYAUTH_SECRET__", keyauth.get("app_secret", "")),
            ("__KEYAUTH_VERSION__", keyauth.get("app_version", "1.0")),
            ("__KEYAUTH_URL__", keyauth.get("endpoint", "https://keyauth.win/api/1.2/")),
        ])

    for old_key, new_val in [
        (disc.get("old_app_name"), branding["app_name"]),
        (disc.get("old_product"), branding["product_name"]),
        (disc.get("old_company"), branding["company_name"]),
        (disc.get("old_developer"), branding["developer_name"]),
        (analysis.get("project_name"), branding["app_name"]),
    ]:
        if old_key and old_key not in ("None detected", "Client") and len(old_key) >= 4:
            replacements.append((old_key, new_val))

    for cand in disc.get("brand_candidates", []):
        if cand and cand not in ("None detected", "Client") and len(cand) >= 4:
            replacements.append((cand, branding["app_name"]))

    # Deduplicate keeping longest first
    seen = set()
    unique_reps = []
    for o, n in sorted(replacements, key=lambda x: len(x[0]), reverse=True):
        if o not in seen and o != n:
            seen.add(o)
            unique_reps.append((o, n))

    # 6. Patch project files & sources
    for dirpath, dirnames, filenames in os.walk(ws_dir):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.parent == ws_dir and fname.startswith(("zyrex_", "Zyrex")):
                continue
            if _is_vendor_path(fpath, ws_dir):
                continue
            ext = fpath.suffix.lower()
            low = fname.lower()
            rel = str(fpath.relative_to(ws_dir)).replace("\\", "/")
            if ext not in TEXT_EXTENSIONS:
                continue

            if ext in (".rc", ".rc2"):
                _patch_rc_file(fpath, branding, assets.get("ico"))
                patched_targets.append(rel)
            elif ext == ".csproj":
                _patch_csproj(fpath, branding, assets.get("ico"))
                patched_targets.append(rel)
            elif low == "assemblyinfo.cs":
                _patch_assembly_info(fpath, branding)
                patched_targets.append(rel)
            elif ext == ".vcxproj":
                _patch_vcxproj(fpath, branding, rc_path)
                patched_targets.append(rel)
            elif low == "cmakelists.txt" and not analysis.get("is_apk"):
                _patch_cmakelists(fpath, branding, rc_path)
                patched_targets.append(rel)
            elif ext in (".cpp", ".c", ".h", ".hpp", ".cs", ".py", ".pyw", ".java", ".kt"):
                try:
                    if fpath.stat().st_size > 1_500_000:
                        continue
                except OSError:
                    continue
                orig = fpath.read_text(encoding="utf-8", errors="ignore")
                updated = _safe_source_string_replace(orig, unique_reps)
                updated = _patch_split_brands(updated, disc.get("split_brands", []), branding["app_name"])
                updated, ka_hit = _patch_keyauth_in_source(updated, ext, keyauth)
                if ka_hit:
                    keyauth_targets.append(rel)
                if updated != orig:
                    fpath.write_text(updated, encoding="utf-8")
                    patched_targets.append(rel)

    if analysis.get("is_apk"):
        patched_targets.extend(_patch_android_files(ws_dir, branding, assets, unique_reps))

    # Deduplicate target lists preserving order
    def _dedup(items: List[str]) -> List[str]:
        s = set()
        out = []
        for i in items:
            if i not in s:
                s.add(i)
                out.append(i)
        return out

    return {
        "patched_targets": _dedup(patched_targets),
        "keyauth_targets": _dedup(keyauth_targets),
        "ico_path": str(ico_path) if ico_path.exists() else None,
        "rc_path": str(rc_path) if rc_path.exists() else None,
    }
