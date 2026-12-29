"""Pull structured context out of provider tag lists."""

# Tags that describe a file or platform, not a malware family.
_NOT_FAMILIES = {
    "elf", "exe", "dll", "32-bit", "64-bit", "arm", "arm7", "aarch64", "mips", "mipsel", "mpsl", "x86", "x86_64",
    "sh4", "powerpc", "ppc", "m68k", "sparc", "i686", "zip", "rar", "7z", "iso", "lnk", "doc", "docx", "xls",
    "xlsx", "pdf", "js", "vbs", "hta", "ps1", "msi", "apk", "jar", "ascii", "opendir", "sh", "bat", "cmd",
    "script", "payload", "dropper", "malware_download", "online", "offline", "unknown", "none", "botnet",
    "c2", "phishing", "geofenced", "encrypted", "password-protected", "signed",
}


def families_from_tags(tags) -> list[str]:
    """Tags that name a malware family (URLhaus tags mix families with file and CPU types)."""
    return [t.strip() for t in tags or [] if isinstance(t, str) and t.strip()
            and t.strip().lower() not in _NOT_FAMILIES and not t.strip().lower().startswith(("cve-", "ascii"))]
