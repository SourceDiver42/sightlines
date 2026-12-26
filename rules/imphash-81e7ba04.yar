rule Sightlines_imphash_81e7ba04_vshell
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-81e7ba04"
        date = "2026-12-05"
        campaign = "imphash-81e7ba04"
        family = "vshell"
        hash = "0def0b363337ca1d06d068c8df06ba8bbd9dcfec8b91117643c22b842f37a063"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-81e7ba04.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "GCC: (x86_64-win32-seh-rev0, Built by MinGW-W64 project) 8.1.0" ascii
        $s1 = "ASSERT_CONDITION(\"(winptyFlags & WINPTY_SPAWN_FLAG_MASK) == winptyFlags\")" wide
        $s2 = "ASSERT_CONDITION(\"false && \\\"unexpected WaitForMultipleObjects return value\\\"\")" wide
        $s3 = "ASSERT_CONDITION(\"err->msgDynamic != nullptr\")" wide
        $s4 = "VirtualUnlockWINDOW_UPDATEWTSFreeMemoryWaitCommEventWriteConsoleW[FrameHeader [kworker/0:2]accept-ra" ascii
        $s5 = "ASSERT_CONDITION(\"cfg != nullptr && timeoutMs > 0\")" wide
        $s6 = "-TFS-VKU/XFW-ZFY-\\K[/^F]-`F_-bKa/dFc-fFe-hKg/jFi-lFk-nKm/pFo-rFq-tKs/vFu-xFw-zKy,|@{.~@}*" ascii
        $s7 = "ASSERT_CONDITION(\"lengthNeeded % sizeof(wchar_t) == 0\")" wide
        $s8 = "ASSERT_CONDITION(\"cfg != nullptr && mouseMode >= WINPTY_MOUSE_MODE_NONE && mouseMode <= WINPTY_MOUSE" wide
        $s9 = "ASSERT_CONDITION(\"actual == amount && \\\"WriteFile wrote fewer bytes than requested\\\"\")" wide
        $s10 = "ASSERT_CONDITION(\"token != nullptr && \\\"OpenThreadToken/OpenProcessToken token is NULL\\\"\")" wide
        $s11 = "ASSERT_CONDITION(\"success && \\\"GetVersionEx failed\\\"\")" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 23203840 and 12 of them
}
