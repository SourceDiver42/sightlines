rule Sightlines_tlsh_5a9169db_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-5a9169db"
        date = "2026-12-25"
        campaign = "tlsh-5a9169db"
        family = ""
        hash = "0cb37f98edc49ed8eedea9994e4d324d151ad58157dfca8560e546756f7fba8f"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-5a9169db.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "[abe] smoke FAIL: NtReadVirtualMemory=0x%08X got=%llu" ascii
        $s1 = "[abe] smoke FAIL: NtQuerySystemTime=%016llX out of window" ascii
        $s2 = "[abe] smoke FAIL: NtYieldExecution=0x%08X" ascii
        $s3 = "entry: abort INVALID_ARGUMENT (null output/host or size/abi)" ascii
        $s4 = "[abe] smoke FAIL: NtProtectVirtualMemory=0x%08X" ascii
        $s5 = "[abe] smoke FAIL: NtWriteVirtualMemory=0x%08X written=%llu" ascii
        $s6 = "[abe] smoke FAIL: NtAllocateVirtualMemory=0x%08X base=%p" ascii
        $s7 = "mod_start: abort INVALID_ARGUMENT (null ctx)" ascii
        $s8 = "mod_init: abort INVALID_ARGUMENT (null outContext)" ascii
        $s9 = "[abe] smoke FAIL: NtFreeVirtualMemory=0x%08X" ascii
        $s10 = "[abe] smoke FAIL: NtQuerySystemTime=0x%08X" ascii
        $s11 = "builds, %LOCALAPPDATA%\\Packages\\TelegramMessengerLLP.TelegramDesktop_*\\LocalCache\\Roaming\\Telegram D" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 20862976 and 12 of them
}
