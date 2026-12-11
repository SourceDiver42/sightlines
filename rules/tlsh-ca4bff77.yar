rule Sightlines_tlsh_ca4bff77_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-ca4bff77"
        date = "2026-12-09"
        campaign = "tlsh-ca4bff77"
        family = ""
        hash = "06c252c2476a7f40aac38ee73e954b94543de4db971fc21a106de9a2f936b98b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-ca4bff77.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" wide
        $s1 = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" wide
        $s2 = "C:\\Program Files\\Mozilla Firefox\\firefox.exe" wide
        $s3 = "C:\\Windows\\Prefetch\\*.pf" wide
        $s4 = "NtAllocateVirtualMemory" ascii
        $s5 = "NtProtectVirtualMemory" ascii
        $s6 = " Invalid slice indices " ascii
        $s7 = "C:\\Program Files\\*" wide
        $s8 = "NtFreeVirtualMemory" ascii
        $s9 = "SHQueryRecycleBinW" ascii
        $s10 = "C:\\Windows\\Temp\\*" wide
        $s11 = "waveOutGetNumDevs" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 6629376 and 12 of them
}
