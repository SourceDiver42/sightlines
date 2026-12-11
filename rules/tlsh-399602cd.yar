rule Sightlines_tlsh_399602cd_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-399602cd"
        date = "2026-12-09"
        campaign = "tlsh-399602cd"
        family = ""
        hash = "5f2348076980218a9923f3827d9aa652c3a53add19665c687097be34a01cf999"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-399602cd.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "D:\\VS-\\BlueBerry\\bin\\client.pdb" ascii
        $s1 = "RemoveClipboardFormatListener" ascii
        $s2 = "AddClipboardFormatListener" ascii
        $s3 = "LdrEnumerateLoadedModules" ascii
        $s4 = "NtAllocateVirtualMemory" ascii
        $s5 = ".?AVCKernelManager@@" ascii
        $s6 = ".?AVCClientSocket@@" ascii
        $s7 = "SeShutdownPrivilege" ascii
        $s8 = "RtlAcquirePebLock" ascii
        $s9 = "SetWindowsHookExA" ascii
        $s10 = "RtlReleasePebLock" ascii
        $s11 = "whatsapp.root.exe" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
