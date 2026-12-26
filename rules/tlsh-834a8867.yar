rule Sightlines_tlsh_834a8867_cobaltstrike
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-834a8867"
        date = "2026-12-24"
        campaign = "tlsh-834a8867"
        family = "cobaltstrike"
        hash = "1b7fdc8c367e436a44fe60b0b2a8e628e0138c76a59e0805bc44c9dafce8d9a7"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-834a8867.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "_http://www.microsoft.com/pkiops/crl/Microsoft%20ID%20Verified%20Code%20Signing%20PCA%202021.crl0}" ascii
        $s1 = "ahttp://www.microsoft.com/pkiops/certs/Microsoft%20ID%20Verified%20Code%20Signing%20PCA%202021.crt0" ascii
        $s2 = "[DBG] Base=%p  State=0x%X  Type=0x%X  Protect=0x%X  AllocBase=%p  RegionSize=0x%zx , SSN = %d" ascii
        $s3 = "[*] Executing via thread pool wait callback" ascii
        $s4 = "[-] Failed to get NtSetInformationProcess SSN" ascii
        $s5 = "[-] Not All blocks are free >>>>> This isn't free %p " ascii
        $s6 = "[i] Fresh NTDLL is at - >>>  %p and TEXT section is at %p" ascii
        $s7 = "[-] Failed to prep NtQueryVirtualMemory" ascii
        $s8 = "Hooked is at - >> %p and TEXT section is at %p" ascii
        $s9 = "[+] Reserved %llu KB at %p NOACCESS" ascii
        $s10 = "[-] Failed to prep ZwOpenSection" ascii
        $s11 = "[ii] Seems and sounds good at: %p" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2116432 and 12 of them
}
