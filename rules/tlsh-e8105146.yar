rule Sightlines_tlsh_e8105146_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-e8105146"
        date = "2026-12-20"
        campaign = "tlsh-e8105146"
        family = ""
        hash = "28f7f21d0ea33eff355cae889af64e37ae51252b5e345c3b98c95caae883bad0"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-e8105146.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "IEX (New-Object Net.Webclient).DownloadString('http://127.0.0.1:%u/'); %s" ascii
        $s1 = "SOFTWARE\\Wow6432Node\\Microsoft\\VisualStudio\\11.0\\Setup\\VC" wide
        $s2 = "could not run command (w/ token) because of its length of %d bytes!" ascii
        $s3 = "powershell -nop -exec bypass -EncodedCommand \"%s\"" ascii
        $s4 = "Failed to duplicate primary token for %d (%u)" ascii
        $s5 = "Changing the code in this way will not affect the quality of the resulting optimized code." ascii
        $s6 = "The value of ESP was not properly saved across a function call.  This is usually a result of calling" ascii
        $s7 = "ppid %d is in a different desktop session (spawned jobs may fail). Use 'ppid' to reset." ascii
        $s8 = "Failed to impersonate token from %d (%u)" ascii
        $s9 = "%d is an x64 process (can't inject x86 content)" ascii
        $s10 = "%d is an x86 process (can't inject x64 content)" ascii
        $s11 = "Failed to impersonate logged on user %d (%u)" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
