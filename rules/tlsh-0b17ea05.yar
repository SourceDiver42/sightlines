rule Sightlines_tlsh_0b17ea05_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-0b17ea05"
        date = "2026-12-09"
        campaign = "tlsh-0b17ea05"
        family = ""
        hash = "008c568f2e640bea4d73229a91c2cc0477191876529b961b889e64597976d228"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-0b17ea05.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s3 = "69 74 27 6C 6C 20 63 75 72 65 20 79 6F 75 72 20 62 72 61 69 6E 20 72 6F 74 20 66 6F 72 65 76 65 72" wide
        $s4 = "5 76 65 7269 74 27 6C 6C 20 63 75 72 65 20 79 6F 75 72 20 62 72 61 69 6E 20 72 6F 74 20 66 6F 72 65 " wide
        $s5 = "BuildTraceLabels" ascii
        $s6 = "PipelineConfig" ascii
        $s7 = "CacheEnabled" ascii
        $s8 = "Copyright " ascii
        $s9 = "<Plan>d__5" ascii
        $s10 = "<slot>5__1" ascii
        $s11 = "StageStatus" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1721344 and 6 of them
}
