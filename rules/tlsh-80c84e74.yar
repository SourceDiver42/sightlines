rule Sightlines_tlsh_80c84e74_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-80c84e74"
        date = "2026-12-10"
        campaign = "tlsh-80c84e74"
        family = ""
        hash = "23f79af7611d848c1f56a47b56421c059ac4a628a703f6d12ccb5359efcade21"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-80c84e74.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "ukAWAVAUATUSASH" ascii
        $s1 = "H1A(H1APH1AxH1" ascii
        $s2 = "AVAUATUSAWL" ascii
        $s3 = "Now is tH" ascii
        $s4 = "C H9C8u!H" ascii
        $s5 = "AVAUATUSARA" ascii
        $s6 = "AUATUSAQH" ascii
        $s7 = "AVAUATUSL" ascii
        $s8 = "AWAVAUATM" ascii
        $s9 = "AVAUATLc" ascii
        $s10 = "SXH+SHH)" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1277952 and 11 of them
}
