rule Sightlines_imphash_ca496309_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-ca496309"
        date = "2026-12-06"
        campaign = "imphash-ca496309"
        family = ""
        hash = "25483f9db7ef6222edfcddfe7c6911702bd61123ec1d6c860d1e0808d7cb9eef"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-ca496309.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "api-ms-win-crt-private-l1-1-0.dll" ascii
        $s1 = "Unizeto Technologies S.A.1'0%" ascii
        $s2 = "Asseco Data Systems S.A.1806" ascii
        $s3 = "Private Organization1" ascii
        $s4 = "371104235959Z0c1" ascii
        $s5 = "380114235959Z0i1" ascii
        $s6 = "360518053213Z0j1" ascii
        $s7 = "I:<wd*TLxaxPB" ascii
        $s8 = "210519053213Z" ascii
        $s9 = "89w086h3s?" ascii
        $s10 = "@.buildid5" ascii
        $s11 = "iRU7N{G=V" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 41828592 and 12 of them
}
