rule Sightlines_signer_cert_sha1_d7624c1d_connectwise
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-d7624c1d"
        date = "2026-12-10"
        campaign = "signer_cert_sha1-d7624c1d"
        family = "connectwise"
        hash = "3b150443fbb196446479367dc44888488045ae8eef9b872406656cf33ace2556"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-d7624c1d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "ScreenConnect Software" ascii
        $s1 = "FunctionalExtensions" ascii
        $s2 = "ConnectWise, LLC0" ascii
        $s3 = "ConnectWise, LLC1" ascii
        $s4 = "ScreenConnect.Core" ascii
        $s5 = "EmbeddedAttribute" ascii
        $s6 = "280814235959Z0e1" ascii
        $s7 = "380114235959Z0i1" ascii
        $s8 = "360903235959Z0c1" ascii
        $s9 = "SafeEnumerate" ascii
        $s10 = "AreFlagsSet" ascii
        $s11 = "TypeTrace`1" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 11556000 and 9 of them
}
