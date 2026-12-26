rule Sightlines_tlsh_47431676_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-47431676"
        date = "2026-12-24"
        campaign = "tlsh-47431676"
        family = ""
        hash = "068a362aa0ef0f2014ddca9c301e64b1d5b8b42906a94318e9d8aff23bd9af3d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-47431676.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "+Bjy,2pSJz-" ascii
        $s1 = "EFZ|rU8j" ascii
        $s2 = "H@bXGb=?" ascii
        $s3 = "MspMe\"CA" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 3 of them
}
