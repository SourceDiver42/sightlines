rule Sightlines_tlsh_81b2ade2_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-81b2ade2"
        date = "2026-12-24"
        campaign = "tlsh-81b2ade2"
        family = ""
        hash = "12ca058b2e0dd5166645f3c6e15faf04df9686640fd3f694435ede6cd55f1b93"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-81b2ade2.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "C:\\Users\\BLACK\\Desktop\\E_Loader 1.0\\Release\\E_Loader.pdb" ascii
        $s1 = "</assembly>PA" ascii
        $s2 = "E_Loader.dll" ascii
        $s3 = "ug9F`u+V" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 4 of them
}
