rule Sightlines_contacted_628eecb7_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-628eecb7"
        date = "2026-12-07"
        campaign = "contacted-628eecb7"
        family = ""
        hash = "1b5e05ef471b463631257e27a1771eca8d47c98167acf850fc6a499dd44bdcbd"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-628eecb7.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "$Id: UPX 4.24 Copyright (C) 1996-2024 the UPX Team. All Rights Reserved. $" ascii
        $s1 = "$Info: This file is packed with the UPX executable packer http://upx.sf.net $" ascii
        $s2 = "PROT_EXEC|PROT_WRITE failed." ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 29901070 and 3 of them
}
