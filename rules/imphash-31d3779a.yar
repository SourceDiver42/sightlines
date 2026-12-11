rule Sightlines_imphash_31d3779a_neshta
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-31d3779a"
        date = "2026-12-10"
        campaign = "imphash-31d3779a"
        family = "neshta"
        hash = "08465cc139ee50a7497f8c842f74730d3a8f1a73c0b7caca95e9e6d37d3beed3"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-31d3779a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "! Best regards 2 Tommy Salo. [Nov-2005] yours [Dziadulja Apanas]" ascii
        $s1 = "Delphi-the best. Fuck off all the rest. Neshta 1.0 Made in Belarus. " ascii
        $s2 = "This program must be run under Win32" ascii
        $s3 = "SOFTWARE\\Borland\\Delphi\\RTL" ascii
        $s4 = "GetLogicalDriveStringsA" ascii
        $s5 = "Runtime error     at 00000000" ascii
        $s6 = "0\"0*020:0B0J0R0Z0b0j0r0z0" ascii
        $s7 = "030F0X0\\0`0d0h0l0p0t0x0|0" ascii
        $s8 = "1\"1*121:1B1J1R1Z1b1j1r1z1" ascii
        $s9 = "GetKeyboardType" ascii
        $s10 = "FPUMaskValue" ascii
        $s11 = "2#202B2J2R2_2k2x2" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 15465776 and 12 of them
}
