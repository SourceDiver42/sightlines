rule Sightlines_imphash_d41ee4e1_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-d41ee4e1"
        date = "2026-12-03"
        campaign = "imphash-d41ee4e1"
        family = ""
        hash = "3e8fd77c61a40084af804037f9a2527fd68525949fa653b7f114e68b73b0de5e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-d41ee4e1.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity type=\"win32\" name=\"Shelby.RuntimeHost\" version=\"1.0.0.0\" processorArchitecture=\"" ascii
        $s1 = "Copyright (C) Shelby Software" wide
        $s2 = " /SC ONLOGON /IT /DELAY 0000:30" ascii
        $s3 = "C:\\Windows\\System32" ascii
        $s4 = "Windows Runtime Host" wide
        $s5 = " /SC MINUTE /MO 60" ascii
        $s6 = "\\{ D-/7lhxJ&icr" ascii
        $s7 = "x~N,9TU1tDj dn" ascii
        $s8 = "RuntimeHost.exe" wide
        $s9 = "aAfyVlj}m^y,l;" ascii
        $s10 = ",<o\"J7*4xrWO&" ascii
        $s11 = "XdI&|V~higSPG" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 31392768 and 12 of them
}
